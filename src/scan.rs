use crate::options::Options;
use crate::report::{
    Confidence, Finding, PortState, Protocol, ReportError, ScanReport, Service, Status,
};
use crate::service;
use futures_util::{StreamExt, stream};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpStream, UdpSocket, lookup_host};
use tokio::time::{interval, timeout};
use tokio_util::sync::CancellationToken;

const TCP_DEADLINE: Duration = Duration::from_millis(500);
const UDP_DEADLINE: Duration = Duration::from_millis(300);
const REPORT_INTERVAL: Duration = Duration::from_millis(75);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScanRequest {
    pub target: String,
    pub addresses: Vec<IpAddr>,
    pub options: Options,
}

pub async fn resolve(input: &str, options: Options) -> Result<ScanRequest, String> {
    let literal = input.parse::<IpAddr>().ok();
    let target = match literal {
        Some(ip) => ip.to_string(),
        None => hostname(input)?,
    };
    let mut addresses = if let Some(ip) = literal {
        vec![ip]
    } else {
        timeout(Duration::from_secs(3), lookup_host((input, 0)))
            .await
            .map_err(|_| "name lookup timed out".to_string())?
            .map_err(|err| format!("name lookup failed: {err}"))?
            .map(|addr| addr.ip())
            .collect::<Vec<_>>()
    };
    addresses.retain(|ip| ip.is_ipv6() == options.ipv6);
    addresses.sort_unstable();
    addresses.dedup();
    if addresses.is_empty() {
        let family = if options.ipv6 { "IPv6" } else { "IPv4" };
        return Err(format!("target has no {family} address"));
    }
    if addresses.len() > 8 {
        return Err("target resolves to more than eight addresses. Select one IP address.".into());
    }
    if addresses.iter().any(|ip| {
        ip.is_unspecified()
            || ip.is_multicast()
            || *ip == IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
            || matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
    }) {
        return Err("target must be a unicast address in its native IP family".into());
    }
    Ok(ScanRequest {
        target,
        addresses,
        options,
    })
}

fn hostname(value: &str) -> Result<String, String> {
    let name = value.strip_suffix('.').unwrap_or(value);
    if name.len() > 253
        || !name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err("provide a single hostname or IP address".into());
    }
    Ok(name.to_ascii_lowercase())
}

pub async fn run(request: ScanRequest, state: Arc<Mutex<ScanReport>>, cancel: CancellationToken) {
    let start = Instant::now();
    let result = discover(&request, &state, &cancel, start).await;
    if result.is_ok()
        && !cancel.is_cancelled()
        && (request.options.version || !request.options.checks.is_empty())
    {
        enrich(&request, &state, &cancel, start).await;
    }
    let mut report = state.lock().unwrap_or_else(|e| e.into_inner());
    report.elapsed_ms = elapsed_ms(start);
    report.sort();
    report.status = match result {
        Err(err) => {
            report.error = Some(ReportError { message: err });
            Status::Failed
        }
        Ok(()) if cancel.is_cancelled() => Status::Cancelled,
        Ok(()) => Status::Completed,
    };
}

async fn discover(
    request: &ScanRequest,
    state: &Mutex<ScanReport>,
    cancel: &CancellationToken,
    start: Instant,
) -> Result<(), String> {
    let soft_limit = rlimit::Resource::NOFILE
        .get()
        .map_err(|e| format!("cannot read socket budget: {e}"))?
        .0;
    let budget = soft_limit.saturating_sub(32).min(512) as usize;
    if budget == 0 {
        return Err("descriptor limit is too low to open scan sockets".into());
    }
    let attempted = AtomicUsize::new(0);
    let mut completed = 0;
    let mut pending = Vec::with_capacity(64);
    let mut ticker = interval(REPORT_INTERVAL);
    for (protocol, ports, concurrency) in [
        (Protocol::Tcp, request.options.tcp.as_slice(), budget),
        (
            Protocol::Udp,
            request.options.udp.as_slice(),
            budget.min(64),
        ),
    ] {
        let endpoints = (0..request.addresses.len() * ports.len()).map(|index| {
            let ip = request.addresses[index / ports.len()];
            let port = ports[index % ports.len()];
            SocketAddr::new(ip, port)
        });
        let mut probes = Box::pin(
            stream::iter(endpoints)
                .map(|address| {
                    let attempted = &attempted;
                    async move {
                        attempted.fetch_add(1, Ordering::Relaxed);
                        (address, probe(address, protocol).await)
                    }
                })
                .buffer_unordered(concurrency),
        );
        loop {
            let next = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = ticker.tick() => {
                    update_report(state, &mut pending, attempted.load(Ordering::Relaxed), completed, start);
                    continue;
                }
                next = probes.next() => next,
            };
            let Some((address, outcome)) = next else {
                break;
            };
            let (port_state, reason) = match outcome {
                Ok(outcome) => outcome,
                Err(err) => {
                    update_report(
                        state,
                        &mut pending,
                        attempted.load(Ordering::Relaxed),
                        completed,
                        start,
                    );
                    return Err(format!(
                        "{} probe for {address} failed: {err}",
                        protocol.label()
                    ));
                }
            };
            completed += 1;
            let open = port_state == PortState::Open;
            if open || !request.options.open_only {
                pending.push(Finding {
                    address: address.ip(),
                    protocol,
                    port: address.port(),
                    state: port_state,
                    reason,
                    service: if open {
                        hint(protocol, address.port())
                    } else {
                        None
                    },
                });
            }
            if open || pending.len() >= 64 {
                update_report(
                    state,
                    &mut pending,
                    attempted.load(Ordering::Relaxed),
                    completed,
                    start,
                );
            }
        }
        if cancel.is_cancelled() {
            break;
        }
    }
    update_report(
        state,
        &mut pending,
        attempted.load(Ordering::Relaxed),
        completed,
        start,
    );
    Ok(())
}

fn update_report(
    state: &Mutex<ScanReport>,
    pending: &mut Vec<Finding>,
    attempted: usize,
    completed: usize,
    start: Instant,
) {
    let mut report = state.lock().unwrap_or_else(|e| e.into_inner());
    report.coverage.attempted = attempted;
    report.coverage.completed = completed;
    report.elapsed_ms = elapsed_ms(start);
    report.findings.append(pending);
}

async fn probe(address: SocketAddr, protocol: Protocol) -> io::Result<(PortState, &'static str)> {
    let result = match protocol {
        Protocol::Tcp => match timeout(TCP_DEADLINE, async {
            let first = TcpStream::connect(address).await;
            retry_tcp_connect(address, first).await
        })
        .await
        {
            Ok(Ok(stream)) => {
                if stream.local_addr()? == address {
                    return Ok((PortState::Inconclusive, "TCP self-connection"));
                }
                return Ok((PortState::Open, "connected"));
            }
            Ok(Err(err)) => err,
            Err(_) => return Ok((PortState::Inconclusive, "connection timed out")),
        },
        Protocol::Udp => match timeout(UDP_DEADLINE, udp_response(address)).await {
            Ok(Ok(())) => return Ok((PortState::Open, "datagram received")),
            Ok(Err(err)) => err,
            Err(_) => return Ok((PortState::OpenFiltered, "no matching reply")),
        },
    };
    match result.kind() {
        io::ErrorKind::ConnectionRefused => Ok((PortState::Closed, "connection refused")),
        io::ErrorKind::TimedOut
        | io::ErrorKind::HostUnreachable
        | io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted => {
            Ok((PortState::Inconclusive, "connection or route error"))
        }
        _ => Err(result),
    }
}

async fn retry_tcp_connect(
    address: SocketAddr,
    first: io::Result<TcpStream>,
) -> io::Result<TcpStream> {
    match first {
        // Darwin rejects a connection when the chosen source endpoint matches
        // the destination. A fresh socket can get a different source port.
        Err(err) if cfg!(target_os = "macos") && err.kind() == io::ErrorKind::InvalidInput => {
            TcpStream::connect(address).await
        }
        result => result,
    }
}

async fn udp_response(address: SocketAddr) -> io::Result<()> {
    let source = if address.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(source).await?;
    socket.connect(address).await?;
    socket.send(&[]).await?;
    let mut response = [0; 1];
    // Other empty loopback probes can reach this ephemeral socket during a full scan.
    while socket.recv(&mut response).await? == 0 {}
    Ok(())
}

async fn enrich(
    request: &ScanRequest,
    state: &Mutex<ScanReport>,
    cancel: &CancellationToken,
    start: Instant,
) {
    let open = {
        let report = state.lock().unwrap_or_else(|e| e.into_inner());
        report
            .findings
            .iter()
            .enumerate()
            .filter(|(_, row)| row.state == PortState::Open && row.protocol == Protocol::Tcp)
            .map(|(index, row)| (index, SocketAddr::new(row.address, row.port)))
            .collect::<Vec<_>>()
    };
    let mut probes = Box::pin(
        stream::iter(open)
            .map(|(index, address)| async move {
                (
                    index,
                    service::identify(
                        address,
                        &request.target,
                        request.options.version,
                        &request.options.checks,
                    )
                    .await,
                )
            })
            .buffer_unordered(16),
    );
    while let Some((index, identification)) = tokio::select! {
        biased;
        _ = cancel.cancelled() => None,
        result = probes.next() => result,
    } {
        let mut report = state.lock().unwrap_or_else(|e| e.into_inner());
        if identification.is_some() {
            report.findings[index].service = identification;
        }
        report.elapsed_ms = elapsed_ms(start);
    }
}

fn hint(protocol: Protocol, port: u16) -> Option<Service> {
    let name = match (protocol, port) {
        (Protocol::Tcp, 21) => "ftp",
        (Protocol::Tcp, 22) => "ssh",
        (Protocol::Tcp, 25 | 587) => "smtp",
        (_, 53) => "dns",
        (Protocol::Tcp, 80 | 8000 | 8080) => "http",
        (Protocol::Tcp, 443 | 8443) => "https",
        (Protocol::Tcp, 445) => "smb",
        (Protocol::Tcp, 3306) => "mysql",
        (Protocol::Tcp, 5432) => "postgresql",
        (Protocol::Tcp, 6379) => "redis",
        (Protocol::Udp, 123) => "ntp",
        _ => return None,
    };
    Some(Service {
        name: name.into(),
        confidence: Confidence::Hint,
        product: None,
        version: None,
        evidence: None,
    })
}

fn elapsed_ms(start: Instant) -> u64 {
    start.elapsed().as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn darwin_self_connect_is_retried_on_a_fresh_socket() {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = socket.local_addr().unwrap();
        let rejected = socket.connect(address).await.unwrap_err();
        assert_eq!(rejected.kind(), io::ErrorKind::InvalidInput);

        let listener = TcpListener::bind(address).await.unwrap();
        let connection = retry_tcp_connect(listener.local_addr().unwrap(), Err(rejected))
            .await
            .unwrap();
        assert_eq!(connection.peer_addr().unwrap(), address);
    }

    #[tokio::test]
    async fn inventory_distinguishes_listener_refusal_and_udp_silence() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap();
        let dropped = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed = dropped.local_addr().unwrap();
        drop(dropped);
        let udp_silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_replies = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let reply_addr = udp_replies.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            let (_, sender) = udp_replies.recv_from(&mut [0]).await.unwrap();
            udp_replies.send_to(b"fixture", sender).await.unwrap();
        });
        let (open, closed, silent, reply) = tokio::join!(
            probe(open, Protocol::Tcp),
            probe(closed, Protocol::Tcp),
            probe(udp_silent.local_addr().unwrap(), Protocol::Udp),
            probe(reply_addr, Protocol::Udp),
        );
        responder.await.unwrap();
        assert_eq!(
            [open, closed, silent, reply].map(|result| result.unwrap().0),
            [
                PortState::Open,
                PortState::Closed,
                PortState::OpenFiltered,
                PortState::Open
            ],
        );
    }

    #[tokio::test]
    async fn cancellation_marks_coverage_incomplete() {
        let request = resolve("127.0.0.1", Options::parse(&["-p-".into()]).unwrap())
            .await
            .unwrap();
        let state = Arc::new(Mutex::new(ScanReport::new(&request)));
        let cancel = CancellationToken::new();
        cancel.cancel();
        run(request, state.clone(), cancel).await;
        let report = state.lock().unwrap();
        assert_eq!(
            (
                report.status,
                report.coverage.attempted,
                report.coverage.total
            ),
            (Status::Cancelled, 0, 65535)
        );
    }
}
