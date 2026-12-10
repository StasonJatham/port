use crate::diagnostics::{TcpFingerprints, tcp_fingerprint};
use crate::metrics::{
    Outcomes, PortTiming, ScanMetrics, Traffic, UdpTiming, micros, process_usage,
};
use crate::options::{DEFAULT_VERSION_INTENSITY, Options};
use crate::report::{
    Confidence, Finding, PortState, Protocol, ScanPerformance, ScanReport, Service,
};
use crate::request::MAX_DNS_ADDRESSES;
use crate::service;
use crate::service_rules::{RuleSet, catalog::Snapshot, ports, udp::Inventory as UdpInventory};
use futures_util::{StreamExt, stream};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{UdpSocket, lookup_host};
use tokio::time::{interval, sleep_until, timeout};
use tokio_util::sync::CancellationToken;

mod tcp;

const REPORT_INTERVAL: Duration = Duration::from_millis(75);

pub use crate::request::ScanRequest;

const MISSING_FINGERPRINTS: &str = "Service fingerprints are required. Run port update.";

pub async fn resolve(input: &str, options: Options) -> Result<ScanRequest, String> {
    let mut request = resolve_target(input, options).await?;
    request
        .options
        .pin_catalog(Options::service_match_cache)
        .await
        .map_err(|error| error.to_string())?;
    request
        .options
        .resolve_ports()
        .await
        .map_err(|error| error.to_string())?;
    request.validate_scope()?;
    request
        .options
        .prepare_inventory()
        .await
        .map_err(|error| error.to_string())?;
    if request.options.needs_service_rules() && request.options.service_rules.is_none() {
        let path = Options::service_match_cache().ok_or(MISSING_FINGERPRINTS)?;
        let prepare_tcp = !request.options.tcp.is_empty();
        let directory = request.options.catalog_directory.clone();
        request.options.service_rules = Some(
            tokio::task::spawn_blocking(move || {
                RuleSet::refresh(&path, directory.as_ref(), None, prepare_tcp)
            })
            .await
            .map_err(|error| error.to_string())?
            .map_err(|error| format!("{MISSING_FINGERPRINTS} {error}"))?,
        );
    }
    normalize_options(&mut request.options);
    Ok(request)
}

pub(crate) async fn resolve_target(input: &str, options: Options) -> Result<ScanRequest, String> {
    let literal = input.parse::<IpAddr>().ok();
    let range = if literal.is_none() {
        ipv4_range(input)?
    } else {
        None
    };
    let (target, mut addresses) = if let Some(ip) = literal {
        (ip.to_string(), vec![ip])
    } else if let Some((first, end)) = range {
        let [a, b, c, start] = first.octets();
        let target = if start == end {
            first.to_string()
        } else {
            format!("{first}-{end}")
        };
        let addresses = (start..=end)
            .map(|last| IpAddr::V4(Ipv4Addr::new(a, b, c, last)))
            .collect();
        (target, addresses)
    } else {
        let target = hostname(input)?;
        let addresses = timeout(Duration::from_secs(3), lookup_host((input, 0)))
            .await
            .map_err(|_| format!("DNS lookup for {input:?} timed out. Check your DNS connection."))?
            .map_err(|_| {
                format!(
                    "Could not resolve hostname {input:?} to an IP address. Check the hostname and your DNS settings."
                )
            })?
            .map(|addr| addr.ip())
            .collect();
        (target, addresses)
    };
    addresses.retain(|ip| ip.is_ipv6() == options.ipv6);
    addresses.sort_unstable();
    addresses.dedup();
    if addresses.is_empty() {
        let family = if options.ipv6 { "IPv6" } else { "IPv4" };
        return Err(format!("target has no {family} address"));
    }
    if literal.is_none() && range.is_none() && addresses.len() > MAX_DNS_ADDRESSES {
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

fn ipv4_range(input: &str) -> Result<Option<(Ipv4Addr, u8)>, String> {
    let Some((first, end)) = input.split_once('-') else {
        return Ok(None);
    };
    let Ok(first) = first.parse::<Ipv4Addr>() else {
        return Ok(None);
    };
    if !end
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'-')
    {
        return Ok(None);
    }
    let end = end
        .parse::<u8>()
        .ok()
        .filter(|&end| end >= first.octets()[3])
        .ok_or("invalid IPv4 range. Use an end octet from the start through 255.")?;
    Ok(Some((first, end)))
}

pub(crate) fn normalize_options(options: &mut Options) {
    if !options.needs_service_rules() {
        options.version_intensity = DEFAULT_VERSION_INTENSITY;
    }
    if options.all_service_ports && !options.has_service_exclusions() {
        options.all_service_ports = false;
    }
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
        return Err("provide a hostname, IP address, or IPv4 range".into());
    }
    Ok(name.to_ascii_lowercase())
}

pub async fn run(request: ScanRequest, state: Arc<Mutex<ScanReport>>, cancel: CancellationToken) {
    run_with_closed(request, state, cancel, true).await;
}

pub async fn run_with_closed(
    request: ScanRequest,
    state: Arc<Mutex<ScanReport>>,
    cancel: CancellationToken,
    keep_closed: bool,
) {
    run_job(request, state, cancel, keep_closed, None, 1).await;
}

pub async fn run_with_performance(
    request: ScanRequest,
    state: Arc<Mutex<ScanReport>>,
    cancel: CancellationToken,
) -> ScanPerformance {
    let metrics = Arc::new(ScanMetrics::summary_only());
    let cpu_start = process_usage().cpu_us;
    run_job(request, state, cancel, true, Some(metrics.clone()), 1).await;
    let usage = process_usage();
    let progress = metrics.progress();
    ScanPerformance {
        outcomes: progress.outcomes,
        elapsed_us: progress.elapsed_us,
        discovery_us: progress.discovery_us,
        cpu_us: usage
            .cpu_us
            .zip(cpu_start)
            .map(|(now, start)| now.saturating_sub(start)),
        peak_rss_bytes: usage.peak_rss_bytes,
    }
}

pub(crate) async fn run_job(
    request: ScanRequest,
    state: Arc<Mutex<ScanReport>>,
    cancel: CancellationToken,
    keep_closed: bool,
    metrics: Option<Arc<ScanMetrics>>,
    socket_budget_divisor: usize,
) {
    let start = Instant::now();
    if let Some(metrics) = &metrics {
        metrics.progress().started = Some(start);
    }
    let request = Arc::new(request);
    let result = if let Some(limit) = request.options.host_timeout {
        let timed_cancel = cancel.child_token();
        let scan = run_scan(
            &request,
            &state,
            &timed_cancel,
            start,
            keep_closed,
            metrics.as_ref(),
            socket_budget_divisor,
        );
        tokio::pin!(scan);
        tokio::select! {
            biased;
            _ = sleep_until((start + limit).into()) => {
                timed_cancel.cancel();
                match scan.await {
                    Ok(()) if !cancel.is_cancelled() => Err("Target scan exceeded --host-timeout".into()),
                    result => result,
                }
            }
            result = &mut scan => result,
        }
    } else {
        run_scan(
            &request,
            &state,
            &cancel,
            start,
            keep_closed,
            metrics.as_ref(),
            socket_budget_divisor,
        )
        .await
    };
    let mut report = state.lock().unwrap_or_else(|e| e.into_inner());
    let elapsed = start.elapsed();
    if let Some(metrics) = metrics {
        metrics.progress().elapsed_us = Some(micros(elapsed));
    }
    report.finish(result, cancel.is_cancelled(), elapsed);
}

async fn run_scan(
    request: &Arc<ScanRequest>,
    state: &Arc<Mutex<ScanReport>>,
    cancel: &CancellationToken,
    start: Instant,
    keep_closed: bool,
    metrics: Option<&Arc<ScanMetrics>>,
    socket_budget_divisor: usize,
) -> Result<(), String> {
    let rules = if request.options.needs_service_rules() {
        Some(
            request
                .options
                .service_rules
                .as_ref()
                .ok_or(MISSING_FINGERPRINTS)?,
        )
    } else {
        None
    };
    let budget = crate::request::socket_budget()
        .map_err(|e| format!("cannot read socket budget: {e}"))?
        / socket_budget_divisor;
    if budget == 0 {
        return Err("descriptor limit is too low to open scan sockets".into());
    }
    let discovery = discover(
        request,
        state,
        cancel,
        start,
        budget,
        keep_closed,
        metrics.cloned(),
    )
    .await;
    if let Some(metrics) = metrics {
        metrics.progress().discovery_us = Some(micros(start.elapsed()));
    }
    let fingerprints = discovery?;
    if !cancel.is_cancelled()
        && !request.options.tcp.is_empty()
        && let Some(rules) = rules
    {
        let phase_start = metrics.map(|_| Instant::now());
        let result = enrich(
            request,
            rules,
            state,
            cancel,
            start,
            budget,
            metrics.map(Arc::as_ref),
        )
        .await;
        if let (Some(metrics), Some(phase_start)) = (metrics, phase_start) {
            metrics.progress().service_us = Some(micros(phase_start.elapsed()));
        }
        result?;
    }
    if !cancel.is_cancelled() && (request.options.os || request.options.traceroute) {
        let phase_start = metrics.map(|_| Instant::now());
        crate::diagnostics::collect(request, state, fingerprints, cancel).await;
        if let (Some(metrics), Some(phase_start)) = (metrics, phase_start) {
            metrics.progress().diagnostics_us = Some(micros(phase_start.elapsed()));
        }
    }
    if request.options.version && !cancel.is_cancelled() {
        apply_service_names(state, cancel, request.options.catalog_directory.clone()).await?;
    }
    Ok(())
}

async fn apply_service_names(
    state: &Mutex<ScanReport>,
    cancel: &CancellationToken,
    catalog_directory: Option<Snapshot>,
) -> Result<(), String> {
    let has_unknown = state
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .findings
        .iter()
        .any(|row| row.state == PortState::Open && row.service.is_none());
    if !has_unknown {
        return Ok(());
    }
    let task = tokio::task::spawn_blocking(move || ports::load(catalog_directory.as_deref()));
    let catalog = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Ok(()),
        result = task => result.map_err(|error| error.to_string())?.map_err(|error| error.to_string())?,
    };
    let mut report = state.lock().unwrap_or_else(|error| error.into_inner());
    for row in &mut report.findings {
        if row.state == PortState::Open
            && row.service.is_none()
            && let Some(name) = catalog.service_name(row.port, row.protocol)
            && name != "unknown"
        {
            row.service = Some(Service {
                name: name.to_owned(),
                confidence: Confidence::Hint,
                product: None,
                version: None,
                evidence: Some("Nmap service catalog (port registration)".into()),
                fingerprint: None,
            });
        }
    }
    Ok(())
}

async fn discover(
    request: &Arc<ScanRequest>,
    state: &Arc<Mutex<ScanReport>>,
    cancel: &CancellationToken,
    start: Instant,
    budget: usize,
    keep_closed: bool,
    metrics: Option<Arc<ScanMetrics>>,
) -> Result<Option<TcpFingerprints>, String> {
    let spacing =
        request
            .options
            .scan_delay
            .max(request.options.max_rate.map_or(Duration::ZERO, |rate| {
                Duration::from_nanos(1_000_000_000_u64.div_ceil(u64::from(rate.get())))
            }));
    let mut progress = Discovery {
        state: Arc::clone(state),
        start,
        keep_closed,
        open_only: request.options.open_only,
        pending: Vec::with_capacity(64),
        pending_timings: Vec::new(),
        outcomes: Outcomes::default(),
        metrics: metrics.clone(),
        attempted: 0,
        completed: 0,
        tcp_fingerprints: request.options.os.then(TcpFingerprints::new),
        pacing: (!spacing.is_zero()).then_some(Pacer {
            next: start,
            spacing,
        }),
    };
    if !request.options.tcp.is_empty() && !cancel.is_cancelled() {
        progress = tcp::discover(Arc::clone(request), progress, cancel, budget).await?;
    }
    if request.options.udp.is_empty() || cancel.is_cancelled() {
        return Ok(progress.tcp_fingerprints);
    }

    let attempted = AtomicUsize::new(progress.attempted);
    let ports = &request.options.udp;
    let options = &request.options;
    let traffic = metrics
        .as_ref()
        .filter(|metrics| !metrics.summary_only)
        .map(|metrics| &metrics.traffic);
    let pacing = progress.pacing.take().map(tokio::sync::Mutex::new);
    let endpoints = (0..request.addresses.len() * ports.len()).map(|index| {
        SocketAddr::new(
            request.addresses[index / ports.len()],
            ports[index % ports.len()],
        )
    });
    let mut probes = Box::pin(
        stream::iter(endpoints)
            .map(|address| {
                let attempted = &attempted;
                let pacing = pacing.as_ref();
                async move {
                    let mut measurement = None;
                    let result = udp_probe(
                        address,
                        options,
                        attempted,
                        pacing,
                        traffic,
                        &mut measurement,
                    )
                    .await;
                    let timing = measurement.map(|measurement| measurement.finish(address));
                    (address, result, timing)
                }
            })
            .buffer_unordered(budget.min(64)),
    );
    let mut ticker = interval(REPORT_INTERVAL);
    loop {
        let next = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = ticker.tick() => {
                progress.attempted = attempted.load(Ordering::Relaxed);
                progress.publish();
                continue;
            }
            next = probes.next() => next,
        };
        let Some((address, outcome, timing)) = next else {
            break;
        };
        progress.attempted = attempted.load(Ordering::Relaxed);
        match outcome {
            Ok((outcome, service)) => {
                progress.record(address, Protocol::Udp, outcome, service, timing)
            }
            Err(err) => {
                progress.publish();
                return Err(format!("udp probe for {address} failed: {err}"));
            }
        }
    }
    progress.attempted = attempted.load(Ordering::Relaxed);
    progress.publish();
    Ok(progress.tcp_fingerprints)
}

type Outcome = (PortState, &'static str);

struct Pacer {
    next: Instant,
    spacing: Duration,
}

struct Discovery {
    state: Arc<Mutex<ScanReport>>,
    start: Instant,
    keep_closed: bool,
    open_only: bool,
    pending: Vec<Finding>,
    pending_timings: Vec<PortTiming>,
    outcomes: Outcomes,
    metrics: Option<Arc<ScanMetrics>>,
    attempted: usize,
    completed: usize,
    tcp_fingerprints: Option<TcpFingerprints>,
    pacing: Option<Pacer>,
}

impl Discovery {
    fn sample_tcp(&mut self, stream: &mio::net::TcpStream, address: SocketAddr) {
        if let Some(fingerprints) = &mut self.tcp_fingerprints {
            let sample = fingerprints.entry(address.ip()).or_default();
            if sample.is_none() {
                *sample = tcp_fingerprint::sample(stream, address.port());
            }
        }
    }

    fn record(
        &mut self,
        address: SocketAddr,
        protocol: Protocol,
        (state, reason): Outcome,
        service: Option<Service>,
        timing: Option<PortTiming>,
    ) {
        self.completed += 1;
        if self.metrics.is_some() {
            self.outcomes.record(state);
        }
        let open = state == PortState::Open;
        if open || (!self.open_only && (self.keep_closed || state != PortState::Closed)) {
            self.pending_timings.extend(timing);
            self.pending.push(Finding {
                address: address.ip(),
                protocol,
                port: address.port(),
                state,
                reason,
                service,
            });
        }
        if self.pending.len() >= 64 {
            self.publish();
        }
    }

    fn publish(&mut self) {
        let mut report = self.state.lock().unwrap_or_else(|e| e.into_inner());
        report.coverage.attempted = self.attempted;
        report.coverage.completed = self.completed;
        report.elapsed_ms = elapsed_ms(self.start);
        report.findings.append(&mut self.pending);
        if let Some(metrics) = &self.metrics {
            let mut progress = metrics.progress();
            progress.outcomes = self.outcomes;
            progress.timings.append(&mut self.pending_timings);
        }
    }
}

fn classify_error(result: io::Error) -> io::Result<Outcome> {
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

async fn udp_probe(
    address: SocketAddr,
    options: &Options,
    attempted: &AtomicUsize,
    pacing: Option<&tokio::sync::Mutex<Pacer>>,
    traffic: Option<&Traffic>,
    measurement: &mut Option<UdpTiming>,
) -> io::Result<(Outcome, Option<Service>)> {
    let inventories = options
        .service_rules
        .iter()
        .flat_map(|rules| {
            rules
                .udp_probes(address.port(), options.all_service_ports)
                .map(move |inventory| (rules, inventory))
        })
        .collect::<Vec<_>>();
    let slots = inventories.len().max(1);
    let wait = options.udp_timeout / slots as u32;
    let open = (PortState::Open, "datagram received");
    let mut received = false;
    let mut best: Option<Service> = None;
    let mut first_attempt = true;
    for retries in (0..=options.max_retries).rev() {
        for inventory in inventories
            .iter()
            .copied()
            .map(Some)
            .chain(std::iter::once(None))
            .take(slots)
        {
            if inventory.is_some_and(|(_, probe)| {
                !probe.eligible(
                    options.version_intensity,
                    best.as_ref().map(|service| service.name.as_str()),
                )
            }) {
                continue;
            }
            if let Some(pacing) = pacing {
                let mut pacing = pacing.lock().await;
                if pacing.next > Instant::now() {
                    sleep_until(pacing.next.into()).await;
                }
                pacing.next = Instant::now() + pacing.spacing;
            }
            if first_attempt {
                attempted.fetch_add(1, Ordering::Relaxed);
                first_attempt = false;
            }
            if traffic.is_some() {
                measurement
                    .get_or_insert_with(|| UdpTiming {
                        started: Instant::now(),
                        attempts: 0,
                        matching: None,
                    })
                    .attempts += 1;
            }
            match timeout(
                wait,
                udp_response(address, inventory, traffic, &mut received, measurement),
            )
            .await
            {
                Ok(Ok(service)) => {
                    if service
                        .as_ref()
                        .is_some_and(|item| item.confidence == Confidence::Observed)
                    {
                        return Ok((open, service));
                    }
                    best = best.or(service);
                }
                Ok(Err(error)) if retries > 0 && error.kind() == io::ErrorKind::TimedOut => {}
                Ok(Err(error)) => {
                    let outcome = classify_error(udp_error(error))?;
                    return Ok(if received {
                        (open, best)
                    } else {
                        (outcome, None)
                    });
                }
                Err(_) => {}
            }
        }
        if received {
            return Ok((open, best));
        }
    }
    Ok(((PortState::OpenFiltered, "no matching reply"), None))
}

fn udp_error(error: io::Error) -> io::Error {
    #[cfg(windows)]
    if error.raw_os_error() == Some(windows_sys::Win32::Networking::WinSock::WSAECONNRESET) {
        return io::ErrorKind::ConnectionRefused.into();
    }
    error
}

async fn udp_response(
    address: SocketAddr,
    inventory: Option<(&Arc<RuleSet>, UdpInventory<'_>)>,
    traffic: Option<&Traffic>,
    received: &mut bool,
    measurement: &mut Option<UdpTiming>,
) -> io::Result<Option<Service>> {
    let source = if address.is_ipv6() {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    };
    let socket = UdpSocket::bind(SocketAddr::new(source, 0)).await?;
    socket.connect(address).await?;
    let mut basic = [0; 1];
    let mut inventory_buffer;
    let response: &mut [u8] = if let Some((_, inventory)) = inventory {
        let sent = socket.send(inventory.request()).await?;
        if let Some(traffic) = traffic {
            traffic.sent(sent);
        }
        inventory_buffer = vec![0; 2048];
        &mut inventory_buffer
    } else {
        socket.send(&[]).await?;
        &mut basic
    };
    loop {
        match socket.recv(response).await {
            Ok(0) => {}
            Ok(size) => {
                *received = true;
                if let Some(traffic) = traffic {
                    traffic.received(size);
                }
                return Ok(match inventory {
                    Some((rules, probe)) => {
                        let started = measurement.is_some().then(Instant::now);
                        let service = rules.identify_udp_response(probe, &response[..size]).await;
                        if let (Some(timing), Some(started)) = (measurement, started) {
                            *timing.matching.get_or_insert(Duration::ZERO) += started.elapsed();
                        }
                        service
                    }
                    None => None,
                });
            }
            #[cfg(windows)]
            Err(err)
                if err.raw_os_error()
                    == Some(windows_sys::Win32::Networking::WinSock::WSAEMSGSIZE) =>
            {
                *received = true;
                return Ok(None);
            }
            Err(err) => return Err(err),
        }
    }
}

async fn enrich(
    request: &ScanRequest,
    rules: &Arc<RuleSet>,
    state: &Mutex<ScanReport>,
    cancel: &CancellationToken,
    start: Instant,
    budget: usize,
    metrics: Option<&ScanMetrics>,
) -> Result<(), String> {
    let metrics = metrics.filter(|metrics| !metrics.summary_only);
    let target = request.target.as_str();
    let range_target = ipv4_range(target).is_ok_and(|range| range.is_some());
    let open = {
        let report = state.lock().unwrap_or_else(|e| e.into_inner());
        report
            .findings
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                row.state == PortState::Open
                    && row.protocol == Protocol::Tcp
                    && request.options.service_allowed(row.port)
            })
            .map(|(index, row)| (index, SocketAddr::new(row.address, row.port)))
            .collect::<Vec<_>>()
    };
    let mut probes = Box::pin(
        stream::iter(open)
            .map(|(index, address)| async move {
                let phase_start = metrics.map(|_| Instant::now());
                let endpoint_target = range_target.then(|| address.ip().to_string());
                let identification = service::identify(
                    address,
                    endpoint_target.as_deref().unwrap_or(target),
                    rules,
                    request.options.explicit_http(address.port()),
                    &request.options.http_scripts,
                    metrics.map(|metrics| &metrics.traffic),
                    request.options.version_intensity,
                )
                .await;
                (
                    index,
                    address,
                    identification,
                    phase_start.map(|start| micros(start.elapsed())),
                )
            })
            .buffer_unordered(budget.min(64)),
    );
    while let Some((index, address, identification, service_us)) = tokio::select! {
        biased;
        _ = cancel.cancelled() => None,
        result = probes.next() => result,
    } {
        let identification =
            identification.map_err(|err| format!("service probe for {address} failed: {err}"))?;
        let mut report = state.lock().unwrap_or_else(|e| e.into_inner());
        if identification.is_some() {
            report.findings[index].service = identification;
        }
        if let Some(metrics) = metrics
            && let Some(timing) = metrics.progress().timings.get_mut(index)
        {
            timing.service_us = service_us;
        }
        report.elapsed_ms = elapsed_ms(start);
    }
    Ok(())
}

fn elapsed_ms(start: Instant) -> u64 {
    start.elapsed().as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Status;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn resolves_ipv4_ranges_and_keeps_scan_limits() {
        let options = Options::parse(&[]).unwrap();
        let range = resolve_target("192.0.2.10-23", options.clone())
            .await
            .unwrap();
        let expected: Vec<_> = (10..=23)
            .map(|octet| IpAddr::from([192, 0, 2, octet]))
            .collect();
        assert_eq!(range.addresses, expected);
        assert_eq!(
            resolve_target("192.0.2.10-10", options.clone())
                .await
                .unwrap(),
            resolve_target("192.0.2.10", options.clone()).await.unwrap()
        );
        for invalid in [
            "192.0.2.10-9",
            "192.0.2.10-256",
            "192.0.2.10-12-13",
            "0.0.0.0-1",
        ] {
            assert!(resolve_target(invalid, options.clone()).await.is_err());
        }
        assert_eq!(ipv4_range("192.0.2.10-backup"), Ok(None));
        let ipv6 = Options::parse(&["-6".into()]).unwrap();
        assert!(resolve_target("192.0.2.10-23", ipv6).await.is_err());
        let full = Options::parse(&["-sT".into(), "-sU".into(), "-p-".into()]).unwrap();
        let large_scan = resolve_target("192.0.2.10-23", full).await.unwrap();
        assert!(large_scan.validate_scope().is_err());
    }

    #[test]
    fn udp_only_inventory_keeps_catalog_lookup_without_probe_rules() {
        let mut options =
            Options::parse(&["-sU".into(), "-sV".into(), "-p".into(), "9999".into()]).unwrap();
        assert!(!options.needs_service_rules());
        normalize_options(&mut options);
        assert!(options.version);
    }

    #[tokio::test]
    async fn udp_dns_probe_reads_inventory_versions_from_cached_matches() {
        use std::io::Write;

        let mut file = tempfile::NamedTempFile::new().unwrap();
        let source = r"Probe TCP NULL q||
match fixture m|^Fixture|
Probe UDP DNSVersionBindReq q|\0\x06\x01\0\0\x01\0\0\0\0\0\0\x07version\x04bind\0\0\x10\0\x03|
ports 1967
match domain m|Fixture DNS ([0-9.]+)| p/Fixture DNS/ v/$1/
";
        file.write_all(source.as_bytes()).unwrap();
        let rules = Arc::new(RuleSet::read(file.path()).unwrap());
        let probe = rules.udp_probes(1967, false).next().unwrap();
        let request = probe.request();
        let sent = request.len() as u64;
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let socket = UdpSocket::bind(bind).await.unwrap();
            let address = socket.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let mut query = [0; 512];
                let (length, client) = socket.recv_from(&mut query).await.unwrap();
                assert_eq!(&query[..length], request);
                let mut reply = query[..length].to_vec();
                reply[2] |= 0x80;
                reply[7] = 1;
                reply.extend_from_slice(b"\xc0\x0c\0\x10\0\x03\0\0\0\0\0\x10\x0fFixture DNS 2.4");
                socket.send_to(&reply, client).await.unwrap();
                reply.len() as u64
            });
            let traffic = Traffic::default();
            let mut received = false;
            let mut measurement = Some(UdpTiming {
                started: Instant::now(),
                attempts: 1,
                matching: None,
            });
            let service = timeout(
                Duration::from_secs(1),
                udp_response(
                    address,
                    Some((&rules, probe)),
                    Some(&traffic),
                    &mut received,
                    &mut measurement,
                ),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            assert!(received);
            assert_eq!(service.name, "domain");
            assert_eq!(service.product.as_deref(), Some("Fixture DNS"));
            assert_eq!(service.version.as_deref(), Some("2.4"));
            assert!(measurement.unwrap().finish(address).service_us.is_some());
            assert_eq!(traffic.totals(), (sent, server.await.unwrap()));
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn darwin_self_connect_is_retried_on_a_fresh_socket() {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = socket.local_addr().unwrap();
        let rejected = socket.connect(address).await.unwrap_err();
        assert_eq!(rejected.kind(), io::ErrorKind::InvalidInput);

        let listener = TcpListener::bind(address).await.unwrap();
        let address = listener.local_addr().unwrap();
        assert!(tcp::retry_connect(address, Err(rejected)).is_ok());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn os_scan_reports_one_tcp_fingerprint_per_address() {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ports = [
            first.local_addr().unwrap().port(),
            second.local_addr().unwrap().port(),
        ];
        let matches = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(matches.path(), "match fixture m|^Fixture|\n").unwrap();
        let mut options = Options::parse(&[
            "-O".into(),
            "-p".into(),
            format!("{},{}", ports[0], ports[1]),
        ])
        .unwrap();
        options.service_rules = Some(Arc::new(RuleSet::read(matches.path()).unwrap()));
        let request = resolve("127.0.0.1", options).await.unwrap();
        let state = Arc::new(Mutex::new(ScanReport::new(&request)));
        run(request, Arc::clone(&state), CancellationToken::new()).await;
        let report = state.lock().unwrap();
        assert_eq!(report.status, Status::Completed);
        assert_eq!(report.coverage.completed, 2);
        assert_eq!(report.host_diagnostics.len(), 1);
        let diagnostic = &report.host_diagnostics[0];
        let fingerprint = diagnostic.tcp_fingerprint.as_ref().unwrap();
        assert!(ports.contains(&fingerprint.port));
        assert!(fingerprint.send_mss > 0);
        assert!(fingerprint.sack.is_some());
        assert_eq!(diagnostic.os.as_ref().unwrap().family, "macOS");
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
        let silent = udp_silent.local_addr().unwrap();
        let selection = format!(
            "T:{},{},U:{},{}",
            open.port(),
            closed.port(),
            silent.port(),
            reply_addr.port()
        );
        let request = resolve(
            "127.0.0.1",
            Options::parse(&["-sT".into(), "-sU".into(), "-p".into(), selection]).unwrap(),
        )
        .await
        .unwrap();
        let state = Arc::new(Mutex::new(ScanReport::new(&request)));
        run(request, Arc::clone(&state), CancellationToken::new()).await;
        responder.await.unwrap();
        let report = state.lock().unwrap();
        assert_eq!(report.status, Status::Completed);
        assert_eq!(
            (report.coverage.attempted, report.coverage.completed),
            (4, 4)
        );
        for (address, protocol, expected) in [
            (open, Protocol::Tcp, PortState::Open),
            (closed, Protocol::Tcp, PortState::Closed),
            (silent, Protocol::Udp, PortState::OpenFiltered),
            (reply_addr, Protocol::Udp, PortState::Open),
        ] {
            assert!(report.findings.iter().any(|row| row.port == address.port()
                && row.protocol == protocol
                && row.state == expected));
        }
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

    #[tokio::test]
    async fn host_timeout_preserves_partial_coverage_and_stops_paced_tcp_work() {
        let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_port = a.local_addr().unwrap().port();
        let b_port = b.local_addr().unwrap().port();
        let request = resolve(
            "127.0.0.1",
            Options::parse(&[
                "-p".into(),
                format!("{a_port},{b_port}"),
                "--scan-delay=2s".into(),
                "--host-timeout=0.25".into(),
            ])
            .unwrap(),
        )
        .await
        .unwrap();
        let state = Arc::new(Mutex::new(ScanReport::new(&request)));
        let cancel = CancellationToken::new();
        timeout(
            Duration::from_secs(1),
            run(request, Arc::clone(&state), cancel.clone()),
        )
        .await
        .unwrap();
        assert!(!cancel.is_cancelled());
        let report = state.lock().unwrap();
        assert_eq!(report.status, Status::Failed);
        assert_eq!(report.coverage.total, 2);
        assert_eq!(report.coverage.attempted, 1);
        assert_eq!(report.coverage.completed, 1);
        assert_eq!(report.findings[0].port, a_port.min(b_port));
        assert_eq!(report.findings[0].state, PortState::Open);
        assert!(
            report
                .error
                .as_ref()
                .unwrap()
                .message
                .contains("--host-timeout")
        );
    }

    #[tokio::test]
    async fn scan_delay_spaces_tcp_and_udp_discovery() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let request = resolve(
            "127.0.0.1",
            Options::parse(&[
                "-sT".into(),
                "-sU".into(),
                "-p".into(),
                format!(
                    "T:{},U:{}",
                    tcp.local_addr().unwrap().port(),
                    udp.local_addr().unwrap().port()
                ),
                "--max-rate=100".into(),
                "--scan-delay=100ms".into(),
                "--host-timeout=0".into(),
            ])
            .unwrap(),
        )
        .await
        .unwrap();
        let state = Arc::new(Mutex::new(ScanReport::new(&request)));
        let scan = run(request, Arc::clone(&state), CancellationToken::new());
        let observe = async {
            let _ = tcp.accept().await.unwrap();
            let first = Instant::now();
            let (_, sender) = udp.recv_from(&mut [0]).await.unwrap();
            let spacing = first.elapsed();
            udp.send_to(b"fixture", sender).await.unwrap();
            spacing
        };
        let (_, spacing) = timeout(Duration::from_secs(1), async {
            tokio::join!(scan, observe)
        })
        .await
        .unwrap();
        assert!(spacing >= Duration::from_millis(75));
        let report = state.lock().unwrap();
        assert_eq!(report.status, Status::Completed);
        assert_eq!(report.coverage.completed, 2);
        assert!(
            report
                .findings
                .iter()
                .all(|finding| finding.state == PortState::Open)
        );
    }

    #[tokio::test]
    async fn udp_retries_respect_pacing_and_count_one_endpoint() {
        let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        let responder = tokio::spawn(async move {
            listener.recv_from(&mut [0]).await.unwrap();
            let first = Instant::now();
            let (_, sender) = listener.recv_from(&mut [0]).await.unwrap();
            let separation = first.elapsed();
            listener.send_to(b"fixture", sender).await.unwrap();
            separation
        });
        let request = resolve(
            "127.0.0.1",
            Options::parse(&[
                "-sU".into(),
                "-p".into(),
                port,
                "--udp-timeout=40ms".into(),
                "--max-retries=1".into(),
                "--max-rate=10".into(),
            ])
            .unwrap(),
        )
        .await
        .unwrap();
        let report = Arc::new(Mutex::new(ScanReport::new(&request)));
        run(request, Arc::clone(&report), CancellationToken::new()).await;
        let spacing = timeout(Duration::from_secs(1), responder)
            .await
            .unwrap()
            .unwrap();
        assert!(spacing >= Duration::from_millis(75));
        let report = report.lock().unwrap();
        assert_eq!(report.status, Status::Completed);
        assert_eq!(report.coverage.attempted, 1);
        assert_eq!(report.coverage.completed, 1);
        assert_eq!(report.findings[0].state, PortState::Open);
    }

    #[tokio::test]
    async fn tcp_pacing_continues_after_inline_discovery() {
        let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a_port = a.local_addr().unwrap().port();
        let b_port = b.local_addr().unwrap().port();
        let (first, second) = if a_port < b_port { (a, b) } else { (b, a) };
        let request = resolve(
            "127.0.0.1",
            Options::parse(&[
                "-p".into(),
                format!("{a_port},{b_port}"),
                "--max-rate=10".into(),
            ])
            .unwrap(),
        )
        .await
        .unwrap();
        let report = Arc::new(Mutex::new(ScanReport::new(&request)));
        let scan = tokio::spawn(run(request, Arc::clone(&report), CancellationToken::new()));
        let (_, spacing) = timeout(Duration::from_secs(2), async {
            tokio::join!(scan, async {
                first.accept().await.unwrap();
                let first = Instant::now();
                second.accept().await.unwrap();
                first.elapsed()
            })
        })
        .await
        .unwrap();
        assert!(spacing >= Duration::from_millis(75));
        let report = report.lock().unwrap();
        assert_eq!(report.status, Status::Completed);
        assert_eq!(report.coverage.completed, 2);
    }
}
