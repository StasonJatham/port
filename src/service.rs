use crate::options::Check;
use crate::report::{Confidence, Service};
use crate::service_rules::RuleSet;
use sha2::{Digest, Sha256};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_native_tls::{TlsConnector, TlsStream, native_tls};

mod tcp;
mod udp;

pub(crate) use udp::{probe_udp, supports_udp_probe};

const SERVICE_DEADLINE: Duration = Duration::from_secs(2);
const GREETING_WAIT: Duration = Duration::from_millis(150);
const GREETING_BYTES: u64 = 512;
const HEADER_BYTES: u64 = 8192;

pub(crate) async fn identify(
    address: SocketAddr,
    host: &str,
    version: bool,
    checks: &[Check],
    rules: Option<&RuleSet>,
) -> io::Result<Option<Service>> {
    let headers = version || checks.contains(&Check::HttpHeaders);
    let greetings = version || checks.contains(&Check::SshGreeting);
    timeout(SERVICE_DEADLINE, async {
        let host = safe_host(host, address.ip());
        match address.port() {
            443 | 8443 | 9443 if headers => return identify_tls(address, &host, true).await,
            465 | 636 | 853 | 993 | 995 if version => {
                return identify_tls(address, &host, false).await;
            }
            _ => {}
        }

        let http = headers
            && matches!(
                address.port(),
                80 | 3000 | 5000 | 8000 | 8008 | 8080 | 8081 | 8888
            );
        if !http && !greetings {
            return Ok(None);
        }
        let Some(stream) = open(address).await? else {
            return Ok(None);
        };
        let mut stream = BufReader::new(stream);
        if version && tcp::has_check(address.port()) {
            return Ok(tcp::identify(stream, address.port()).await.ok().flatten());
        }
        let mut hint = None;
        if greetings {
            let mut line = Vec::new();
            let mut limited = (&mut stream).take(GREETING_BYTES);
            let _ = timeout(GREETING_WAIT, limited.read_until(b'\n', &mut line)).await;
            if line.ends_with(b"\n") {
                hint = rules.and_then(|rules| rules.identify_tcp(&line));
                if hint
                    .as_ref()
                    .is_some_and(|service| service.confidence == Confidence::Observed)
                {
                    return Ok(hint);
                }
                if let Some(service) = parse_greeting(&line, version) {
                    return Ok(Some(service));
                }
            }
        }
        if http {
            return Ok(read_http(stream, address, &host, "http")
                .await
                .ok()
                .flatten()
                .or(hint));
        }
        Ok(hint)
    })
    .await
    .unwrap_or(Ok(None))
}

async fn open(address: SocketAddr) -> io::Result<Option<TcpStream>> {
    match TcpStream::connect(address).await {
        Ok(stream) => Ok(Some(stream)),
        Err(err) if socket_exhausted(&err) => Err(err),
        Err(_) => Ok(None),
    }
}

fn socket_exhausted(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::OutOfMemory | io::ErrorKind::AddrNotAvailable
    ) {
        return true;
    }
    #[cfg(unix)]
    return matches!(
        err.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS)
    );
    #[cfg(windows)]
    {
        use windows_sys::Win32::Networking::WinSock::{WSAEMFILE, WSAENOBUFS};
        return matches!(err.raw_os_error(), Some(WSAEMFILE | WSAENOBUFS));
    }
    #[cfg(not(any(unix, windows)))]
    false
}

fn safe_host(host: &str, address: IpAddr) -> String {
    if !host.is_empty()
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b':'))
    {
        return host.to_owned();
    }
    address.to_string()
}

fn observed(name: &str, evidence: String) -> Service {
    Service {
        name: name.into(),
        confidence: Confidence::Observed,
        product: None,
        version: None,
        evidence: Some(evidence),
    }
}

fn clean(bytes: &[u8]) -> String {
    bytes
        .iter()
        .filter(|&&byte| byte.is_ascii_graphic() || byte == b' ')
        .take(256)
        .map(|&byte| char::from(byte))
        .collect()
}

fn parse_greeting(line: &[u8], version_scan: bool) -> Option<Service> {
    let ssh_banner = line.starts_with(b"SSH-");
    let mail_or_file = line.starts_with(b"220 ") || line.starts_with(b"220-");
    if version_scan && let Some(service) = tcp::parse_banner(line) {
        return Some(service);
    }
    let line = clean(line);
    if ssh_banner
        && let Some((protocol, software)) = line
            .strip_prefix("SSH-")
            .and_then(|line| line.split_once('-'))
    {
        let software = software.split_whitespace().next()?;
        if matches!(protocol, "2.0" | "1.99" | "1.5") {
            let mut service = observed("ssh", line.clone());
            set_product(&mut service, software, ['_', '-']);
            return Some(service);
        }
    }
    if version_scan && mail_or_file {
        return tcp::mail_banner(line);
    }
    None
}

fn set_product<const N: usize>(service: &mut Service, token: &str, delimiters: [char; N]) {
    if let Some((product, version)) = token.split_once(delimiters)
        && !product.is_empty()
        && version.starts_with(|c: char| c.is_ascii_digit())
    {
        service.product = Some(product.into());
        service.version = Some(version.into());
    } else {
        service.product = Some(token.into());
    }
}

async fn read_http(
    mut stream: impl AsyncBufRead + AsyncWrite + Unpin,
    address: SocketAddr,
    host: &str,
    name: &str,
) -> io::Result<Option<Service>> {
    let authority = match host.parse::<IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, address.port()).to_string(),
        Err(_) => format!("{host}:{}", address.port()),
    };
    let request = format!("HEAD / HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let mut buffer = stream.take(HEADER_BYTES);
    let mut response = Vec::new();
    loop {
        let n = buffer.read_until(b'\n', &mut response).await?;
        if n == 0 {
            return Ok(None);
        }
        if response.ends_with(b"\r\n\r\n") || response.ends_with(b"\n\n") {
            let Some((code, service)) = parse_http(&response, name) else {
                return Ok(None);
            };
            if code == 101 || code >= 200 {
                return Ok(Some(service));
            }
            response.clear();
        }
    }
}

fn parse_http(header: &[u8], name: &str) -> Option<(u16, Service)> {
    let mut lines = header.split(|&byte| byte == b'\n');
    let status = lines.next()?;
    let mut fields = status
        .strip_suffix(b"\r")
        .unwrap_or(status)
        .split(|&byte| byte == b' ');
    if !matches!(fields.next(), Some(b"HTTP/1.0" | b"HTTP/1.1")) {
        return None;
    }
    let code = fields.find(|field| !field.is_empty())?;
    if code.len() != 3 || !code.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let code = str::from_utf8(code).ok()?.parse::<u16>().ok()?;
    if !(100..600).contains(&code) {
        return None;
    }
    let mut service = observed(name, clean(status));
    for line in lines {
        let Some(value) = line
            .get(7..)
            .filter(|_| line[..7].eq_ignore_ascii_case(b"server:"))
        else {
            continue;
        };
        let value = clean(value);
        if let Some(token) = value.split_whitespace().next() {
            service.evidence = Some(format!("Server: {}", value.trim()));
            set_product(&mut service, token, ['/']);
            break;
        }
    }
    Some((code, service))
}

fn tls_connector(verified: bool) -> Option<&'static TlsConnector> {
    static VERIFIED: OnceLock<Option<TlsConnector>> = OnceLock::new();
    static METADATA_ONLY: OnceLock<Option<TlsConnector>> = OnceLock::new();
    let cache = if verified { &VERIFIED } else { &METADATA_ONLY };
    cache
        .get_or_init(|| {
            native_tls::TlsConnector::builder()
                .danger_accept_invalid_certs(!verified)
                .danger_accept_invalid_hostnames(!verified)
                .build()
                .ok()
                .map(TlsConnector::from)
        })
        .as_ref()
}

async fn connect_tls(
    address: SocketAddr,
    host: &str,
    verified: bool,
) -> io::Result<Option<TlsStream<TcpStream>>> {
    let Some(connector) = tls_connector(verified) else {
        return Ok(None);
    };
    let Some(stream) = open(address).await? else {
        return Ok(None);
    };
    Ok(connector.connect(host, stream).await.ok())
}

async fn identify_tls(address: SocketAddr, host: &str, http: bool) -> io::Result<Option<Service>> {
    if http
        && let Some(stream) = timeout(Duration::from_secs(1), connect_tls(address, host, true))
            .await
            .unwrap_or(Ok(None))?
    {
        let metadata = tls_metadata(&stream, true);
        return Ok(
            match timeout(
                Duration::from_millis(750),
                read_http(BufReader::new(stream), address, host, "https"),
            )
            .await
            {
                Ok(Ok(Some(mut service))) => {
                    if let Some(certificate) = metadata.and_then(|tls| tls.evidence)
                        && let Some(headers) = &mut service.evidence
                    {
                        headers.push_str(" | ");
                        headers.push_str(&certificate);
                    }
                    Some(service)
                }
                _ => metadata,
            },
        );
    }

    Ok(connect_tls(address, host, false)
        .await?
        .and_then(|stream| tls_metadata(&stream, false)))
}

fn tls_metadata(stream: &TlsStream<TcpStream>, verified: bool) -> Option<Service> {
    let certificate = stream.get_ref().peer_certificate().ok()??;
    let hash = Sha256::digest(certificate.to_der().ok()?);
    let trust = if verified { "verified" } else { "unverified" };
    Some(observed(
        "tls",
        format!("Peer certificate SHA-256 {hash:x} ({trust})"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn ssh_version_is_taken_from_the_observed_greeting() {
        let ssh = parse_greeting(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu\x1b\r\n", true).unwrap();
        assert_eq!(
            (
                ssh.name.as_str(),
                ssh.product.as_deref(),
                ssh.version.as_deref()
            ),
            ("ssh", Some("OpenSSH"), Some("9.6p1"))
        );
        assert!(!ssh.evidence.unwrap().contains('\x1b'));
    }

    #[tokio::test]
    async fn http_collects_headers_with_one_head_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            assert_eq!(line, "HEAD / HTTP/1.1\r\n");
            stream
                .write_all(b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nServer: example/1.5\r\n\r\n")
                .await
                .unwrap();
        });
        let client = TcpStream::connect(address).await.unwrap();
        let service = read_http(BufReader::new(client), address, "localhost", "http")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(service.version.as_deref(), Some("1.5"));
        server.await.unwrap();
    }
}
