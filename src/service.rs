use crate::options::Check;
use crate::report::{Confidence, Service};
use sha2::{Digest, Sha256};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_native_tls::{TlsConnector, TlsStream, native_tls};

const SERVICE_DEADLINE: Duration = Duration::from_secs(2);
const GREETING_WAIT: Duration = Duration::from_millis(150);
const GREETING_BYTES: u64 = 512;
const HEADER_BYTES: u64 = 8192;

pub async fn identify(
    address: SocketAddr,
    host: &str,
    version: bool,
    checks: &[Check],
) -> Option<Service> {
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

        // Keep active HTTP requests off ports without an established HTTP convention.
        let http = headers
            && matches!(
                address.port(),
                80 | 3000 | 5000 | 8000 | 8008 | 8080 | 8081 | 8888
            );
        if !http && !greetings {
            return None;
        }
        let mut stream = BufReader::new(TcpStream::connect(address).await.ok()?);
        if greetings {
            let mut line = Vec::new();
            let mut limited = (&mut stream).take(GREETING_BYTES);
            let _ = timeout(GREETING_WAIT, limited.read_until(b'\n', &mut line)).await;
            if line.ends_with(b"\n")
                && let Some(service) = parse_greeting(&line, version)
            {
                return Some(service);
            }
        }
        if http {
            return read_http(stream, address, &host, "http")
                .await
                .ok()
                .flatten();
        }
        None
    })
    .await
    .ok()
    .flatten()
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
    let line = clean(line);
    if let Some((protocol, software)) = line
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
    if version_scan && (line.starts_with("220 ") || line.starts_with("220-")) {
        let name = line
            .split(|c: char| !c.is_ascii_alphanumeric())
            .find_map(|token| {
                if token.eq_ignore_ascii_case("smtp") || token.eq_ignore_ascii_case("esmtp") {
                    Some("smtp")
                } else if token.eq_ignore_ascii_case("ftp") {
                    Some("ftp")
                } else {
                    None
                }
            })?;
        return Some(observed(name, line));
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
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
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
    let mut buffer = BufReader::new(stream).take(HEADER_BYTES);
    let mut response = Vec::new();
    loop {
        let n = buffer.read_until(b'\n', &mut response).await?;
        if n == 0 {
            return Ok(None);
        }
        if response.ends_with(b"\r\n\r\n") || response.ends_with(b"\n\n") {
            return Ok(parse_http(&response, name));
        }
    }
}

fn parse_http(header: &[u8], name: &str) -> Option<Service> {
    let mut lines = header.split(|&byte| byte == b'\n');
    let status = clean(lines.next()?);
    let mut fields = status.split_whitespace();
    if !matches!(fields.next(), Some("HTTP/1.0" | "HTTP/1.1"))
        || !(100..600).contains(&fields.next()?.parse::<u16>().ok()?)
    {
        return None;
    }
    let mut service = observed(name, status);
    for line in lines {
        let cleaned = clean(line);
        if let Some((key, value)) = cleaned.split_once(':')
            && key.eq_ignore_ascii_case("server")
            && let Some(token) = value.split_whitespace().next()
        {
            service.evidence = Some(format!("Server: {}", value.trim()));
            set_product(&mut service, token, ['/']);
            break;
        }
    }
    Some(service)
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
) -> Option<TlsStream<TcpStream>> {
    let connector = tls_connector(verified)?;
    let stream = TcpStream::connect(address).await.ok()?;
    connector.connect(host, stream).await.ok()
}

async fn identify_tls(address: SocketAddr, host: &str, http: bool) -> Option<Service> {
    if http
        && let Ok(Some(stream)) =
            timeout(Duration::from_secs(1), connect_tls(address, host, true)).await
    {
        let metadata = tls_metadata(&stream, true);
        return match timeout(
            Duration::from_millis(750),
            read_http(stream, address, host, "https"),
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
        };
    }

    // This connection only inspects the certificate and never sends an application request.
    let stream = connect_tls(address, host, false).await?;
    tls_metadata(&stream, false)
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
                .write_all(b"HTTP/1.1 200 OK\r\nServer: example/1.5\r\n\r\n")
                .await
                .unwrap();
        });
        let client = TcpStream::connect(address).await.unwrap();
        let service = read_http(client, address, "localhost", "http")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(service.version.as_deref(), Some("1.5"));
        server.await.unwrap();
    }
}
