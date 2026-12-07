use crate::report::{Confidence, Service, ServiceFingerprint};
use crate::service_rules::{HTTP_REQUEST, HttpTransport, RuleSet};
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};

mod tls;

const SERVICE_DEADLINE: Duration = Duration::from_secs(2);
const TLS_HANDSHAKE_WAIT: Duration = Duration::from_millis(500);
const GREETING_WAIT: Duration = Duration::from_millis(150);
const GREETING_BYTES: u64 = 512;
const MAX_HTTP_HEADER_BYTES: usize = 8192;

pub(crate) async fn identify(
    address: SocketAddr,
    target: &str,
    rules: &RuleSet,
) -> io::Result<Option<Service>> {
    match timeout(SERVICE_DEADLINE, identify_service(address, target, rules)).await {
        Ok(Err(error)) if socket_exhausted(&error) => Err(error),
        Ok(Ok(service)) => Ok(service),
        _ => Ok(None),
    }
}

async fn identify_service(
    address: SocketAddr,
    target: &str,
    rules: &RuleSet,
) -> io::Result<Option<Service>> {
    let Some(stream) = open(address).await? else {
        return Ok(None);
    };
    match rules.http_probe(address.port()) {
        Some(HttpTransport::Tls) => {
            match timeout(TLS_HANDSHAKE_WAIT, tls::connect(stream, target)).await {
                Ok(Ok(mut stream)) => probe_http(&mut stream, "https").await,
                Ok(Err(error)) if socket_exhausted(&error) => Err(error),
                _ => match open(address).await? {
                    Some(stream) => match_greeting(stream, rules, false).await,
                    None => Ok(None),
                },
            }
        }
        Some(HttpTransport::Plain) => match_greeting(stream, rules, true).await,
        None => match_greeting(stream, rules, false).await,
    }
}

async fn match_greeting(
    mut stream: TcpStream,
    rules: &RuleSet,
    plain_http: bool,
) -> io::Result<Option<Service>> {
    let mut banner = Vec::new();
    let wait = rules.passive_wait().unwrap_or(GREETING_WAIT);
    let wrapped = rules
        .tcpwrapped_wait()
        .map(|duration| Instant::now() + duration.min(wait));
    let result = timeout(
        wait,
        (&mut stream).take(GREETING_BYTES).read_to_end(&mut banner),
    )
    .await;
    if matches!(result, Ok(Ok(0))) && wrapped.is_some_and(|cutoff| Instant::now() < cutoff) {
        return Ok(Some(Service {
            name: "tcpwrapped".into(),
            confidence: Confidence::Hint,
            product: None,
            version: None,
            evidence: Some("Peer closed the TCP connection promptly without a greeting".into()),
            fingerprint: None,
        }));
    }
    if banner.is_empty() {
        if result.is_err() && plain_http {
            return probe_http(&mut stream, "http").await;
        }
        return Ok(None);
    }
    Ok(rules.identify_tcp(&banner))
}

async fn probe_http(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    service_name: &str,
) -> io::Result<Option<Service>> {
    stream.write_all(HTTP_REQUEST).await?;
    stream.flush().await?;
    let mut stream = stream.take(MAX_HTTP_HEADER_BYTES as u64);
    let mut buffer = Vec::with_capacity(1024);
    loop {
        let start = buffer.len().saturating_sub(3);
        if stream.read_buf(&mut buffer).await? == 0 {
            break;
        }
        if buffer[start..].windows(4).any(|bytes| bytes == b"\r\n\r\n") {
            let mut headers = [httparse::EMPTY_HEADER; 64];
            let mut response = httparse::Response::new(&mut headers);
            if !response
                .parse(&buffer)
                .is_ok_and(|status| status.is_complete())
            {
                break;
            }
            let server = response
                .headers
                .iter()
                .find(|header| header.name.eq_ignore_ascii_case("server"))
                .map(|header| {
                    String::from_utf8_lossy(&header.value[..header.value.len().min(512)])
                        .trim()
                        .to_owned()
                });
            return Ok(Some(Service {
                name: service_name.into(),
                confidence: Confidence::Observed,
                product: server.clone(),
                version: None,
                evidence: None,
                fingerprint: server.map(|header| {
                    Box::new(ServiceFingerprint {
                        http_server: Some(header),
                        ..ServiceFingerprint::default()
                    })
                }),
            }));
        }
    }
    Ok(None)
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn tls_port_can_still_identify_a_plaintext_greeting() {
        use std::io::Write;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut file = tempfile::NamedTempFile::new().unwrap();
        writeln!(
            file,
            "Probe TCP NULL q||\nmatch fixture m|^Fixture|\nProbe TCP GetRequest q|GET / HTTP/1.0\\r\\n\\r\\n|\nports 80\nsslports {}",
            address.port()
        )
        .unwrap();
        let rules = RuleSet::read(file.path()).unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                stream.write_all(b"Fixture greeting\r\n").await.unwrap();
            }
        });
        let service = identify(address, "127.0.0.1", &rules)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(service.name, "fixture");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn cached_http_probe_returns_the_server_header_on_the_native_connection() {
        use std::io::Write;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut file = tempfile::NamedTempFile::new().unwrap();
        writeln!(
            file,
            "Probe TCP NULL q||\ntotalwaitms 10\nmatch fixture m|^Fixture|\nProbe TCP GetRequest q|GET / HTTP/1.0\\r\\n\\r\\n|\nports {}",
            address.port()
        )
        .unwrap();
        let rules = RuleSet::read(file.path()).unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0; HTTP_REQUEST.len()];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request, HTTP_REQUEST);
            stream
                .write_all(b"HTTP/1.0 200 OK\r\nsErVeR: Fixture/2.4\r")
                .await
                .unwrap();
            stream.write_all(b"\n\r\n").await.unwrap();
        });
        let service = identify(address, "127.0.0.1", &rules)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(service.name, "http");
        assert_eq!(
            service.fingerprint.unwrap().http_server.as_deref(),
            Some("Fixture/2.4")
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn passive_rules_match_fragmented_binary_banners() {
        use std::io::Write;

        let mut rules = tempfile::NamedTempFile::new().unwrap();
        rules
            .write_all(
                br"softmatch example m|^\x00\xff|
match example m|^\x00\xffhello\r\nVersion ([0-9.]+)$| v/$1/",
            )
            .unwrap();
        let rules = RuleSet::read(rules.path()).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"\0\xffhello\r\n").await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
            stream.write_all(b"Version 1.23").await.unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        });
        let service = identify(address, "127.0.0.1", &rules)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(service.confidence, Confidence::Observed);
        assert_eq!(service.version.as_deref(), Some("1.23"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn tcpwrapped_hint_requires_prompt_peer_eof_without_bytes() {
        use std::io::Write;

        let mut rules = tempfile::NamedTempFile::new().unwrap();
        rules
            .write_all(
                b"Probe TCP NULL q||\ntotalwaitms 250\ntcpwrappedms 50\nmatch fixture m|^Fixture|\n",
            )
            .unwrap();
        let rules = RuleSet::read(rules.path()).unwrap();

        for (banner, close_after, expected) in [
            ("", Some(0), Some(("tcpwrapped", Confidence::Hint))),
            ("", Some(100), None),
            ("", None, None),
            ("\0", Some(0), None),
            (
                "Fixture stream",
                Some(0),
                Some(("fixture", Confidence::Observed)),
            ),
            ("SSH-2.0-OpenSSH_9.4\r\n", Some(0), None),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                stream.write_all(banner.as_bytes()).await.unwrap();
                if let Some(delay) = close_after {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    stream.shutdown().await.unwrap();
                }
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            });
            let service = identify(address, "127.0.0.1", &rules).await.unwrap();
            assert_eq!(
                service
                    .as_ref()
                    .map(|service| (service.name.as_str(), service.confidence)),
                expected
            );
            server.await.unwrap();
        }
    }
}
