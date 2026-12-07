use crate::report::{Confidence, Service, ServiceFingerprint};
use crate::service_rules::{HTTP_REQUEST, RuleSet};
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};

const SERVICE_DEADLINE: Duration = Duration::from_secs(2);
const GREETING_WAIT: Duration = Duration::from_millis(150);
const GREETING_BYTES: u64 = 512;
const MAX_HTTP_HEADER_BYTES: usize = 8192;

pub(crate) async fn identify(address: SocketAddr, rules: &RuleSet) -> io::Result<Option<Service>> {
    timeout(SERVICE_DEADLINE, match_greeting(address, rules))
        .await
        .unwrap_or(Ok(None))
}

async fn match_greeting(address: SocketAddr, rules: &RuleSet) -> io::Result<Option<Service>> {
    let Some(mut stream) = open(address).await? else {
        return Ok(None);
    };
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
        if result.is_err() && rules.has_http_probe(address.port()) {
            return match probe_http(&mut stream).await {
                Err(error) if !socket_exhausted(&error) => Ok(None),
                result => result,
            };
        }
        return Ok(None);
    }
    Ok(rules.identify_tcp(&banner))
}

async fn probe_http(stream: &mut TcpStream) -> io::Result<Option<Service>> {
    stream.write_all(HTTP_REQUEST).await?;
    let mut buffer = vec![0; MAX_HTTP_HEADER_BYTES];
    let mut length: usize = 0;
    while length < buffer.len() {
        let start = length.saturating_sub(3);
        let received = stream.read(&mut buffer[length..]).await?;
        if received == 0 {
            break;
        }
        length += received;
        if buffer[start..length]
            .windows(4)
            .any(|bytes| bytes == b"\r\n\r\n")
        {
            let mut headers = [httparse::EMPTY_HEADER; 64];
            let mut response = httparse::Response::new(&mut headers);
            if !response
                .parse(&buffer[..length])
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
                name: "http".into(),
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
        let service = identify(address, &rules).await.unwrap().unwrap();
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
        let service = identify(address, &rules).await.unwrap().unwrap();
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
            let service = identify(address, &rules).await.unwrap();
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
