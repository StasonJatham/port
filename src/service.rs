use crate::report::{Confidence, Service};
use crate::service_rules::RuleSet;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};

const SERVICE_DEADLINE: Duration = Duration::from_secs(2);
const GREETING_WAIT: Duration = Duration::from_millis(150);
const GREETING_BYTES: u64 = 512;

pub(crate) async fn identify(address: SocketAddr, rules: &RuleSet) -> io::Result<Option<Service>> {
    timeout(SERVICE_DEADLINE, match_greeting(address, rules))
        .await
        .unwrap_or(Ok(None))
}

async fn match_greeting(address: SocketAddr, rules: &RuleSet) -> io::Result<Option<Service>> {
    let Some(stream) = open(address).await? else {
        return Ok(None);
    };
    let mut banner = Vec::new();
    let wait = rules.passive_wait().unwrap_or(GREETING_WAIT);
    let wrapped = rules
        .tcpwrapped_wait()
        .map(|duration| Instant::now() + duration.min(wait));
    let result = timeout(wait, stream.take(GREETING_BYTES).read_to_end(&mut banner)).await;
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
        return Ok(None);
    }
    Ok(rules.identify_tcp(&banner))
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
