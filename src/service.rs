use crate::metrics::Traffic;
use crate::report::{Confidence, Service};
use crate::service_rules::{HttpTransport, REDIS_REQUEST, RuleSet, nse::Script};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout, timeout_at};

mod http;
mod tls;

const SERVICE_DEADLINE: Duration = Duration::from_secs(2);
const FULL_INVENTORY_DEADLINE: Duration = Duration::from_secs(5);
const TLS_HANDSHAKE_WAIT: Duration = Duration::from_millis(500);
const GREETING_WAIT: Duration = Duration::from_millis(150);
const GREETING_BYTES: u64 = 512;
const PROBE_RESPONSE_BYTES: u64 = 4096;

pub(crate) async fn identify(
    address: SocketAddr,
    target: &str,
    rules: &Arc<RuleSet>,
    explicit_http: Option<HttpTransport>,
    scripts: &[Arc<Script>],
    traffic: Option<&Traffic>,
    intensity: u8,
) -> io::Result<Option<Service>> {
    let start = Instant::now();
    let deadline = start + SERVICE_DEADLINE;
    let mut service = match timeout_at(
        deadline,
        identify_service(
            address,
            target,
            rules,
            explicit_http,
            scripts,
            deadline,
            traffic,
        ),
    )
    .await
    {
        Ok(Err(error)) if socket_exhausted(&error) => return Err(error),
        Ok(Ok(service)) => service,
        _ => None,
    };
    if explicit_http.is_some()
        || service.as_ref().is_some_and(|known| {
            known.confidence == Confidence::Observed && known.version.is_some()
        })
    {
        return Ok(service);
    }

    let deadline = if intensity == 9 {
        start + FULL_INVENTORY_DEADLINE
    } else {
        deadline
    };
    for probe in rules.probes(address.port()) {
        if Instant::now() >= deadline {
            break;
        }
        let soft_service = service
            .as_ref()
            .filter(|known| known.confidence == Confidence::Hint && known.name != "tcpwrapped")
            .map(|known| known.name.as_str());
        if !rules.probe_eligible(probe, address.port(), intensity, soft_service) {
            continue;
        }
        let mut response = Vec::new();
        let result = timeout_at((Instant::now() + probe.wait).min(deadline), async {
            let Some(stream) = open(address, traffic).await? else {
                return Ok(());
            };
            if probe.tls(address.port()) {
                let stream = tls::connect(stream, target).await?;
                read_probe(stream, &probe.request, &mut response).await
            } else {
                read_probe(stream, &probe.request, &mut response).await
            }
        })
        .await;
        if let Ok(Err(error)) = result
            && socket_exhausted(&error)
        {
            return Err(error);
        }
        if response.is_empty() {
            continue;
        }
        let Ok(Some(mut matched)) =
            timeout_at(deadline, rules.identify_probe(probe, &response)).await
        else {
            continue;
        };
        if matched.confidence == Confidence::Observed && matched.version.is_some() {
            if let Some(previous) = service.filter(|previous| previous.name == matched.name)
                && let Some(previous) = previous.fingerprint
            {
                let fingerprint = matched.fingerprint.get_or_insert_with(Default::default);
                fingerprint.http_server = previous.http_server.or(fingerprint.http_server.take());
                fingerprint.http_title = previous.http_title.or(fingerprint.http_title.take());
                fingerprint.scripts.extend(previous.scripts);
            }
            return Ok(Some(matched));
        }
        if service.as_ref().is_none_or(|previous| {
            previous.confidence == Confidence::Hint && matched.confidence == Confidence::Observed
        }) {
            service = Some(matched);
        }
    }
    Ok(service)
}

async fn read_probe(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    request: &[u8],
    response: &mut Vec<u8>,
) -> io::Result<()> {
    stream.write_all(request).await?;
    stream.flush().await?;
    stream
        .take(PROBE_RESPONSE_BYTES)
        .read_to_end(response)
        .await?;
    Ok(())
}

async fn identify_service(
    address: SocketAddr,
    target: &str,
    rules: &Arc<RuleSet>,
    explicit_http: Option<HttpTransport>,
    scripts: &[Arc<Script>],
    deadline: Instant,
    traffic: Option<&Traffic>,
) -> io::Result<Option<Service>> {
    let Some(mut stream) = open(address, traffic).await? else {
        return Ok(None);
    };
    if explicit_http.is_none() && rules.redis_probe(address.port()) {
        return probe_redis(stream, rules).await;
    }
    match explicit_http.or_else(|| rules.http_probe(address.port())) {
        Some(HttpTransport::Tls) => {
            match timeout(TLS_HANDSHAKE_WAIT, tls::connect(stream, target)).await {
                Ok(Ok(mut stream)) => {
                    http::probe(&mut stream, "https", rules, deadline, scripts).await
                }
                Ok(Err(error)) if socket_exhausted(&error) => Err(error),
                _ => match open(address, traffic).await? {
                    Some(stream) => match_greeting(stream, rules, false, deadline, scripts).await,
                    None => Ok(None),
                },
            }
        }
        Some(HttpTransport::Plain) if explicit_http.is_some() => {
            http::probe(&mut stream, "http", rules, deadline, scripts).await
        }
        Some(HttpTransport::Plain) => match_greeting(stream, rules, true, deadline, scripts).await,
        None => match_greeting(stream, rules, false, deadline, scripts).await,
    }
}

async fn probe_redis(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    rules: &RuleSet,
) -> io::Result<Option<Service>> {
    stream.write_all(REDIS_REQUEST).await?;
    let mut stream = stream.take(GREETING_BYTES);
    let mut response = Vec::with_capacity(GREETING_BYTES as usize);
    match timeout(GREETING_WAIT, async {
        while stream.read_buf(&mut response).await? > 0 {
            if let Some(service) = rules.identify_redis(&response) {
                return Ok(Some(service));
            }
        }
        Ok(None)
    })
    .await
    {
        Ok(Ok(Some(service))) => Ok(Some(service)),
        Ok(Err(error)) if socket_exhausted(&error) => Err(error),
        _ => Ok(rules.identify_tcp(&response)),
    }
}

async fn match_greeting(
    mut stream: ProbeStream<'_>,
    rules: &Arc<RuleSet>,
    plain_http: bool,
    deadline: Instant,
    scripts: &[Arc<Script>],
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
            return http::probe(&mut stream, "http", rules, deadline, scripts).await;
        }
        return Ok(None);
    }
    Ok(rules.identify_tcp(&banner))
}

async fn open(
    address: SocketAddr,
    traffic: Option<&Traffic>,
) -> io::Result<Option<ProbeStream<'_>>> {
    match TcpStream::connect(address).await {
        Ok(stream) => Ok(Some(ProbeStream { stream, traffic })),
        Err(err) if socket_exhausted(&err) => Err(err),
        Err(_) => Ok(None),
    }
}

struct ProbeStream<'a> {
    stream: TcpStream,
    traffic: Option<&'a Traffic>,
}

impl AsyncRead for ProbeStream<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        if let Some(traffic) = self.traffic
            && buf.filled().len() > before
        {
            traffic.received(buf.filled().len() - before);
        }
        result
    }
}

impl AsyncWrite for ProbeStream<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.count_write(result)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.count_write(result)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl ProbeStream<'_> {
    fn count_write(&self, result: Poll<io::Result<usize>>) -> Poll<io::Result<usize>> {
        if let Some(traffic) = self.traffic
            && let Poll::Ready(Ok(bytes)) = result
        {
            traffic.sent(bytes);
        }
        result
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

    #[tokio::test]
    async fn reviewed_probe_identifies_a_version_on_an_unregistered_port() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            file.path(),
            r"Probe TCP NULL q||
totalwaitms 10
softmatch fixture m|^Greeting|
Probe TCP GenericLines q|\r\n\r\n|
ports 25
rarity 9
match fixture m|^Fixture ([0-9.]+)| p/Fixture service/ v/$1/
",
        )
        .unwrap();
        let rules = Arc::new(RuleSet::read(file.path()).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let probe = rules.probes(address.port()).next().unwrap();
        assert!(!rules.probe_eligible(probe, address.port(), 2, None));
        assert!(rules.probe_eligible(probe, 25, 2, None));
        assert!(!rules.probe_eligible(probe, 25, 2, Some("unrelated")));
        assert!(rules.probe_eligible(probe, address.port(), 9, Some("unrelated")));
        let fixture = tokio::spawn(async move {
            let (mut passive, _) = listener.accept().await.unwrap();
            passive.write_all(b"Greeting\r\n").await.unwrap();
            drop(passive);
            let (mut probe, _) = listener.accept().await.unwrap();
            let mut query = [0; 4];
            probe.read_exact(&mut query).await.unwrap();
            assert_eq!(query, *b"\r\n\r\n");
            probe.write_all(b"Fixture 42.7\r\n").await.unwrap();
        });
        let service = identify(address, "127.0.0.1", &rules, None, &[], None, 2)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(service.name, "fixture");
        assert_eq!(service.version.as_deref(), Some("42.7"));
        fixture.await.unwrap();
    }
    use crate::service_rules::HTTP_REQUEST;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn identifies_redis_from_a_bounded_response_to_the_cached_probe() {
        use std::io::Write;

        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(
            br"Probe TCP NULL q||
match fixture m|^Fixture|
Probe TCP redis-server q|*1\r\n$4\r\ninfo\r\n|
ports 6379,6380
match redis m|^\$\d+\r\n(?:#[^\r\n]+\r\n)*redis_version:([.\d]+)\r\n| p/Fixture Redis/ v/$1/
",
        )
        .unwrap();
        let rules = RuleSet::read(file.path()).unwrap();
        assert!(rules.redis_probe(6379));
        assert!(!rules.redis_probe(6380));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; REDIS_REQUEST.len()];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[..], REDIS_REQUEST);
            stream
                .write_all(b"$47\r\n# Server\r\nredis_ver")
                .await
                .unwrap();
            stream.write_all(b"sion:7.2.0\r\n").await.unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        });
        let service = probe_redis(TcpStream::connect(address).await.unwrap(), &rules)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(service.name, "redis");
        assert_eq!(service.version.as_deref(), Some("7.2.0"));
        assert!(service.evidence.is_none());
        server.await.unwrap();
    }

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
        let rules = Arc::new(RuleSet::read(file.path()).unwrap());

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                stream.write_all(b"Fixture greeting\r\n").await.unwrap();
            }
        });
        let service = identify(address, "127.0.0.1", &rules, None, &[], None, 7)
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
        let rules = Arc::new(RuleSet::read(file.path()).unwrap());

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
        let service = identify(address, "127.0.0.1", &rules, None, &[], None, 7)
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
    async fn http_inventory_reports_the_title_and_cached_product_match() {
        use std::io::Write;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut file = tempfile::NamedTempFile::new().unwrap();
        writeln!(
            file,
            "Probe TCP NULL q||\ntotalwaitms 10\nmatch fixture m|^Fixture|\nProbe TCP GetRequest q|GET / HTTP/1.0\\r\\n\\r\\n|\nports {}\nmatch http m|^HTTP/1\\.1 200 OK\\r\\nServer: Fixture/([0-9.]+)| p/Fixture HTTP/ v/$1/ cpe:/a:example:fixture:$1/",
            address.port()
        )
        .unwrap();
        let rules = Arc::new(RuleSet::read(file.path()).unwrap());

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0; HTTP_REQUEST.len()];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request, HTTP_REQUEST);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nServer: Fixture/2.4\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await
                .unwrap();
            for content in [
                b"<script>var text = '<title>fake</title>';</script><TITLE>".as_slice(),
                b"Fixture &amp; Inventory </TITLE>",
            ] {
                stream
                    .write_all(format!("{:x}\r\n", content.len()).as_bytes())
                    .await
                    .unwrap();
                stream.write_all(content).await.unwrap();
                stream.write_all(b"\r\n").await.unwrap();
            }
            stream.write_all(b"0\r\n\r\n").await.unwrap();
        });
        let service = identify(address, "127.0.0.1", &rules, None, &[], None, 7)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(service.product.as_deref(), Some("Fixture HTTP"));
        assert_eq!(service.version.as_deref(), Some("2.4"));
        let fingerprint = service.fingerprint.unwrap();
        assert_eq!(fingerprint.http_server.as_deref(), Some("Fixture/2.4"));
        assert_eq!(
            fingerprint.http_title.as_deref(),
            Some("Fixture & Inventory")
        );
        assert_eq!(fingerprint.cpes, ["cpe:/a:example:fixture:2.4"]);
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
        let rules = Arc::new(RuleSet::read(rules.path()).unwrap());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"\0\xffhello\r\n").await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
            stream.write_all(b"Version 1.23").await.unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        });
        let service = identify(address, "127.0.0.1", &rules, None, &[], None, 7)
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
        let rules = Arc::new(RuleSet::read(rules.path()).unwrap());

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
            let service = identify(address, "127.0.0.1", &rules, None, &[], None, 7)
                .await
                .unwrap();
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
