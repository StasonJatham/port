use crate::options::Check;
use crate::report::{Confidence, Protocol, Service, hint as port_hint};
use crate::service_rules::RuleSet;
use sha2::{Digest, Sha256};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};
use tokio_native_tls::{TlsConnector, TlsStream, native_tls};

mod amqp;
mod certificate;
mod http_title;
mod postgres;
mod smb;
mod tcp;

const SERVICE_DEADLINE: Duration = Duration::from_secs(2);
const GREETING_WAIT: Duration = Duration::from_millis(150);
const GREETING_BYTES: u64 = 512;
const HEADER_BYTES: u64 = 8192;
const TITLE_DEADLINE: Duration = Duration::from_millis(250);

#[derive(Clone, Copy)]
enum HttpProbe {
    Head,
    Title,
}

pub(crate) async fn identify(
    address: SocketAddr,
    host: &str,
    version: bool,
    checks: &[Check],
    rules: Option<&RuleSet>,
) -> io::Result<Option<Service>> {
    if version && let Some(rules) = rules {
        return timeout(SERVICE_DEADLINE, identify_from_rules(address, rules))
            .await
            .unwrap_or(Ok(None));
    }
    let http = if checks.contains(&Check::HttpTitle) {
        Some(HttpProbe::Title)
    } else if version || checks.contains(&Check::HttpHeaders) {
        Some(HttpProbe::Head)
    } else {
        None
    };
    let certificate = checks.contains(&Check::SslCert);
    let grab_banner = checks.contains(&Check::Banner);
    let greetings = version || grab_banner || checks.contains(&Check::SshGreeting);
    let mut hint = None;
    let mut captured_banner = None;
    let service = timeout(SERVICE_DEADLINE, async {
        let host = safe_host(host, address.ip());
        match address.port() {
            443 | 8443 | 9443 if http.is_some() || certificate => {
                return identify_tls(address, &host, http, certificate, version).await;
            }
            465 | 636 | 853 | 993 | 995 if version || certificate => {
                return identify_tls(address, &host, None, certificate, version).await;
            }
            _ => {}
        }

        let http = http.filter(|_| {
            matches!(
                address.port(),
                80 | 3000 | 5000 | 8000 | 8008 | 8080 | 8081 | 8888
            )
        });
        if http.is_none() && !greetings {
            return Ok(None);
        }
        let Some(stream) = open(address).await? else {
            return Ok(None);
        };
        let mut stream = BufReader::new(stream);
        if version && tcp::has_check(address.port()) {
            return Ok(tcp::identify(stream, address.port(), rules, grab_banner)
                .await
                .ok()
                .flatten());
        }
        let mut banner = Vec::new();
        let mut http_prefix: &[u8] = &[];
        if greetings {
            let mut limited = (&mut stream).take(GREETING_BYTES);
            let (line, deadline_expired) = if rules.is_some() || grab_banner {
                let wait = rules
                    .and_then(RuleSet::passive_wait)
                    .unwrap_or(GREETING_WAIT);
                let close_cutoff = rules
                    .and_then(RuleSet::tcpwrapped_wait)
                    .map(|duration| Instant::now() + duration.min(wait));
                let read = timeout(wait, limited.read_to_end(&mut banner)).await;
                if matches!(read, Ok(Ok(0)))
                    && close_cutoff.is_some_and(|cutoff| Instant::now() < cutoff)
                {
                    let mut service = observed(
                        "tcpwrapped",
                        "Peer closed the TCP connection promptly without a greeting".into(),
                    );
                    service.confidence = Confidence::Hint;
                    hint = Some(service);
                }
                if !banner.is_empty() {
                    hint = rules.and_then(|rules| rules.identify_tcp(&banner));
                    if grab_banner {
                        captured_banner = printable_banner(&banner);
                    }
                }
                if hint
                    .as_ref()
                    .is_some_and(|service| service.confidence == Confidence::Observed)
                {
                    return Ok(hint.take());
                }
                let line_end = banner
                    .iter()
                    .position(|&byte| byte == b'\n')
                    .map_or(banner.len(), |index| index + 1);
                let (line, remaining) = banner.split_at(line_end);
                http_prefix = remaining;
                (line, read.is_err())
            } else {
                let read = timeout(GREETING_WAIT, limited.read_until(b'\n', &mut banner)).await;
                (banner.as_slice(), read.is_err())
            };
            if line.ends_with(b"\n")
                && let Some(service) = parse_greeting(line, version, address.port())
            {
                if service.confidence == Confidence::Observed {
                    return Ok(Some(service));
                }
                if hint.is_none() {
                    hint = Some(service);
                }
            }
            if version && deadline_expired && banner.is_empty() {
                match tcp::negotiate(&mut stream, address.port()).await {
                    Ok(Some(service)) => return Ok(Some(service)),
                    Err(error) if socket_exhausted(&error) => return Err(error),
                    _ => {}
                }
            }
        }
        if let Some(probe) = http {
            return Ok(
                read_http(stream, address, &host, "http", http_prefix, probe)
                    .await
                    .ok()
                    .flatten()
                    .or_else(|| hint.take()),
            );
        }
        Ok(hint.take())
    })
    .await
    .unwrap_or(Ok(hint))?;
    Ok(with_banner(service, address.port(), captured_banner))
}

async fn identify_from_rules(address: SocketAddr, rules: &RuleSet) -> io::Result<Option<Service>> {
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
        let mut service = observed(
            "tcpwrapped",
            "Peer closed the TCP connection promptly without a greeting".into(),
        );
        service.confidence = Confidence::Hint;
        return Ok(Some(service));
    }
    if banner.is_empty() {
        return Ok(None);
    }
    Ok(rules.identify_tcp(&banner))
}

fn printable_banner(bytes: &[u8]) -> Option<String> {
    let mut banner = String::new();
    for &byte in bytes {
        let escaped = std::ascii::escape_default(byte);
        if banner.len() + escaped.len() > 256 {
            break;
        }
        banner.extend(escaped.map(char::from));
    }
    (!banner.is_empty()).then_some(banner)
}

fn with_banner(service: Option<Service>, port: u16, banner: Option<String>) -> Option<Service> {
    let Some(banner) = banner else {
        return service;
    };
    let mut service = service
        .or_else(|| port_hint(Protocol::Tcp, port))
        .unwrap_or_else(|| observed("unknown", "Unsolicited TCP banner".into()));
    service.fingerprint_mut().banner = Some(banner);
    Some(service)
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
        fingerprint: None,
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

fn parse_greeting(line: &[u8], version_scan: bool, port: u16) -> Option<Service> {
    let ssh_banner = line.starts_with(b"SSH-");
    let mail_or_file = line.starts_with(b"220 ") || line.starts_with(b"220-");
    if version_scan
        && let Some(service) =
            tcp::parse_banner(line).or_else(|| tcp::mail_access_banner(line, port, false))
    {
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
    prefix: &[u8],
    probe: HttpProbe,
) -> io::Result<Option<Service>> {
    let authority = match host.parse::<IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, address.port()).to_string(),
        Err(_) => format!("{host}:{}", address.port()),
    };
    let request = match probe {
        HttpProbe::Head => {
            format!("HEAD / HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n")
        }
        HttpProbe::Title => format!(
            "GET / HTTP/1.1\r\nHost: {authority}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        ),
    };
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let mut buffer = prefix.chain(stream).take(HEADER_BYTES);
    let mut response = Vec::new();
    loop {
        let n = buffer.read_until(b'\n', &mut response).await?;
        if n == 0 {
            return Ok(None);
        }
        if response.ends_with(b"\r\n\r\n") || response.ends_with(b"\n\n") {
            let Some((code, mut service)) = parse_http(&response, name) else {
                return Ok(None);
            };
            if code == 101 || code >= 200 {
                if matches!(probe, HttpProbe::Title)
                    && (200..300).contains(&code)
                    && let Ok(Some(title)) = timeout(
                        TITLE_DEADLINE,
                        http_title::read_title(buffer.into_inner(), &response),
                    )
                    .await
                {
                    service.fingerprint_mut().http_title = Some(title);
                }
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

async fn identify_tls(
    address: SocketAddr,
    host: &str,
    http: Option<HttpProbe>,
    certificate: bool,
    version: bool,
) -> io::Result<Option<Service>> {
    let port = address.port();
    let mail_greeting = version && matches!(port, 993 | 995);
    if (http.is_some() || certificate || mail_greeting)
        && let Some(stream) = timeout(Duration::from_secs(1), connect_tls(address, host, true))
            .await
            .unwrap_or(Ok(None))?
    {
        let metadata = tls_metadata(&stream, true, certificate);
        if mail_greeting {
            return Ok(read_tls_mail_greeting(stream, port, metadata).await);
        }
        let Some(probe) = http else {
            return Ok(metadata);
        };
        return Ok(
            match timeout(
                Duration::from_millis(750),
                read_http(BufReader::new(stream), address, host, "https", &[], probe),
            )
            .await
            {
                Ok(Ok(Some(service))) => Some(with_tls_metadata(service, metadata)),
                _ => metadata,
            },
        );
    }

    Ok(connect_tls(address, host, false)
        .await?
        .and_then(|stream| tls_metadata(&stream, false, certificate)))
}

async fn read_tls_mail_greeting(
    stream: impl AsyncRead + Unpin,
    port: u16,
    metadata: Option<Service>,
) -> Option<Service> {
    let mut stream = BufReader::new(stream).take(GREETING_BYTES);
    let mut line = Vec::new();
    let _ = timeout(GREETING_WAIT, stream.read_until(b'\n', &mut line)).await;
    match tcp::mail_access_banner(&line, port, true) {
        Some(service) => Some(with_tls_metadata(service, metadata)),
        None => metadata,
    }
}

fn with_tls_metadata(mut service: Service, metadata: Option<Service>) -> Service {
    if let Some(tls) = metadata {
        if let Some(evidence) = tls.evidence
            && let Some(protocol) = &mut service.evidence
        {
            protocol.push_str(" | ");
            protocol.push_str(&evidence);
        }
        if let Some(certificate) = tls
            .fingerprint
            .and_then(|fingerprint| fingerprint.tls_certificate)
        {
            service.fingerprint_mut().tls_certificate = Some(certificate);
        }
    }
    service
}

fn tls_metadata(stream: &TlsStream<TcpStream>, verified: bool, describe: bool) -> Option<Service> {
    let certificate = stream.get_ref().peer_certificate().ok()??;
    let der = certificate.to_der().ok()?;
    let sha256 = format!("{:x}", Sha256::digest(&der));
    let trust = if verified { "verified" } else { "unverified" };
    let mut service = observed(
        "tls",
        format!("Peer certificate SHA-256 {sha256} ({trust})"),
    );
    if describe {
        service.fingerprint_mut().tls_certificate =
            Some(certificate::describe(&der, sha256, verified));
    }
    Some(service)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn ssh_version_is_taken_from_the_observed_greeting() {
        let ssh = parse_greeting(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu\x1b\r\n", true, 22).unwrap();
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

    #[test]
    fn mail_greetings_distinguish_observed_protocols_from_port_hints() {
        let cases: [(&[u8], u16, &str, Confidence); 4] = [
            (b"+OK POP3 ready\r\n", 1110, "pop3", Confidence::Observed),
            (b"+OK ready\r\n", 110, "pop3", Confidence::Hint),
            (
                b"* PREAUTH server ready\r\n",
                1143,
                "imap",
                Confidence::Observed,
            ),
            (
                b"* BYE server unavailable\r\n",
                143,
                "imap",
                Confidence::Hint,
            ),
        ];
        for (banner, port, name, confidence) in cases {
            let service = parse_greeting(banner, true, port).unwrap();
            assert_eq!(service.name, name);
            assert_eq!(service.confidence, confidence);
            assert!(service.version.is_none());
        }
        assert!(parse_greeting(b"+OK ready\r\n", true, 1110).is_none());
        assert!(parse_greeting(b"* OK imap.example.test ready\r\n", true, 1143).is_none());
        assert!(parse_greeting(b"+OK POP3 ready\r\n", false, 110).is_none());
    }

    #[tokio::test]
    async fn tls_mail_greeting_keeps_certificate_metadata_without_writing() {
        let (client, mut server) = tokio::io::duplex(16);
        let server = tokio::spawn(async move {
            server
                .write_all(b"* OK [CAPABILITY IMAP4rev2] ready\r\n")
                .await
                .unwrap();
            assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
        });
        let mut metadata = observed("tls", "Peer certificate SHA-256 digest (verified)".into());
        metadata.fingerprint_mut().tls_certificate =
            Some(certificate::describe(&[], "digest".into(), true));

        let service = read_tls_mail_greeting(client, 993, Some(metadata))
            .await
            .unwrap();
        assert_eq!(service.name, "imaps");
        assert_eq!(service.confidence, Confidence::Observed);
        assert!(service.version.is_none());
        assert!(service.evidence.unwrap().ends_with("digest (verified)"));
        let tls = service.fingerprint.unwrap().tls_certificate.unwrap();
        assert_eq!(tls.sha256, "digest");
        assert!(tls.verified);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn passive_rules_match_fragmented_binary_banners() {
        use crate::options::Options;
        use std::io::Write;

        let mut rules = tempfile::NamedTempFile::new().unwrap();
        rules
            .write_all(
                br"softmatch example m|^\x00\xff|
match example m|^\x00\xffhello\r\nVersion ([0-9.]+)$| v/$1/",
            )
            .unwrap();
        let mut options = Options::parse(&[]).unwrap();
        options.load_service_matches(rules.path()).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"\0\xffhello\r\n").await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
            stream.write_all(b"Version 1.23").await.unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        });
        let service = identify(
            address,
            "localhost",
            true,
            &[],
            options.service_rules.as_deref(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(service.confidence, Confidence::Observed);
        assert_eq!(service.version.as_deref(), Some("1.23"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn tcpwrapped_hint_requires_prompt_peer_eof_without_bytes() {
        use crate::options::Options;
        use std::io::Write;

        let mut rules = tempfile::NamedTempFile::new().unwrap();
        rules
            .write_all(
                b"Probe TCP NULL q||\ntotalwaitms 250\ntcpwrappedms 50\nmatch fixture m|^Fixture|\n",
            )
            .unwrap();
        let mut options = Options::parse(&[]).unwrap();
        options.load_service_matches(rules.path()).unwrap();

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
            let service = identify(
                address,
                "localhost",
                true,
                &[],
                options.service_rules.as_deref(),
            )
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
                .write_all(b"\r\nHTTP/1.1 200 OK\r\nServer: example/1.5\r\n\r\n")
                .await
                .unwrap();
        });
        let client = TcpStream::connect(address).await.unwrap();
        let service = read_http(
            BufReader::new(client),
            address,
            "localhost",
            "http",
            b"HTTP/1.1 103 Early Hints\r\n",
            HttpProbe::Head,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(service.version.as_deref(), Some("1.5"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http_title_and_server_version_share_one_get_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                assert!(stream.read_until(b'\n', &mut request).await.unwrap() > 0);
            }
            assert!(request.starts_with(b"GET / HTTP/1.1\r\n"));
            assert!(
                request
                    .windows(b"Accept-Encoding: identity".len())
                    .any(|bytes| bytes == b"Accept-Encoding: identity")
            );
            let body = b"<html><head><TITLE>Edge &amp; Lab</TITLE></head></html>";
            let header = format!(
                "HTTP/1.1 200 OK\r\nServer: example/2.0\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            stream.write_all(header.as_bytes()).await.unwrap();
            stream.write_all(body).await.unwrap();
        });
        let client = TcpStream::connect(address).await.unwrap();
        let service = read_http(
            BufReader::new(client),
            address,
            "localhost",
            "http",
            &[],
            HttpProbe::Title,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(service.version.as_deref(), Some("2.0"));
        assert_eq!(
            service.fingerprint.unwrap().http_title.as_deref(),
            Some("Edge & Lab")
        );
        server.await.unwrap();
    }
}
