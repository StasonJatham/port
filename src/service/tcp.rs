use super::{GREETING_WAIT, clean, observed, printable_banner, with_banner};
use crate::report::{Confidence, Service};
use crate::service_rules::RuleSet;
use std::io;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

const REDIS_PING: &[u8] = b"*1\r\n$4\r\nPING\r\n";
const REDIS_SERVER_INFO: &[u8] = b"*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n";

pub(super) fn has_check(port: u16) -> bool {
    matches!(port, 3306 | 3307 | 6379 | 11211)
}

pub(super) async fn identify(
    mut stream: BufReader<TcpStream>,
    port: u16,
    rules: Option<&RuleSet>,
    banner: bool,
) -> io::Result<Option<Service>> {
    match port {
        3306 | 3307 => mysql(&mut stream, rules, port, banner).await,
        6379 => redis(&mut stream).await,
        11211 => memcached(&mut stream).await,
        _ => Ok(None),
    }
}

pub(super) async fn negotiate(
    stream: &mut BufReader<TcpStream>,
    port: u16,
) -> io::Result<Option<Service>> {
    match port {
        445 => super::smb::identify(stream).await,
        5432 => super::postgres::identify(stream).await,
        5672 => super::amqp::identify(stream).await,
        _ => Ok(None),
    }
}

pub(super) fn parse_banner(line: &[u8]) -> Option<Service> {
    if let [b'R', b'F', b'B', b' ', a, b, c, b'.', d, e, f, b'\n'] = line {
        let major = protocol_number(&[*a, *b, *c])?;
        let minor = protocol_number(&[*d, *e, *f])?;
        let version = format!("{major}.{minor}");
        let mut service = observed("vnc", format!("RFB advertised protocol {version}"));
        service.version = Some(version);
        return Some(service);
    }
    rsync_greeting(line)
}

fn rsync_greeting(line: &[u8]) -> Option<Service> {
    let body = line.strip_prefix(b"@RSYNCD: ")?.strip_suffix(b"\n")?;
    let body = body.strip_suffix(b"\r").unwrap_or(body);
    let mut fields = body
        .split(|&byte| byte == b' ')
        .filter(|field| !field.is_empty());
    let mut revision = fields.next()?.splitn(2, |&byte| byte == b'.');
    let major = protocol_number(revision.next()?)?;
    if major == 0 {
        return None;
    }
    let version = match revision.next() {
        Some(minor) => format!("{major}.{}", protocol_number(minor)?),
        None if major < 30 => major.to_string(),
        None => return None,
    };
    let mut digests = fields.peekable();
    if (major >= 32 && digests.peek().is_none())
        || !digests.all(|digest| {
            digest
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
    {
        return None;
    }
    let mut service = observed("rsync", format!("rsync advertised protocol {version}"));
    service.version = Some(version);
    Some(service)
}

fn protocol_number(bytes: &[u8]) -> Option<u16> {
    if !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    str::from_utf8(bytes).ok()?.parse().ok()
}

fn version(value: &[u8]) -> Option<&str> {
    if value.len() > 96
        || !value.first().is_some_and(u8::is_ascii_digit)
        || !value
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+' | b'_'))
    {
        return None;
    }
    str::from_utf8(value).ok()
}

pub(super) fn mail_banner(line: String) -> Option<Service> {
    const PRODUCTS: &[(&str, &str)] = &[
        ("smtp", "Postfix"),
        ("smtp", "Exim"),
        ("smtp", "Sendmail"),
        ("ftp", "vsFTPd"),
        ("ftp", "ProFTPD"),
        ("ftp", "Pure-FTPd"),
    ];
    let service = mail_protocol(line.get(4..)?)?;
    let mut words = line
        .split_whitespace()
        .map(|word| word.trim_matches(['(', ')', '[', ']']));
    let mut product = None;
    let mut release = None;
    while let Some(word) = words.next() {
        if let Some((_, name)) = PRODUCTS
            .iter()
            .find(|(protocol, name)| *protocol == service && word.eq_ignore_ascii_case(name))
        {
            product = Some((*name).into());
            release = words
                .next()
                .and_then(|next| version(next.as_bytes()))
                .map(str::to_owned);
            break;
        }
    }
    let mut service = observed(service, line);
    service.product = product;
    service.version = release;
    Some(service)
}

pub(super) fn mail_access_banner(line: &[u8], port: u16, tls: bool) -> Option<Service> {
    let line = line.strip_suffix(b"\r\n")?;
    let mut fields = line.splitn(3, |&byte| byte == b' ');
    let (name, standard_port, explicit) = match fields.next()? {
        b"+OK" => {
            let (name, standard_port) = if tls { ("pop3s", 995) } else { ("pop3", 110) };
            let explicit = mail_marker(&line[b"+OK".len()..], &[b"POP3"]);
            (name, standard_port, explicit)
        }
        b"*" => {
            let status = fields.next()?;
            let text = fields.next()?.trim_ascii_start();
            let preauth = status.eq_ignore_ascii_case(b"PREAUTH");
            if text.is_empty()
                || !(preauth
                    || status.eq_ignore_ascii_case(b"OK")
                    || status.eq_ignore_ascii_case(b"BYE"))
            {
                return None;
            }
            let (name, standard_port) = if tls { ("imaps", 993) } else { ("imap", 143) };
            let explicit =
                preauth || mail_marker(text, &[b"IMAP", b"IMAP4", b"IMAP4REV1", b"IMAP4REV2"]);
            (name, standard_port, explicit)
        }
        _ => return None,
    };
    if !explicit && port != standard_port {
        return None;
    }
    let mut service = observed(name, clean(line));
    if !explicit {
        service.confidence = Confidence::Hint;
    }
    Some(service)
}

fn mail_marker(text: &[u8], markers: &[&[u8]]) -> bool {
    text.split(|&byte| matches!(byte, b' ' | b'\t' | b'[' | b']' | b'(' | b')' | b','))
        .any(|field| {
            markers
                .iter()
                .any(|marker| field.eq_ignore_ascii_case(marker))
        })
}

fn mail_protocol(line: &str) -> Option<&'static str> {
    line.split_whitespace()
        .map(|word| word.trim_matches(['(', ')', '[', ']', ',', ':', '.']))
        .find_map(|token| {
            if ["SMTP", "ESMTP", "Postfix", "Exim", "Sendmail"]
                .iter()
                .any(|name| token.eq_ignore_ascii_case(name))
            {
                Some("smtp")
            } else if ["FTP", "vsFTPd", "ProFTPD", "Pure-FTPd"]
                .iter()
                .any(|name| token.eq_ignore_ascii_case(name))
            {
                Some("ftp")
            } else {
                None
            }
        })
}

async fn mysql(
    stream: &mut BufReader<TcpStream>,
    rules: Option<&RuleSet>,
    port: u16,
    banner: bool,
) -> io::Result<Option<Service>> {
    let mut packet = [0; 516];
    stream.read_exact(&mut packet[..4]).await?;
    let size = u32::from_le_bytes([packet[0], packet[1], packet[2], 0]) as usize;
    if packet[3] != 0 || !(1..=512).contains(&size) || (!banner && rules.is_none() && size < 17) {
        return Ok(None);
    }
    let packet = &mut packet[..4 + size];
    stream.read_exact(&mut packet[4..]).await?;
    let hint = rules.and_then(|rules| rules.identify_tcp(packet));
    let service = if hint
        .as_ref()
        .is_some_and(|service| service.confidence == Confidence::Observed)
    {
        hint
    } else {
        mysql_banner(&packet[4..]).or(hint)
    };
    Ok(with_banner(
        service,
        port,
        banner.then(|| printable_banner(packet)).flatten(),
    ))
}

fn mysql_banner(body: &[u8]) -> Option<Service> {
    let rest = body.strip_prefix(&[10])?;
    let end = rest.iter().position(|&byte| byte == 0)?;
    let fields = rest.get(end + 1..)?;
    if fields.len() < 15 || fields[12] != 0 {
        return None;
    }
    let reported = version(&rest[..end])?;
    let mut service = observed(
        "mysql",
        format!("MySQL protocol 10 greeting, server version {reported}"),
    );
    if let Some((release, _)) = reported.split_once("-MariaDB") {
        service.product = Some("MariaDB".into());
        service.version = Some(release.strip_prefix("5.5.5-").unwrap_or(release).into());
    } else {
        service.version = Some(reported.into());
    }
    Some(service)
}

async fn response_line(stream: &mut BufReader<TcpStream>) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    stream.take(128).read_until(b'\n', &mut line).await?;
    Ok(line)
}

async fn redis(stream: &mut BufReader<TcpStream>) -> io::Result<Option<Service>> {
    stream.write_all(REDIS_PING).await?;
    let line = response_line(stream).await?;
    if line.starts_with(b"-NOAUTH ") && line.ends_with(b"\r\n") {
        return Ok(Some(observed(
            "redis",
            "Redis protocol requires authentication".into(),
        )));
    }
    if line != b"+PONG\r\n" {
        return Ok(None);
    }

    let mut service = observed("redis", "Redis protocol PING returned PONG".into());
    if let Ok(Ok(Some((field, value)))) = timeout(GREETING_WAIT, redis_version(stream)).await {
        service.evidence = Some(format!("{field}:{value}"));
        service.version = Some(value);
        if field == "valkey_version" {
            service.product = Some("Valkey".into());
        }
    }
    Ok(Some(service))
}

async fn redis_version(
    stream: &mut BufReader<TcpStream>,
) -> io::Result<Option<(&'static str, String)>> {
    stream.write_all(REDIS_SERVER_INFO).await?;
    let header = response_line(stream).await?;
    let size = header
        .strip_prefix(b"$")
        .and_then(|header| header.strip_suffix(b"\r\n"))
        .and_then(|size| str::from_utf8(size).ok())
        .and_then(|size| size.parse::<usize>().ok())
        .filter(|&size| size <= 4096);
    let Some(size) = size else {
        return Ok(None);
    };
    let mut body = vec![0; size + 2];
    stream.read_exact(&mut body).await?;
    if !body.ends_with(b"\r\n") {
        return Ok(None);
    }
    for field in ["valkey_version", "redis_version"] {
        if let Some(value) = body[..size]
            .split(|&byte| byte == b'\n')
            .filter_map(|line| line.strip_prefix(field.as_bytes()))
            .filter_map(|line| line.strip_prefix(b":")?.strip_suffix(b"\r"))
            .find_map(version)
        {
            return Ok(Some((field, value.into())));
        }
    }
    Ok(None)
}

async fn memcached(stream: &mut BufReader<TcpStream>) -> io::Result<Option<Service>> {
    stream.write_all(b"version\r\n").await?;
    let line = response_line(stream).await?;
    let Some(value) = line
        .strip_prefix(b"VERSION ")
        .and_then(|line| line.strip_suffix(b"\r\n"))
        .and_then(version)
    else {
        return Ok(None);
    };
    let mut service = observed("memcached", clean(&line));
    service.version = Some(value.into());
    Ok(Some(service))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn greetings_distinguish_protocol_and_product_version() {
        let vnc = parse_banner(b"RFB 003.008\n").unwrap();
        assert_eq!(
            (vnc.name.as_str(), vnc.version.as_deref()),
            ("vnc", Some("3.8"))
        );
        assert_eq!(vnc.evidence.as_deref(), Some("RFB advertised protocol 3.8"));
        assert!(vnc.product.is_none());
        for malformed in [
            b"RFB 003.A08\n".as_slice(),
            b"RFB 003.008",
            b"RFB 3.008\n",
            b"RFB 003.008\r\n",
        ] {
            assert!(parse_banner(malformed).is_none());
        }
        let banner = b"\x0a5.5.5-10.11.6-MariaDB\0\x01\0\0\0abcdefgh\0\0\0";
        let mysql = mysql_banner(banner).unwrap();
        assert_eq!(
            (
                mysql.name.as_str(),
                mysql.product.as_deref(),
                mysql.version.as_deref()
            ),
            ("mysql", Some("MariaDB"), Some("10.11.6"))
        );
        assert!(mysql_banner(&banner[..banner.len() - 1]).is_none());
        let service = mail_banner("220 smtp.example ESMTP Postfix".into()).unwrap();
        assert_eq!(
            (
                service.name.as_str(),
                service.product.as_deref(),
                service.version.as_deref()
            ),
            ("smtp", Some("Postfix"), None)
        );
        assert!(mail_banner("220 smtp.example service ready".into()).is_none());
    }

    #[test]
    fn rsync_daemon_greetings_preserve_advertised_revisions() {
        for (banner, expected_version) in [
            (b"@RSYNCD: 29\n".as_slice(), "29"),
            (b"@RSYNCD: 31.0\n", "31.0"),
            (b"@RSYNCD: 31.2 sha512 md5\n", "31.2"),
            (b"@RSYNCD: 32.0 sha512\r\n", "32.0"),
        ] {
            let rsync = parse_banner(banner).unwrap();
            assert_eq!(rsync.name, "rsync");
            assert_eq!(rsync.confidence, Confidence::Observed);
            assert_eq!(rsync.version.as_deref(), Some(expected_version));
            assert!(rsync.product.is_none());
        }
        for malformed in [
            b"@RSYNCD: OK\n".as_slice(),
            b"@RSYNCD: 30\n",
            b"@RSYNCD: 31.\n",
            b"@RSYNCD: 31.0.1\n",
            b"@RSYNCD: 31.+1\n",
            b"@RSYNCD: 65536.0\n",
            b"@RSYNCD: 31.0\0 sha512\n",
            b"@RSYNCD: 31.0",
            b"@RSYNCD: 32.0\n",
        ] {
            assert!(parse_banner(malformed).is_none());
        }
    }

    #[tokio::test]
    async fn rfb_and_rsync_are_identified_on_alternate_ports_without_writes() {
        for (banner, expected_name, expected_version) in [
            (b"RFB 003.889\n".as_slice(), "vnc", "3.889"),
            (b"@RSYNCD: 31.0 sha512 md5\n", "rsync", "31.0"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (prefix, rest) = banner.split_at(4);
                stream.write_all(prefix).await.unwrap();
                tokio::task::yield_now().await;
                stream.write_all(rest).await.unwrap();
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            };
            let client = crate::service::identify(address, "localhost", true, &[], None);
            let ((), service) = timeout(std::time::Duration::from_secs(1), async {
                tokio::join!(server, client)
            })
            .await
            .unwrap();
            let service = service.unwrap().unwrap();
            assert_eq!(service.name, expected_name);
            assert_eq!(service.confidence, Confidence::Observed);
            assert_eq!(service.version.as_deref(), Some(expected_version));
        }
    }

    #[tokio::test]
    async fn mysql_rules_match_the_unsolicited_binary_packet() {
        let matches = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            matches.path(),
            "Probe TCP NULL q||\nmatch fixture m|^\\x0a\\0\\000\\0\\xff\\x01\\0fixture$| p/Fixture DB/\n",
        )
        .unwrap();
        let rules = RuleSet::read(matches.path()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream
                .write_all(b"\x0a\0\0\0\xff\x01\0fixture")
                .await
                .unwrap();
        };
        let client = async {
            let stream = TcpStream::connect(address).await.unwrap();
            mysql(&mut BufReader::new(stream), Some(&rules), 3306, false)
                .await
                .unwrap()
                .unwrap()
        };
        let ((), service) = timeout(std::time::Duration::from_secs(1), async {
            tokio::join!(server, client)
        })
        .await
        .unwrap();
        assert_eq!(service.product.as_deref(), Some("Fixture DB"));
        assert_eq!(service.confidence, Confidence::Observed);
    }

    #[tokio::test]
    async fn redis_queries_only_ping_and_server_version() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut query = vec![0; REDIS_PING.len()];
            stream.read_exact(&mut query).await.unwrap();
            assert_eq!(query, REDIS_PING);
            stream.write_all(b"+PONG\r\n").await.unwrap();
            query.resize(REDIS_SERVER_INFO.len(), 0);
            stream.read_exact(&mut query).await.unwrap();
            assert_eq!(query, REDIS_SERVER_INFO);
            let body = b"# Server\r\nredis_version:7.2.0\r\n";
            let header = format!("${}\r\n", body.len());
            stream.write_all(header.as_bytes()).await.unwrap();
            stream.write_all(body).await.unwrap();
            stream.write_all(b"\r\n").await.unwrap();
        };
        let client = async {
            let stream = TcpStream::connect(address).await.unwrap();
            redis(&mut BufReader::new(stream)).await.unwrap().unwrap()
        };
        let ((), service) = timeout(std::time::Duration::from_secs(1), async {
            tokio::join!(server, client)
        })
        .await
        .unwrap();
        assert_eq!(service.version.as_deref(), Some("7.2.0"));
    }
}
