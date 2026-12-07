use super::{clean, observed, set_product};
use crate::report::Service;
use std::fmt::Write as _;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use uuid::Uuid;

const DNS_QUESTION: &[u8] = b"\x09localhost\x00\x00\x01\x00\x01";
const NTP_PACKET_SIZE: usize = 48;
const QUIC_INITIAL_SIZE: usize = 1200;
const QUIC_CID_LENGTH: u8 = 8;
const QUIC_DESTINATION_END: usize = 6 + QUIC_CID_LENGTH as usize;
const QUIC_HEADER_SIZE: usize = 7 + 2 * QUIC_CID_LENGTH as usize;
const QUIC_PROBE_VERSION: u32 = 0x1a2a3a4a;
const QUIC_MAX_VERSIONS: usize = 16;

pub(crate) fn supports_udp_probe(port: u16) -> bool {
    matches!(port, 53 | 123 | 443 | 5060 | 5683)
}

pub(crate) async fn probe_udp(socket: &UdpSocket, port: u16) -> io::Result<Service> {
    let mut request = [0; NTP_PACKET_SIZE];
    let size = match port {
        53 => {
            request[..2].copy_from_slice(&Uuid::new_v4().as_bytes()[..2]);
            request[5] = 1;
            let size = 12 + DNS_QUESTION.len();
            request[12..size].copy_from_slice(DNS_QUESTION);
            size
        }
        123 => {
            request[0] = 0x23;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            let seconds = (now.as_secs() as u32).wrapping_add(2_208_988_800);
            let fraction = ((u64::from(now.subsec_nanos()) << 32) / 1_000_000_000) as u32;
            request[40..44].copy_from_slice(&seconds.to_be_bytes());
            request[44..48].copy_from_slice(&fraction.to_be_bytes());
            NTP_PACKET_SIZE
        }
        443 => return quic_versions(socket).await,
        5060 => return sip_options(socket).await,
        5683 => return coap_ping(socket).await,
        _ => return Err(io::Error::from(io::ErrorKind::InvalidInput)),
    };
    exchange(socket, &request[..size], |reply| match port {
        53 => dns_reply(&request, reply),
        _ => ntp_reply(&request, reply),
    })
    .await
}

async fn coap_ping(socket: &UdpSocket) -> io::Result<Service> {
    let id = Uuid::new_v4();
    let [first, second, ..] = *id.as_bytes();
    let request = [0x40, 0, first, second];
    let reset = [0x70, 0, first, second];
    exchange(socket, &request, |reply| {
        (reply == reset).then(|| {
            let mut service = observed("coap", "CoAPv1 reset matched the empty ping".into());
            service.version = Some("1".into());
            service
        })
    })
    .await
}

async fn exchange(
    socket: &UdpSocket,
    request: &[u8],
    parse: impl Fn(&[u8]) -> Option<Service>,
) -> io::Result<Service> {
    socket.send(request).await?;

    let mut reply = [0; 1536];
    loop {
        let size = match socket.recv(&mut reply).await {
            #[cfg(windows)]
            Err(error)
                if error.raw_os_error()
                    == Some(windows_sys::Win32::Networking::WinSock::WSAEMSGSIZE) =>
            {
                continue;
            }
            result => result?,
        };
        if let Some(service) = parse(&reply[..size]) {
            return Ok(service);
        }
    }
}

fn dns_reply(request: &[u8; NTP_PACKET_SIZE], reply: &[u8]) -> Option<Service> {
    if reply.len() < 12 + DNS_QUESTION.len()
        || !reply.starts_with(&request[..2])
        || reply[2] & 0xf8 != 0x80
        || reply[4..6] != [0, 1]
        || !reply[12..12 + DNS_QUESTION.len()].eq_ignore_ascii_case(DNS_QUESTION)
    {
        return None;
    }
    Some(observed(
        "dns",
        format!("DNS reply, RCODE {}", reply[3] & 0x0f),
    ))
}

fn ntp_reply(request: &[u8; NTP_PACKET_SIZE], reply: &[u8]) -> Option<Service> {
    if reply.len() < NTP_PACKET_SIZE || reply[0] & 7 != 4 || reply[24..32] != request[40..48] {
        return None;
    }
    let version = (reply[0] >> 3) & 7;
    if !matches!(version, 3 | 4) {
        return None;
    }
    let mut service = observed(
        "ntp",
        format!("NTPv{version} server reply, stratum {}", reply[1]),
    );
    service.version = Some(version.to_string());
    Some(service)
}

async fn quic_versions(socket: &UdpSocket) -> io::Result<Service> {
    let ids = Uuid::new_v4();
    let (destination, source) = ids.as_bytes().split_at(QUIC_CID_LENGTH.into());
    let mut request = vec![0; QUIC_INITIAL_SIZE];
    request[0] = 0xc0;
    request[1..5].copy_from_slice(&QUIC_PROBE_VERSION.to_be_bytes());
    request[5] = QUIC_CID_LENGTH;
    request[6..QUIC_DESTINATION_END].copy_from_slice(destination);
    request[QUIC_DESTINATION_END] = QUIC_CID_LENGTH;
    request[QUIC_DESTINATION_END + 1..QUIC_HEADER_SIZE].copy_from_slice(source);
    exchange(socket, &request, |reply| {
        quic_reply(reply, destination, source)
    })
    .await
}

fn quic_reply(reply: &[u8], destination: &[u8], source: &[u8]) -> Option<Service> {
    let [header, 0, 0, 0, 0, QUIC_CID_LENGTH, rest @ ..] = reply else {
        return None;
    };
    if header & 0x80 == 0 {
        return None;
    }
    let versions = rest
        .strip_prefix(source)?
        .strip_prefix(&[QUIC_CID_LENGTH])?
        .strip_prefix(destination)?;
    let (versions, remainder) = versions.as_chunks::<4>();
    if !remainder.is_empty() || versions.is_empty() || versions.len() > QUIC_MAX_VERSIONS {
        return None;
    }

    let mut evidence = String::from("QUIC Version Negotiation, advertised versions: ");
    let mut advertised = 0;
    for version in versions.iter().copied().map(u32::from_be_bytes) {
        if matches!(version, 0 | QUIC_PROBE_VERSION) {
            return None;
        }
        if version & 0x0f0f0f0f == 0x0a0a0a0a {
            continue;
        }
        if advertised > 0 {
            evidence.push_str(", ");
        }
        match version {
            1 => evidence.push_str("v1 (0x00000001)"),
            0x6b3343cf => evidence.push_str("v2 (0x6b3343cf)"),
            _ => write!(evidence, "{version:#010x}").ok()?,
        }
        advertised += 1;
    }
    (advertised > 0).then(|| observed("quic", evidence))
}

async fn sip_options(socket: &UdpSocket) -> io::Result<Service> {
    let remote = socket.peer_addr()?;
    let local = socket.local_addr()?;
    let call_id = Uuid::new_v4().simple().to_string();
    let branch = format!("z9hG4bK{call_id}");
    let request = format!(
        "OPTIONS sip:{remote} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {local};branch={branch};rport\r\n\
         Max-Forwards: 0\r\n\
         To: <sip:{remote}>\r\n\
         From: <sip:port@{local}>;tag={call_id}\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 OPTIONS\r\n\
         Content-Length: 0\r\n\r\n"
    );
    exchange(socket, request.as_bytes(), |reply| {
        sip_reply(reply, &branch, &call_id)
    })
    .await
}

fn sip_reply(reply: &[u8], branch: &str, call_id: &str) -> Option<Service> {
    let end = reply.windows(4).position(|bytes| bytes == b"\r\n\r\n")?;
    let text = str::from_utf8(&reply[..end]).ok()?;
    let (status, headers) = text.split_once("\r\n")?;
    let code = status.strip_prefix("SIP/2.0 ")?.split_once(' ')?.0;
    if code.len() != 3 || !(100..700).contains(&code.parse::<u16>().ok()?) {
        return None;
    }

    let headers = headers.replace("\r\n ", " ").replace("\r\n\t", " ");
    let mut via = None;
    let mut id = None;
    let mut seq = None;
    let mut server = None;
    for (name, value) in headers
        .split("\r\n")
        .filter_map(|line| line.split_once(':'))
    {
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("via") || name.eq_ignore_ascii_case("v") {
            via.get_or_insert(value);
        } else if name.eq_ignore_ascii_case("call-id") || name.eq_ignore_ascii_case("i") {
            id.get_or_insert(value);
        } else if name.eq_ignore_ascii_case("cseq") {
            seq.get_or_insert(value);
        } else if name.eq_ignore_ascii_case("server") {
            server.get_or_insert(value);
        }
    }
    let branch_matches = via?
        .split(',')
        .next()?
        .split(';')
        .skip(1)
        .filter_map(|parameter| parameter.split_once('='))
        .any(|(name, value)| name.trim().eq_ignore_ascii_case("branch") && value.trim() == branch);
    let mut seq = seq?.split_whitespace();
    if !branch_matches
        || id != Some(call_id)
        || seq.next() != Some("1")
        || seq.next() != Some("OPTIONS")
        || seq.next().is_some()
    {
        return None;
    }

    let mut service = observed("sip", format!("SIP OPTIONS reply, status {code}"));
    if let Some(server) = server {
        let banner = clean(server.as_bytes());
        if let Some(token) = banner.split_whitespace().next() {
            set_product(&mut service, token, ['/']);
        }
    }
    Some(service)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Confidence;
    use std::time::Duration;

    #[tokio::test]
    async fn coap_ping_matches_only_the_empty_reset_for_its_message_id() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(server.local_addr().unwrap()).await.unwrap();
        let respond = async {
            let mut request = [0; 5];
            let (size, peer) = server.recv_from(&mut request).await.unwrap();
            assert_eq!(size, 4);
            let [0x40, 0, first, second, _] = request else {
                panic!("expected an empty CoAP confirmable message");
            };
            for invalid in [
                [0x70, 0, first, second ^ 1],
                [0x60, 0, first, second],
                [0x70, 1, first, second],
                [0xb0, 0, first, second],
            ] {
                server.send_to(&invalid, peer).await.unwrap();
            }
            server
                .send_to(&[0x70, 0, first, second, 0], peer)
                .await
                .unwrap();
            server
                .send_to(&[0x70, 0, first, second], peer)
                .await
                .unwrap();
        };
        let (service, ()) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(probe_udp(&client, 5683), respond)
        })
        .await
        .unwrap();
        let service = service.unwrap();
        assert_eq!(service.name, "coap");
        assert_eq!(service.confidence, Confidence::Observed);
        assert_eq!(service.version.as_deref(), Some("1"));
        assert!(service.product.is_none());
    }

    #[tokio::test]
    async fn udp_checks_ignore_unmatched_responses() {
        for port in [53, 123] {
            let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            client.connect(server.local_addr().unwrap()).await.unwrap();
            let reply = async {
                let mut request = [0; NTP_PACKET_SIZE];
                let (size, source) = server.recv_from(&mut request).await.unwrap();
                let mut response = request;
                let name = match port {
                    53 => {
                        assert_eq!(&request[12..size], DNS_QUESTION);
                        response[2] = 0x80;
                        response[3] = 3;
                        response[0] ^= 1;
                        "dns"
                    }
                    _ => {
                        assert_eq!(request[0], 0x23);
                        assert_eq!(size, NTP_PACKET_SIZE);
                        response[0] = 0x24;
                        response[1] = 15;
                        "ntp"
                    }
                };
                server.send_to(&response[..size], source).await.unwrap();
                if port == 53 {
                    response[0] ^= 1;
                    response[3] = 0;
                } else {
                    response[1] = 1;
                    response[24..32].copy_from_slice(&request[40..48]);
                }
                server.send_to(&response[..size], source).await.unwrap();
                name
            };
            let (service, name) = tokio::time::timeout(Duration::from_secs(1), async {
                tokio::join!(probe_udp(&client, port), reply)
            })
            .await
            .unwrap();
            let service = service.unwrap();
            assert_eq!(service.name, name);
            assert_eq!(service.version.as_deref(), (port == 123).then_some("4"));
            assert_eq!(
                service.evidence.as_deref(),
                Some(if port == 53 {
                    "DNS reply, RCODE 0"
                } else {
                    "NTPv4 server reply, stratum 1"
                })
            );
        }
    }

    #[tokio::test]
    async fn quic_negotiation_reports_only_correlated_advertised_versions() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(server.local_addr().unwrap()).await.unwrap();
        let respond = async {
            let mut request = [0; QUIC_INITIAL_SIZE + 1];
            let (size, peer) = server.recv_from(&mut request).await.unwrap();
            assert_eq!(size, QUIC_INITIAL_SIZE);
            assert_eq!(&request[..6], &[0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 8]);
            assert_eq!(request[QUIC_DESTINATION_END], 8);

            let mut header = vec![0x81, 0, 0, 0, 0, 8];
            header.extend_from_slice(&request[QUIC_DESTINATION_END + 1..QUIC_HEADER_SIZE]);
            header.push(8);
            header.extend_from_slice(&request[6..QUIC_DESTINATION_END]);
            let mut uncorrelated = header.clone();
            uncorrelated.extend_from_slice(&1u32.to_be_bytes());
            for index in [0, 4, 5, 6, QUIC_DESTINATION_END, QUIC_HEADER_SIZE - 1] {
                uncorrelated[index] ^= 0x80;
                server.send_to(&uncorrelated, peer).await.unwrap();
                uncorrelated[index] ^= 0x80;
            }
            server.send_to(&header, peer).await.unwrap();
            let mut invalid_length = header.clone();
            invalid_length.push(1);
            server.send_to(&invalid_length, peer).await.unwrap();
            invalid_length.truncate(header.len());
            for version in 1..=QUIC_MAX_VERSIONS as u32 + 1 {
                invalid_length.extend_from_slice(&version.to_be_bytes());
            }
            server.send_to(&invalid_length, peer).await.unwrap();
            for version in [0, QUIC_PROBE_VERSION, 0x2a2a2a2a] {
                let mut invalid = header.clone();
                invalid.extend_from_slice(&version.to_be_bytes());
                server.send_to(&invalid, peer).await.unwrap();
            }
            let mut matched = header;
            for version in [0x2a2a2a2a_u32, 1, 0x6b3343cf, 0x12345678] {
                matched.extend_from_slice(&version.to_be_bytes());
            }
            server.send_to(&matched, peer).await.unwrap();
        };
        let (service, ()) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(probe_udp(&client, 443), respond)
        })
        .await
        .unwrap();
        let service = service.unwrap();
        assert_eq!(service.name, "quic");
        assert_eq!(service.confidence, Confidence::Observed);
        assert!(service.product.is_none() && service.version.is_none());
        assert_eq!(
            service.evidence.as_deref(),
            Some(
                "QUIC Version Negotiation, advertised versions: v1 (0x00000001), v2 (0x6b3343cf), 0x12345678"
            )
        );
    }

    #[tokio::test]
    async fn sip_options_correlates_reply_and_reports_server_version() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = server.local_addr().unwrap();
        client.connect(target).await.unwrap();
        let respond = async {
            let mut request = [0; 1536];
            let (size, source) = server.recv_from(&mut request).await.unwrap();
            let request = str::from_utf8(&request[..size]).unwrap();
            assert!(request.starts_with(&format!("OPTIONS sip:{target} SIP/2.0\r\n")));
            assert!(request.contains("\r\nMax-Forwards: 0\r\n"));
            assert!(request.ends_with("\r\nContent-Length: 0\r\n\r\n"));
            let via = request
                .lines()
                .find_map(|line| line.strip_prefix("Via: "))
                .unwrap();
            let id = request
                .lines()
                .find_map(|line| line.strip_prefix("Call-ID: "))
                .unwrap();
            for (via, id, seq) in [
                ("SIP/2.0/UDP 127.0.0.1;branch=z9hG4bKother", id, "1 OPTIONS"),
                (via, "another-call", "1 OPTIONS"),
                (via, id, "1 INVITE"),
                (via, id, "2 OPTIONS"),
            ] {
                let unmatched = format!(
                    "SIP/2.0 200 OK\r\nv: {via}\r\ni: {id}\r\nCSeq: {seq}\r\nServer: Other/1.0\r\n\r\n"
                );
                server.send_to(unmatched.as_bytes(), source).await.unwrap();
            }
            let (transport, parameters) = via.split_once(';').unwrap();
            let matched = format!(
                "SIP/2.0 200 OK\r\nv: {transport}\r\n ;{parameters}\r\ni: {id}\r\nCSeq: 1 OPTIONS\r\nServer: ExampleSIP/2.4\r\nContent-Length: 0\r\n\r\n"
            );
            server.send_to(matched.as_bytes(), source).await.unwrap();
        };
        let (service, ()) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(probe_udp(&client, 5060), respond)
        })
        .await
        .unwrap();
        let service = service.unwrap();
        assert_eq!(service.name, "sip");
        assert_eq!(service.product.as_deref(), Some("ExampleSIP"));
        assert_eq!(service.version.as_deref(), Some("2.4"));
    }
}
