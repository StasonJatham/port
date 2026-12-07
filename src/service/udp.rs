use super::observed;
use crate::report::Service;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use uuid::Uuid;

const DNS_QUESTION: &[u8] = b"\x09localhost\x00\x00\x01\x00\x01";
const NTP_PACKET_SIZE: usize = 48;

pub(crate) fn supports_udp_probe(port: u16) -> bool {
    matches!(port, 53 | 123)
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
        _ => return Err(io::Error::from(io::ErrorKind::InvalidInput)),
    };
    socket.send(&request[..size]).await?;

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
        let service = match port {
            53 => dns_reply(&request, &reply[..size]),
            _ => ntp_reply(&request, &reply[..size]),
        };
        if let Some(service) = service {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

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
}
