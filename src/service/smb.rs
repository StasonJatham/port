use super::observed;
use crate::report::Service;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use uuid::Uuid;

const HEADER_BYTES: usize = 64;
const RESPONSE_FIXED_BYTES: usize = HEADER_BYTES + 64;
const RESPONSE_LIMIT: usize = 16 * 1024;
const DIALECTS: [u16; 5] = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311];
const DIALECT_OFFSET: usize = HEADER_BYTES + 36;
const PREAUTH_OFFSET: usize = (DIALECT_OFFSET + DIALECTS.len() * 2).next_multiple_of(8);
const SALT_BYTES: usize = 32;
const PREAUTH_DATA_BYTES: usize = 6 + SALT_BYTES;
const REQUEST_BYTES: usize = PREAUTH_OFFSET + 8 + PREAUTH_DATA_BYTES;
const MAGIC: &[u8; 4] = b"\xfeSMB";

pub(super) async fn identify(stream: &mut BufReader<TcpStream>) -> io::Result<Option<Service>> {
    timeout(Duration::from_millis(750), async {
        stream.write_all(&negotiate()).await?;
        let length = stream.read_u32().await? as usize;
        if !(RESPONSE_FIXED_BYTES..=RESPONSE_LIMIT).contains(&length) {
            return Ok(None);
        }
        let mut frame = vec![0; length];
        stream.read_exact(&mut frame).await?;
        Ok(negotiate_response(&frame))
    })
    .await
    .unwrap_or(Ok(None))
}

fn negotiate() -> [u8; 4 + REQUEST_BYTES] {
    let mut packet = [0; 4 + REQUEST_BYTES];
    packet[..4].copy_from_slice(&(REQUEST_BYTES as u32).to_be_bytes());
    let frame = &mut packet[4..];
    frame[..4].copy_from_slice(MAGIC);
    frame[4..6].copy_from_slice(&(HEADER_BYTES as u16).to_le_bytes());
    frame[14..16].copy_from_slice(&1u16.to_le_bytes());
    frame[64..66].copy_from_slice(&36u16.to_le_bytes());
    frame[66..68].copy_from_slice(&(DIALECTS.len() as u16).to_le_bytes());
    frame[68..70].copy_from_slice(&1u16.to_le_bytes());
    frame[76..92].copy_from_slice(Uuid::new_v4().as_bytes());
    frame[92..96].copy_from_slice(&(PREAUTH_OFFSET as u32).to_le_bytes());
    frame[96..98].copy_from_slice(&1u16.to_le_bytes());
    for (field, dialect) in frame[DIALECT_OFFSET..].chunks_exact_mut(2).zip(DIALECTS) {
        field.copy_from_slice(&dialect.to_le_bytes());
    }
    let context = &mut frame[PREAUTH_OFFSET..];
    context[..2].copy_from_slice(&1u16.to_le_bytes());
    context[2..4].copy_from_slice(&(PREAUTH_DATA_BYTES as u16).to_le_bytes());
    context[8..10].copy_from_slice(&1u16.to_le_bytes());
    context[10..12].copy_from_slice(&(SALT_BYTES as u16).to_le_bytes());
    context[12..14].copy_from_slice(&1u16.to_le_bytes());
    for chunk in context[14..].chunks_exact_mut(16) {
        chunk.copy_from_slice(Uuid::new_v4().as_bytes());
    }
    packet
}

fn negotiate_response(frame: &[u8]) -> Option<Service> {
    if frame.len() < RESPONSE_FIXED_BYTES
        || !frame.starts_with(MAGIC)
        || word(frame, 4)? != HEADER_BYTES as u16
        || dword(frame, 8)? != 0
        || word(frame, 12)? != 0
        || dword(frame, 16)? & 3 != 1
        || dword(frame, 20)? != 0
        || frame[24..32] != [0; 8]
        || frame[40..48] != [0; 8]
        || word(frame, 64)? != 65
    {
        return None;
    }
    let security_length = usize::from(word(frame, 122)?);
    let mut security_end = RESPONSE_FIXED_BYTES;
    if security_length != 0 {
        let offset = usize::from(word(frame, 120)?);
        security_end = offset + security_length;
        if offset < RESPONSE_FIXED_BYTES || security_end > frame.len() {
            return None;
        }
    }
    let version = match word(frame, 68)? {
        0x0202 => "2.0.2",
        0x0210 => "2.1",
        0x0300 => "3.0",
        0x0302 => "3.0.2",
        0x0311 if valid_preauth(frame, security_end) => "3.1.1",
        _ => return None,
    };
    let signing = match word(frame, 66)? & 3 {
        0 => "unadvertised",
        1 => "enabled",
        _ => "required",
    };
    let mut service = observed("smb", format!("SMB dialect {version}, signing {signing}"));
    service.version = Some(version.into());
    Some(service)
}

fn valid_preauth(frame: &[u8], security_end: usize) -> bool {
    let Some(offset) = dword(frame, 124).map(|offset| offset as usize) else {
        return false;
    };
    if offset < security_end || !offset.is_multiple_of(8) {
        return false;
    }
    let mut remaining = frame.get(offset..).unwrap_or_default();
    let mut preauth = false;
    for _ in 0..word(frame, 70).unwrap_or_default() {
        let Some(length) = word(remaining, 2).map(usize::from) else {
            return false;
        };
        let end = 8 + length;
        let Some(data) = remaining.get(8..end) else {
            return false;
        };
        if word(remaining, 0) == Some(1) {
            if preauth
                || word(data, 0) != Some(1)
                || word(data, 2).map(usize::from) != length.checked_sub(6)
                || word(data, 4) != Some(1)
            {
                return false;
            }
            preauth = true;
        }
        remaining = remaining.get(end.next_multiple_of(8)..).unwrap_or_default();
    }
    preauth
}

fn word(frame: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        frame.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn dword(frame: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        frame.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Confidence;
    use tokio::net::TcpListener;

    fn response(dialect: u16) -> Vec<u8> {
        let mut frame = vec![0; RESPONSE_FIXED_BYTES];
        frame[..4].copy_from_slice(MAGIC);
        frame[4..6].copy_from_slice(&64u16.to_le_bytes());
        frame[16] = 1;
        frame[64] = 65;
        frame[66] = 3;
        frame[68..70].copy_from_slice(&dialect.to_le_bytes());
        if dialect == 0x0311 {
            frame[70] = 1;
            frame[124..128].copy_from_slice(&(RESPONSE_FIXED_BYTES as u32).to_le_bytes());
            frame.extend_from_slice(&[1, 0, 6, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0]);
        }
        frame
    }

    #[test]
    fn validates_dialect_selection_framing_and_preauthentication_metadata() {
        for (dialect, version) in [(0x0202, "2.0.2"), (0x0210, "2.1"), (0x0311, "3.1.1")] {
            let service = negotiate_response(&response(dialect)).unwrap();
            assert_eq!(service.name, "smb");
            assert_eq!(service.confidence, Confidence::Observed);
            assert_eq!(service.version.as_deref(), Some(version));
            assert_eq!(
                service.evidence.as_deref(),
                Some(format!("SMB dialect {version}, signing required").as_str())
            );
            assert!(service.product.is_none());
        }
        assert!(negotiate_response(&response(0x02ff)).is_none());
        let frame = response(0x0311);
        for length in [20, 127, 128, frame.len() - 1] {
            assert!(negotiate_response(&frame[..length]).is_none());
        }
        for offset in [8, 12, 16, 20, 24, 40, 70, 122, 124, 130, 140] {
            let mut invalid = frame.clone();
            invalid[offset] ^= 1;
            assert!(negotiate_response(&invalid).is_none(), "offset {offset}");
        }
    }

    #[tokio::test]
    async fn negotiate_reads_fragmented_reply_without_starting_a_session() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            assert_eq!(stream.read_u32().await.unwrap() as usize, REQUEST_BYTES);
            let mut request = [0; REQUEST_BYTES];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[..4], MAGIC);
            assert_eq!(word(&request, 12), Some(0));
            assert_eq!(word(&request, DIALECT_OFFSET + 8), Some(0x0311));
            assert_eq!(dword(&request, 92), Some(PREAUTH_OFFSET as u32));
            assert_eq!(word(&request, PREAUTH_OFFSET + 10), Some(SALT_BYTES as u16));
            let response = response(0x0311);
            stream.write_u32(response.len() as u32).await.unwrap();
            stream.write_all(&response[..47]).await.unwrap();
            tokio::task::yield_now().await;
            stream.write_all(&response[47..]).await.unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        };
        let client = async {
            let mut stream = BufReader::new(TcpStream::connect(address).await.unwrap());
            identify(&mut stream).await.unwrap().unwrap()
        };
        let ((), service) = timeout(Duration::from_secs(2), async {
            tokio::join!(server, client)
        })
        .await
        .unwrap();
        assert_eq!(service.version.as_deref(), Some("3.1.1"));
    }
}
