use super::{GREETING_WAIT, observed};
use crate::report::Service;
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

const STARTUP_REQUEST: [u8; 9] = [0, 0, 0, 9, 0, 4, 0, 0, 0];
const MAX_ERROR_BODY: usize = 1024;

pub(super) async fn identify(stream: &mut BufReader<TcpStream>) -> io::Result<Option<Service>> {
    let response = timeout(GREETING_WAIT, async {
        stream.write_all(&STARTUP_REQUEST).await?;
        let mut header = [0; 5];
        stream.read_exact(&mut header).await?;
        let [b'E', a, b, c, d] = header else {
            return Ok(false);
        };
        let length = u32::from_be_bytes([a, b, c, d]) as usize;
        if !(5..=4 + MAX_ERROR_BODY).contains(&length) {
            return Ok(false);
        }
        let mut body = [0; MAX_ERROR_BODY];
        let body = &mut body[..length - 4];
        stream.read_exact(body).await?;
        Ok::<_, io::Error>(is_startup_rejection(body))
    })
    .await;
    match response {
        Ok(Ok(true)) => Ok(Some(observed(
            "postgresql",
            "PostgreSQL startup protocol rejection (SQLSTATE 0A000)".into(),
        ))),
        Ok(Err(error)) if error.kind() != io::ErrorKind::UnexpectedEof => Err(error),
        _ => Ok(None),
    }
}

fn is_startup_rejection(body: &[u8]) -> bool {
    let Some(fields) = body.strip_suffix(b"\0\0") else {
        return false;
    };
    let mut seen = [false; 256];
    let mut localized_severity = None;
    let mut severity = None;
    let mut code = None;
    let mut message = None;
    let mut routine = None;
    for field in fields.split(|&byte| byte == 0) {
        let Some((&tag, value)) = field.split_first() else {
            return false;
        };
        if std::mem::replace(&mut seen[usize::from(tag)], true) {
            return false;
        }
        match tag {
            b'S' => localized_severity = Some(value),
            b'V' => severity = Some(value),
            b'C' => code = Some(value),
            b'M' => message = Some(value),
            b'R' => routine = Some(value),
            _ => {}
        }
    }
    localized_severity.is_some_and(|value| !value.is_empty())
        && severity.or(localized_severity) == Some(b"FATAL".as_slice())
        && code == Some(b"0A000".as_slice())
        && message.is_some_and(|value| {
            !value.is_empty()
                && (value.starts_with(b"unsupported frontend protocol 4.0:")
                    || routine == Some(b"ProcessStartupPacket".as_slice()))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Confidence;
    use std::time::Duration;
    use tokio::net::TcpListener;

    fn error_frame(fields: &[u8]) -> Vec<u8> {
        let mut frame = vec![b'E'];
        frame.extend_from_slice(&(u32::try_from(fields.len()).unwrap() + 4).to_be_bytes());
        frame.extend_from_slice(fields);
        frame
    }

    #[tokio::test]
    async fn only_complete_postgresql_startup_rejections_are_observed() {
        let valid = error_frame(
            b"C0A000\0SFATAL\0Munsupported frontend protocol 4.0: server supports protocol 3\0\0",
        );
        let localized = error_frame(
            b"SGRAVE\0VFATAL\0C0A000\0Mprotocole non pris en charge\0RProcessStartupPacket\0\0",
        );
        let malformed = error_frame(b"SFATAL\0C0A000\0Munsupported frontend protocol 4.0:\0");
        let ambiguous = error_frame(b"SFATAL\0C0A000\0Mrequest rejected\0\0");
        let duplicate =
            error_frame(b"SFATAL\0C0A000\0Munsupported frontend protocol 4.0:\0C28000\0\0");
        let oversized = vec![b'E', 0x7f, 0xff, 0xff, 0xff];
        let partial = valid[..valid.len() - 3].to_vec();
        for (frame, expected) in [
            (valid, true),
            (localized, true),
            (malformed, false),
            (ambiguous, false),
            (duplicate, false),
            (oversized, false),
            (partial, false),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut packet = [0; 9];
                stream.read_exact(&mut packet).await.unwrap();
                assert_eq!(packet, [0, 0, 0, 9, 0, 4, 0, 0, 0]);
                stream.write_all(&frame[..3]).await.unwrap();
                tokio::task::yield_now().await;
                stream.write_all(&frame[3..]).await.unwrap();
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            };
            let client = async {
                let stream = TcpStream::connect(address).await.unwrap();
                identify(&mut BufReader::new(stream)).await.unwrap()
            };
            let ((), service) = timeout(Duration::from_secs(2), async {
                tokio::join!(server, client)
            })
            .await
            .unwrap();
            assert_eq!(service.is_some(), expected);
            if let Some(service) = service {
                assert_eq!(service.name, "postgresql");
                assert_eq!(service.confidence, Confidence::Observed);
                assert!(service.product.is_none());
                assert!(service.version.is_none());
            }
        }
    }
}
