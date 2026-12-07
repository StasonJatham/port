use super::observed;
use crate::report::Service;
use std::collections::HashSet;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

const PROTOCOL_HEADER: &[u8; 8] = b"AMQP\0\0\x09\x01";
const PROBE_DEADLINE: Duration = Duration::from_millis(750);
const MAX_PAYLOAD_BYTES: u32 = 4096 - 8;
const MAX_TABLE_DEPTH: usize = 8;
const MAX_TABLE_FIELDS: usize = 128;
const MAX_PROPERTY_BYTES: usize = 128;

#[derive(Clone, Copy)]
enum ShortField {
    RabbitMqInteger,
    StandardString,
}

enum Value<'a> {
    Text(&'a [u8]),
    Other,
}

#[derive(Default)]
struct Metadata<'a> {
    product: Option<&'a str>,
    version: Option<&'a str>,
}

pub(super) async fn identify(stream: &mut BufReader<TcpStream>) -> io::Result<Option<Service>> {
    match timeout(PROBE_DEADLINE, read_start(stream)).await {
        Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Ok(result) => result,
        Err(_) => Ok(None),
    }
}

async fn read_start(stream: &mut BufReader<TcpStream>) -> io::Result<Option<Service>> {
    stream.write_all(PROTOCOL_HEADER).await?;
    let mut header = [0; 7];
    stream.read_exact(&mut header).await?;
    let [1, 0, 0, length @ ..] = header else {
        return Ok(None);
    };
    let length = u32::from_be_bytes(length);
    if !(18..=MAX_PAYLOAD_BYTES).contains(&length) {
        return Ok(None);
    }
    let mut frame = vec![0; length as usize + 1];
    stream.read_exact(&mut frame).await?;
    Ok(parse_start(&frame))
}

fn parse_start(frame: &[u8]) -> Option<Service> {
    let (&0xce, payload) = frame.split_last()? else {
        return None;
    };
    let [0, 10, 0, 10, 0, 9, fields @ ..] = payload else {
        return None;
    };
    let mut fields = fields;
    let properties = long_string(&mut fields)?;
    let mechanisms = long_string(&mut fields)?;
    let locales = long_string(&mut fields)?;
    if !fields.is_empty() || !token_list(mechanisms) || !token_list(locales) {
        return None;
    }

    let metadata = table(properties, 0, ShortField::RabbitMqInteger)
        .or_else(|| table(properties, 0, ShortField::StandardString))?;
    let mut service = observed("amqp", "AMQP 0-9-1 Connection.Start".into());
    service.product = metadata.product.map(str::to_owned);
    service.version = metadata.version.map(str::to_owned);
    Some(service)
}

fn token_list(bytes: &[u8]) -> bool {
    bytes.iter().any(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b' ' | b'.' | b'-' | b'_'))
}

fn table(mut bytes: &[u8], depth: usize, short: ShortField) -> Option<Metadata<'_>> {
    let mut metadata = Metadata::default();
    let mut names = HashSet::new();
    while !bytes.is_empty() {
        let name = short_string(&mut bytes)?;
        if !valid_name(name) || names.len() == MAX_TABLE_FIELDS || !names.insert(name) {
            return None;
        }
        let field = value(&mut bytes, depth, short)?;
        if depth == 0 {
            match name {
                b"product" => metadata.product = advertised_text(field)?,
                b"version" => metadata.version = advertised_text(field)?,
                _ => {}
            }
        }
    }
    Some(metadata)
}

fn valid_name(name: &[u8]) -> bool {
    let Some((first, rest)) = name.split_first() else {
        return false;
    };
    name.len() <= MAX_PROPERTY_BYTES
        && (first.is_ascii_alphabetic() || matches!(first, b'$' | b'#'))
        && rest.iter().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'$' | b'#' | b'_' | b'.' | b'-')
        })
}

fn value<'a>(input: &mut &'a [u8], depth: usize, short: ShortField) -> Option<Value<'a>> {
    let tag = take(input, 1)?[0];
    match tag {
        b'S' => return Some(Value::Text(long_string(input)?)),
        b's' if matches!(short, ShortField::StandardString) => {
            return Some(Value::Text(short_string(input)?));
        }
        b'x' => {
            long_string(input)?;
        }
        b't' | b'b' | b'B' => {
            take(input, 1)?;
        }
        b'U' | b'u' | b's' => {
            take(input, 2)?;
        }
        b'I' | b'i' | b'f' => {
            take(input, 4)?;
        }
        b'D' => {
            take(input, 5)?;
        }
        b'L' | b'l' | b'd' | b'T' => {
            take(input, 8)?;
        }
        b'F' if depth < MAX_TABLE_DEPTH => {
            table(long_string(input)?, depth + 1, short)?;
        }
        b'A' if depth < MAX_TABLE_DEPTH => {
            let mut array = long_string(input)?;
            while !array.is_empty() {
                value(&mut array, depth + 1, short)?;
            }
        }
        b'V' => {}
        _ => return None,
    }
    Some(Value::Other)
}

fn advertised_text(value: Value<'_>) -> Option<Option<&str>> {
    let Value::Text(bytes) = value else {
        return None;
    };
    let value = str::from_utf8(bytes).ok()?;
    if bytes.len() > MAX_PROPERTY_BYTES
        || value.chars().any(|character| {
            character.is_control()
                || (character != ' ' && character.is_whitespace())
                || matches!(character, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
    {
        return None;
    }
    let value = value.trim();
    Some((!value.is_empty()).then_some(value))
}

fn short_string<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = usize::from(take(input, 1)?[0]);
    take(input, length)
}

fn long_string<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = u32::from_be_bytes(take(input, 4)?.try_into().ok()?);
    take(input, usize::try_from(length).ok()?)
}

fn take<'a>(input: &mut &'a [u8], length: usize) -> Option<&'a [u8]> {
    let (field, rest) = input.split_at_checked(length)?;
    *input = rest;
    Some(field)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Confidence;
    use tokio::net::TcpListener;

    fn long_field(output: &mut Vec<u8>, value: &[u8]) {
        output.extend_from_slice(&(value.len() as u32).to_be_bytes());
        output.extend_from_slice(value);
    }

    fn start_frame(properties: &[u8]) -> Vec<u8> {
        let mut payload = vec![0, 10, 0, 10, 0, 9];
        long_field(&mut payload, properties);
        long_field(&mut payload, b"PLAIN AMQPLAIN");
        long_field(&mut payload, b"en_US");
        let mut frame = vec![1, 0, 0];
        long_field(&mut frame, &payload);
        frame.push(0xce);
        frame
    }

    async fn fixture(response: &[u8]) -> Option<Service> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let serve = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 8];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request, *b"AMQP\0\0\x09\x01");
            stream.write_all(response).await.unwrap();
            stream.shutdown().await.unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        };
        let discover = async {
            let stream = TcpStream::connect(address).await.unwrap();
            identify(&mut BufReader::new(stream)).await.unwrap()
        };
        let (service, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(discover, serve)
        })
        .await
        .unwrap();
        service
    }

    #[tokio::test]
    async fn amqp_reports_broker_greeting_without_sending_start_ok() {
        let mut properties = b"\x0ccapabilitiesF".to_vec();
        long_field(&mut properties, b"\x12connection.blockedt\x01");
        properties.extend_from_slice(b"\x07productS");
        long_field(&mut properties, b"ExampleMQ");
        properties.extend_from_slice(b"\x07versions\x052.3.4");
        let service = fixture(&start_frame(&properties)).await.unwrap();
        assert_eq!(service.name, "amqp");
        assert_eq!(service.confidence, Confidence::Observed);
        assert_eq!(service.product.as_deref(), Some("ExampleMQ"));
        assert_eq!(service.version.as_deref(), Some("2.3.4"));

        let service = fixture(&start_frame(&[])).await.unwrap();
        assert_eq!(service.name, "amqp");
        assert!(service.product.is_none() && service.version.is_none());
    }

    #[tokio::test]
    async fn amqp_rejects_malformed_and_partial_greetings() {
        let frame = start_frame(&[]);
        for index in [0, 2, 10, 12, 16, frame.len() - 1] {
            let mut invalid = frame.clone();
            invalid[index] ^= 1;
            assert!(fixture(&invalid).await.is_none(), "bad byte at {index}");
        }
        assert!(fixture(&frame[..frame.len() - 2]).await.is_none());
        assert!(fixture(&[1, 0, 0, 0xff, 0xff, 0xff, 0xff]).await.is_none());

        for properties in [
            b"\x07productS\0\0\0\x01\x1b".as_slice(),
            b"\x07versionI\0\0\0\x01".as_slice(),
            b"\x07productS\0\0\0\x01X\x07productS\0\0\0\x01Y".as_slice(),
            b"\x07unknownF\0\0\0\x03\x01xt".as_slice(),
        ] {
            assert!(fixture(&start_frame(properties)).await.is_none());
        }
    }
}
