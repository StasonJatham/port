use html5gum::{DefaultEmitter, Token, Tokenizer};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

const MAX_BODY_BYTES: usize = 16 * 1024;
const MAX_CHUNK_FRAMING_BYTES: u64 = 8 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_TITLE_BYTES: usize = 256;

enum Framing {
    Length(u64),
    Close,
    Chunked,
}

pub(super) async fn read_title(
    mut stream: impl AsyncBufRead + Unpin,
    header: &[u8],
) -> Option<String> {
    let body = match framing(header)? {
        Framing::Length(length) => {
            let mut body = vec![0; length.min(MAX_BODY_BYTES as u64) as usize];
            stream.read_exact(&mut body).await.ok()?;
            body
        }
        Framing::Close => {
            let mut body = Vec::new();
            stream
                .take(MAX_BODY_BYTES as u64)
                .read_to_end(&mut body)
                .await
                .ok()?;
            body
        }
        Framing::Chunked => read_chunked(&mut stream).await?,
    };
    extract_title(&body)
}

fn framing(header: &[u8]) -> Option<Framing> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut response = httparse::Response::new(&mut headers);
    if response.parse(header).ok()? != httparse::Status::Complete(header.len())
        || !matches!(response.code?, 200..=203 | 207..=299)
    {
        return None;
    }
    let mut html = false;
    let mut length = None;
    let mut chunked = false;
    for field in response.headers {
        let value = field.value.trim_ascii();
        if field.name.eq_ignore_ascii_case("content-type") {
            if html || !is_html(value) {
                return None;
            }
            html = true;
        } else if field.name.eq_ignore_ascii_case("content-encoding") {
            if !value.eq_ignore_ascii_case(b"identity") {
                return None;
            }
        } else if field.name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.eq_ignore_ascii_case(b"chunked") || response.version != Some(1) {
                return None;
            }
            chunked = true;
        } else if field.name.eq_ignore_ascii_case("content-length") {
            for value in str::from_utf8(value).ok()?.split(',').map(str::trim_ascii) {
                if !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return None;
                }
                let value = value.parse::<u64>().ok()?;
                if length.is_some_and(|length| value != length) {
                    return None;
                }
                length = Some(value);
            }
        }
    }
    match (html, chunked, length) {
        (true, true, None) => Some(Framing::Chunked),
        (true, false, Some(length)) => Some(Framing::Length(length)),
        (true, false, None) => Some(Framing::Close),
        _ => None,
    }
}

fn is_html(value: &[u8]) -> bool {
    let mut fields = value.split(|&byte| byte == b';');
    fields
        .next()
        .is_some_and(|field| field.trim_ascii().eq_ignore_ascii_case(b"text/html"))
        && fields.all(|field| {
            let Some(index) = field.iter().position(|&byte| byte == b'=') else {
                return true;
            };
            if !field[..index].trim_ascii().eq_ignore_ascii_case(b"charset") {
                return true;
            }
            let value = field[index + 1..].trim_ascii();
            let value = value
                .strip_prefix(b"\"")
                .and_then(|value| value.strip_suffix(b"\""))
                .unwrap_or(value);
            value.eq_ignore_ascii_case(b"utf-8") || value.eq_ignore_ascii_case(b"us-ascii")
        })
}

async fn read_chunked(stream: &mut (impl AsyncBufRead + Unpin)) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    let mut line = Vec::new();
    let mut framing = MAX_CHUNK_FRAMING_BYTES;
    while body.len() < MAX_BODY_BYTES {
        line.clear();
        read_chunk_line(stream, &mut line, &mut framing).await?;
        if !line.first().is_some_and(u8::is_ascii_hexdigit) {
            return None;
        }
        let httparse::Status::Complete((parsed, length)) =
            httparse::parse_chunk_size(&line).ok()?
        else {
            return None;
        };
        if parsed != line.len() {
            return None;
        }
        if length == 0 {
            line.clear();
            while read_chunk_line(stream, &mut line, &mut framing).await? != 2 {}
            let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
            let httparse::Status::Complete((parsed, _)) =
                httparse::parse_headers(&line, &mut headers).ok()?
            else {
                return None;
            };
            return (parsed == line.len()).then_some(body);
        }
        let offset = body.len();
        let received = length.min((MAX_BODY_BYTES - offset) as u64) as usize;
        body.resize(offset + received, 0);
        stream.read_exact(&mut body[offset..]).await.ok()?;
        if length == received as u64 {
            framing = framing.checked_sub(2)?;
            let mut ending = [0; 2];
            stream.read_exact(&mut ending).await.ok()?;
            if ending != *b"\r\n" {
                return None;
            }
        }
    }
    Some(body)
}

async fn read_chunk_line(
    stream: &mut (impl AsyncBufRead + Unpin),
    buffer: &mut Vec<u8>,
    framing: &mut u64,
) -> Option<usize> {
    let length = stream.take(*framing).read_until(b'\n', buffer).await.ok()?;
    *framing -= length as u64;
    (length >= 2 && buffer.ends_with(b"\r\n")).then_some(length)
}

fn extract_title(body: &[u8]) -> Option<String> {
    let mut emitter = DefaultEmitter::<()>::default();
    emitter.naively_switch_states(true);
    let mut excluded = Vec::new();
    let mut title = None::<Vec<u8>>;
    for token in Tokenizer::new_with_emitter(body, emitter).flatten() {
        match token {
            Token::StartTag(tag) => match tag.name.as_slice() {
                b"title" if excluded.is_empty() => title = Some(Vec::new()),
                b"svg" | b"math" if !tag.self_closing => excluded.push(tag.name),
                b"template" | b"select" | b"noframes" => excluded.push(tag.name),
                _ => {}
            },
            Token::EndTag(tag) if tag.name.as_slice() == b"title" && title.is_some() => {
                return sanitize_title(&title?);
            }
            Token::EndTag(tag) if excluded.last() == Some(&tag.name) => {
                excluded.pop();
            }
            Token::String(value) => {
                if let Some(title) = &mut title {
                    title.extend_from_slice(&value.value);
                }
            }
            _ => {}
        }
    }
    None
}

fn sanitize_title(bytes: &[u8]) -> Option<String> {
    let decoded = String::from_utf8_lossy(bytes);
    let mut title = String::new();
    let mut space = false;
    for character in decoded.chars() {
        if character.is_whitespace() {
            space = !title.is_empty();
        } else if !character.is_control()
            && !matches!(
                character,
                '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}' | '\u{feff}'
            )
        {
            if title.len() + usize::from(space) + character.len_utf8() > MAX_TITLE_BYTES {
                break;
            }
            if space {
                title.push(' ');
                space = false;
            }
            title.push(character);
        }
    }
    (!title.is_empty()).then_some(title)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn collects_titles_from_length_and_close_framing() {
        let body = b"<!-- <title>Comment</title> --><script>let x = '<title>Script</title>';</script>\
                     <textarea><title>Input</title></textarea><template><title>Template</title></template>\
                     <svg><title>Vector</title></svg><HEAD><TiTlE id='heading'>\r\n\t \
                     Routes &amp; Tools&nbsp; &#x2603; &#x202e;<b>text</b> </TITLE></HEAD>";
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: Text/HTML; charset=\"UTF-8\"\r\nContent-Length: {}\r\n\r\n",
            body.len(),
        );
        let expected = Some("Routes & Tools ☃ <b>text</b>");
        assert_eq!(
            read_title(&body[..], header.as_bytes()).await.as_deref(),
            expected
        );
        let close_header = b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n";
        assert_eq!(
            read_title(&body[..], close_header).await.as_deref(),
            expected
        );
    }

    #[tokio::test]
    async fn validates_chunk_boundaries_and_entity_decoding() {
        let header =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: Chunked\r\n\r\n";
        let body =
            b"6;x=y\r\n<title\r\n4\r\n>A &\r\nE\r\namp; B</title>\r\n0\r\nX-Trace: ok\r\n\r\n";
        assert_eq!(
            read_title(&body[..], header).await.as_deref(),
            Some("A & B")
        );
        for invalid in [
            b"e\r\n<title>A</titl\n\r\n0\r\n\r\n".as_slice(),
            b"10\r\n<title>X</title>ZZ0\r\n\r\n".as_slice(),
            b"10\r\n<title>X</title>\r\n0\r\nbroken trailer\r\n\r\n".as_slice(),
            b"10\r\n<title>X</title>\r\n0\r\n".as_slice(),
        ] {
            assert!(read_title(invalid, header).await.is_none());
        }
    }

    #[tokio::test]
    async fn rejects_unsupported_responses_and_bounds_titles() {
        let body = b"<title>Should be skipped</title>";
        for header in [
            b"HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Type: text/html\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=UTF-16\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 200\r\n\r\n".as_slice(),
        ] {
            assert!(read_title(&body[..], header).await.is_none());
        }
        let header = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
        assert!(
            read_title(b"<title>  &nbsp; </title>".as_slice(), header)
                .await
                .is_none()
        );
        assert!(
            read_title(b"<title>Never closed".as_slice(), header)
                .await
                .is_none()
        );
        let long = format!("<title>{}</title>", "☃".repeat(MAX_TITLE_BYTES));
        let title = read_title(long.as_bytes(), header).await.unwrap();
        assert_eq!(title, "☃".repeat(MAX_TITLE_BYTES / 3));
        let too_late = format!(
            "{}<title>Outside prefix</title>",
            " ".repeat(MAX_BODY_BYTES)
        );
        assert!(read_title(too_late.as_bytes(), header).await.is_none());
    }
}
