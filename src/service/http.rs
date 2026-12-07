use crate::report::{Confidence, Service};
use crate::service_rules::{HTTP_REQUEST, RuleSet, nse};
use html5gum::{DefaultEmitter, Token, Tokenizer};
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, timeout_at};

const HEADER_LIMIT: usize = 8192;
const BODY_LIMIT: usize = 16 * 1024;
const BODY_WAIT: Duration = Duration::from_millis(150);

struct Head {
    length: usize,
    status: Option<u16>,
    server: Option<String>,
    body_limit: usize,
    chunked: bool,
    html: bool,
    nse: Option<NseHead>,
}

struct NseHead {
    content_type: Option<Vec<u8>>,
    location: Option<Vec<u8>>,
    identity: bool,
}

pub(super) async fn probe(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    service_name: &str,
    rules: &Arc<RuleSet>,
    deadline: Instant,
    scripts: &[Arc<nse::Script>],
) -> io::Result<Option<Service>> {
    stream.write_all(HTTP_REQUEST).await?;
    stream.flush().await?;
    let mut buffer = Vec::with_capacity(1024);
    let run_title = scripts
        .iter()
        .any(|script| script.kind() == nse::Kind::Title);
    let Some(head) = read_head(stream, &mut buffer, run_title).await? else {
        return Ok(None);
    };

    let extras_deadline = deadline - Duration::from_millis(5);
    let length = head.length + head.body_limit;
    buffer.truncate(length);
    if buffer.len() < length && Instant::now() < extras_deadline {
        let body_deadline = (Instant::now() + BODY_WAIT).min(extras_deadline);
        let remaining = (length - buffer.len()) as u64;
        let _ = timeout_at(
            body_deadline,
            stream.take(remaining).read_to_end(&mut buffer),
        )
        .await;
    }

    let body = &buffer[head.length..];
    let decoded = (head.chunked
        && (head.html || head.nse.as_ref().is_some_and(|data| data.identity)))
    .then(|| unchunk(body));
    let body = decoded.as_deref().unwrap_or(body);
    let title = head.html.then(|| html_title(body)).flatten();
    let matched = if Instant::now() < extras_deadline {
        timeout_at(extras_deadline, rules.identify_http(&buffer))
            .await
            .ok()
            .flatten()
    } else {
        None
    };
    let data = head.nse.as_ref();
    let response = nse::Response {
        status: head.status,
        body: data.is_some_and(|data| data.identity).then_some(body),
        content_type: data.and_then(|data| data.content_type.as_deref()),
        location: data.and_then(|data| data.location.as_deref()),
        head: &buffer[..head.length],
    };
    let mut service = matched.unwrap_or_else(|| Service {
        name: service_name.into(),
        confidence: Confidence::Observed,
        product: None,
        version: None,
        evidence: None,
        fingerprint: None,
    });
    service.name = service_name.into();
    service.evidence = None;
    if service.product.is_none() {
        service.product.clone_from(&head.server);
    }
    if head.server.is_some() || title.is_some() {
        let fingerprint = service.fingerprint.get_or_insert_with(Default::default);
        fingerprint.http_server = head.server;
        fingerprint.http_title = title;
    }
    for script in scripts {
        let output = script.run(&response).unwrap_or_else(|error| {
            Some(nse::Output {
                error: Some(error.to_string()),
                ..Default::default()
            })
        });
        if let Some(output) = output {
            service
                .fingerprint
                .get_or_insert_with(Default::default)
                .scripts
                .insert(script.kind().name().into(), output);
        }
    }
    Ok(Some(service))
}

async fn read_head(
    stream: &mut (impl AsyncRead + Unpin),
    buffer: &mut Vec<u8>,
    run_title: bool,
) -> io::Result<Option<Head>> {
    let mut stream = stream.take(HEADER_LIMIT as u64);
    loop {
        let start = buffer.len().saturating_sub(3);
        if stream.read_buf(buffer).await? == 0 {
            return Ok(None);
        }
        if buffer[start..].windows(4).any(|bytes| bytes == b"\r\n\r\n") {
            return Ok(parse_head(buffer, run_title));
        }
    }
}

fn parse_head(buffer: &[u8], run_title: bool) -> Option<Head> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut response = httparse::Response::new(&mut headers);
    let httparse::Status::Complete(length) = response.parse(buffer).ok()? else {
        return None;
    };
    let header = |name: &str| {
        response
            .headers
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value)
    };
    let chunked = header("Transfer-Encoding").is_some_and(|value| {
        value
            .split(|&byte| byte == b',')
            .next_back()
            .is_some_and(|coding| coding.trim_ascii().eq_ignore_ascii_case(b"chunked"))
    });
    let body_limit = match response.code {
        Some(100..=199 | 204 | 304) => 0,
        _ if chunked => BODY_LIMIT,
        _ => header("Content-Length")
            .and_then(|bytes| str::from_utf8(bytes.trim_ascii()).ok())
            .and_then(|size| size.parse::<usize>().ok())
            .unwrap_or(BODY_LIMIT)
            .min(BODY_LIMIT),
    };
    let identity =
        header("Content-Encoding").is_none_or(|value| value.eq_ignore_ascii_case(b"identity"));
    let content_type = header("Content-Type");
    let html = identity
        && content_type.is_none_or(|value| {
            let media_type = value
                .split(|&byte| byte == b';')
                .next()
                .unwrap_or_default()
                .trim_ascii();
            media_type.eq_ignore_ascii_case(b"text/html")
                || media_type.eq_ignore_ascii_case(b"application/xhtml+xml")
        });
    Some(Head {
        length,
        status: response.code,
        server: header("Server").map(|value| {
            String::from_utf8_lossy(&value[..value.len().min(512)])
                .trim()
                .to_owned()
        }),
        body_limit,
        chunked,
        html,
        nse: run_title.then(|| NseHead {
            content_type: content_type.map(<[u8]>::to_vec),
            location: header("Location").map(<[u8]>::to_vec),
            identity,
        }),
    })
}

fn unchunk(mut body: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::new();
    while let Ok(httparse::Status::Complete((start, length))) = httparse::parse_chunk_size(body) {
        if length == 0 {
            break;
        }
        let data = &body[start..];
        let available = data
            .len()
            .min(usize::try_from(length).unwrap_or(usize::MAX));
        decoded.extend_from_slice(&data[..available]);
        let Some(next) = data[available..].strip_prefix(b"\r\n") else {
            break;
        };
        body = next;
    }
    decoded
}

fn html_title(body: &[u8]) -> Option<String> {
    let mut emitter = DefaultEmitter::<()>::default();
    emitter.naively_switch_states(true);
    let mut title = None;
    for token in Tokenizer::new_with_emitter(body, emitter).flatten() {
        match token {
            Token::StartTag(tag) if tag.name.as_slice() == b"title" => title = Some(Vec::new()),
            Token::String(text) if let Some(title) = &mut title => {
                title.extend_from_slice(&text.value)
            }
            Token::EndTag(tag) if tag.name.as_slice() == b"title" => {
                let title = title?;
                let title = String::from_utf8_lossy(&title)
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                return (!title.is_empty()).then(|| title.chars().take(256).collect());
            }
            _ => {}
        }
    }
    None
}
