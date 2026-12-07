use std::{
    env, io,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header, uri::Authority},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use tokio::{net::TcpListener, time::timeout};
use uuid::Uuid;

#[derive(Clone)]
struct App {
    client: Client<HttpConnector, Body>,
    api: SocketAddr,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let api = loopback_address("PORT_API_ADDR", "127.0.0.1:8080")?;
    let listener = TcpListener::bind(loopback_address("PORT_UI_ADDR", "127.0.0.1:8081")?).await?;
    let address = listener.local_addr()?;
    let state = App {
        client: Client::builder(TokioExecutor::new()).build_http(),
        api,
    };
    let router = Router::new()
        .route("/", get(|| async { Html(include_str!("../index.html")) }))
        .route(
            "/app.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                    include_str!("../app.css"),
                )
            }),
        )
        .route(
            "/app.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../app.js"),
                )
            }),
        )
        .route(
            "/port.png",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "image/png")],
                    include_bytes!("../../../assets/port.png").as_slice(),
                )
            }),
        )
        .route("/api/scans", post(submit))
        .route("/api/scans/{id}", get(job).delete(job))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(middleware::from_fn_with_state(address, same_origin))
        .with_state(state);

    eprintln!("port web example listening on http://{address}");
    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
}

fn loopback_address(key: &str, default: &str) -> io::Result<SocketAddr> {
    env::var(key)
        .unwrap_or_else(|_| default.into())
        .parse::<SocketAddr>()
        .ok()
        .filter(|address| address.ip().is_loopback())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{key} requires a loopback IP and port"),
            )
        })
}

async fn same_origin(State(address): State<SocketAddr>, request: Request, next: Next) -> Response {
    if !is_local_origin(request.headers(), address) {
        return (
            StatusCode::FORBIDDEN,
            "Open the UI directly on its loopback address",
        )
            .into_response();
    }
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        ),
    );
    response
}

fn is_local_origin(headers: &HeaderMap, address: SocketAddr) -> bool {
    let mut hosts = headers.get_all(header::HOST).iter();
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let host = hosts.next().and_then(|value| value.to_str().ok());
    let valid_host = host
        .and_then(|host| host.parse::<Authority>().ok())
        .is_some_and(|authority| {
            let name = authority.host();
            authority.port_u16().unwrap_or(80) == address.port()
                && (name.eq_ignore_ascii_case("localhost")
                    || name
                        .trim_matches(['[', ']'])
                        .parse::<IpAddr>()
                        .is_ok_and(|ip| ip == address.ip()))
        });
    let valid_origin = origins.next().is_none_or(|origin| {
        host.zip(origin.to_str().ok())
            .is_some_and(|(host, origin)| origin.eq_ignore_ascii_case(&format!("http://{host}")))
    });
    valid_host && valid_origin && hosts.next().is_none() && origins.next().is_none()
}

async fn submit(State(app): State<App>, Json(input): Json<serde_json::Value>) -> Response {
    forward(
        app,
        Method::POST,
        "/v1/scans",
        Body::from(input.to_string()),
    )
    .await
}

async fn job(State(app): State<App>, Path(id): Path<Uuid>, method: Method) -> Response {
    forward(app, method, &format!("/v1/scans/{id}"), Body::empty()).await
}

async fn forward(app: App, method: Method, path: &str, body: Body) -> Response {
    let response_timeout = if method == Method::POST { 60 } else { 5 };
    let request = Request::builder()
        .method(method)
        .uri(format!("http://{}{}", app.api, path))
        .header(header::CONTENT_TYPE, "application/json")
        .body(body)
        .expect("a loopback address and a fixed API route form a valid request");
    match timeout(
        Duration::from_secs(response_timeout),
        app.client.request(request),
    )
    .await
    {
        Ok(Ok(response)) => {
            let (mut parts, body) = response.into_parts();
            let mut response = (parts.status, Body::new(body)).into_response();
            if let Some(content_type) = parts.headers.remove(header::CONTENT_TYPE) {
                response
                    .headers_mut()
                    .insert(header::CONTENT_TYPE, content_type);
            }
            response
        }
        Ok(Err(_)) => (
            StatusCode::BAD_GATEWAY,
            "Could not reach the port API. Check that port serve is running.",
        )
            .into_response(),
        Err(_) => (
            StatusCode::GATEWAY_TIMEOUT,
            "The port API took too long to respond.",
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_loopback_host_and_matching_browser_origin() {
        let address = SocketAddr::from(([127, 0, 0, 1], 8081));
        let mut headers = HeaderMap::new();
        assert!(!is_local_origin(&headers, address));
        headers.insert(header::HOST, HeaderValue::from_static("127.0.0.1:8081"));
        assert!(is_local_origin(&headers, address));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://127.0.0.1:8080"),
        );
        assert!(!is_local_origin(&headers, address));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://127.0.0.1:8081"),
        );
        assert!(is_local_origin(&headers, address));
        headers.insert(
            header::HOST,
            HeaderValue::from_static("outside.example:8081"),
        );
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://outside.example:8081"),
        );
        assert!(!is_local_origin(&headers, address));
    }
}
