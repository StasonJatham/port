use crate::report::TraceRoute;
use std::net::IpAddr;
use tokio_util::sync::CancellationToken;

#[cfg(windows)]
mod windows;

const MAX_HOPS: u8 = 16;
const WAIT_MS: u32 = 300;
const CANCELLED: &str = "Route trace cancelled";
const NOT_REACHED: &str = "Destination did not reply within the hop limit";

pub(super) async fn trace(address: IpAddr, cancel: &CancellationToken) -> TraceRoute {
    if cancel.is_cancelled() {
        return trace_failure(CANCELLED);
    }
    let token = cancel.clone();
    let mut route = tokio::task::spawn_blocking(move || {
        if token.is_cancelled() {
            trace_failure(CANCELLED)
        } else {
            trace_pinned(address, &token)
        }
    })
    .await
    .unwrap_or_else(|_| trace_failure("Route trace worker failed"));
    if cancel.is_cancelled() {
        route.notice = Some(CANCELLED.into());
    }
    route
}

fn trace_failure(notice: &str) -> TraceRoute {
    TraceRoute {
        hops: Vec::new(),
        notice: Some(notice.into()),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn trace_pinned(address: IpAddr, _: &CancellationToken) -> TraceRoute {
    use crate::report::TraceHop;
    use std::time::Duration;

    match hoptrace::Tracer::new()
        .max_hops(MAX_HOPS)
        .cycles(1)
        .send_gap(Duration::from_millis(5))
        .wait(Duration::from_millis(u64::from(WAIT_MS)))
        .trace(address)
    {
        Ok(route) => TraceRoute {
            hops: route
                .hops
                .into_iter()
                .map(|hop| TraceHop {
                    number: hop.ttl,
                    address: hop.addr,
                    rtt_ms: hop.avg.map(|rtt| rtt.as_secs_f64() * 1_000.0),
                })
                .collect(),
            notice: (!route.reached).then(|| NOT_REACHED.into()),
        },
        Err(hoptrace::Error::NotPermitted(_)) => {
            trace_failure("Host policy does not allow unprivileged ICMP sockets")
        }
        Err(error) => trace_failure(&format!("Route trace failed: {error}")),
    }
}

#[cfg(windows)]
fn trace_pinned(address: IpAddr, cancel: &CancellationToken) -> TraceRoute {
    windows::trace_pinned(address, cancel)
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn trace_pinned(_: IpAddr, _: &CancellationToken) -> TraceRoute {
    trace_failure("Native route tracing is unavailable on this platform")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pre_cancelled_trace_reports_no_hops() {
        let token = CancellationToken::new();
        token.cancel();
        let route = trace("127.0.0.1".parse().unwrap(), &token).await;
        assert!(route.hops.is_empty());
        assert_eq!(route.notice.as_deref(), Some(CANCELLED));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn native_trace_reaches_ipv4_and_ipv6_loopback() {
        for address in ["127.0.0.1", "::1"] {
            let address = address.parse().unwrap();
            let route = trace(address, &CancellationToken::new()).await;
            assert!(route.notice.is_none(), "{:?}", route.notice);
            assert_eq!(route.hops.len(), 1);
            assert_eq!(route.hops[0].number, 1);
            assert_eq!(route.hops[0].address, Some(address));
        }
    }
}
