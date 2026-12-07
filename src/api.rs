use std::{
    collections::VecDeque,
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError},
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Request, State, rejection::JsonRejection},
    http::{HeaderValue, StatusCode, header, uri::Authority},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use tokio::{
    net::TcpListener,
    sync::{Mutex as AsyncMutex, Semaphore},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{
    metrics::{Outcomes, PortTiming, Progress, ScanMetrics, micros, process_usage},
    options::Options,
    report::{ScanReport, Status},
    scan::{self, ScanRequest},
    service_rules::{RuleSet, catalog::Snapshot as CatalogSnapshot},
};

const RETENTION: Duration = Duration::from_secs(30 * 60);
const PARTIAL_REUSE: Duration = Duration::from_secs(60);
const MAX_ACTIVE_JOBS: usize = 2;
const MAX_TERMINAL_JOBS: usize = 32;
const RETAINED_FINDING_BUDGET: usize = 262_144;
const MAX_BODY_BYTES: usize = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    target: String,
    #[serde(default)]
    flags: Vec<String>,
    #[serde(default)]
    ignore_cache: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedOsSubmission {
    fingerprint: String,
}

#[derive(Serialize)]
struct Snapshot<'a> {
    id: String,
    report: &'a ScanReport,
    stats: Stats,
    port_timings: &'a [PortTiming],
}

#[derive(Serialize)]
struct Stats {
    elapsed_us: u64,
    discovery_us: Option<u64>,
    service_us: Option<u64>,
    diagnostics_us: Option<u64>,
    discovery_ports_per_second: f64,
    outcomes: Outcomes,
    process_cpu_us: Option<u64>,
    process_peak_rss_bytes: Option<u64>,
    probe_bytes_sent: u64,
    probe_bytes_received: u64,
    probe_bytes_per_second: f64,
}

#[derive(Debug)]
struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "message": self.1 }))).into_response()
    }
}

struct Job {
    id: Uuid,
    request: ScanRequest,
    report: Arc<Mutex<ScanReport>>,
    terminal: OnceLock<Bytes>,
    cancel: CancellationToken,
    metrics: Arc<ScanMetrics>,
    cpu_start: Option<u64>,
    socket_budget_divisor: usize,
}

impl Job {
    fn snapshot<'a>(&self, report: &'a ScanReport, progress: &'a Progress) -> Snapshot<'a> {
        let elapsed_us = progress
            .elapsed_us
            .or_else(|| progress.started.map(|start| micros(start.elapsed())))
            .unwrap_or_default();
        let probe_seconds = elapsed_us.max(1) as f64 / 1_000_000.0;
        let discovery_seconds =
            progress.discovery_us.unwrap_or(elapsed_us).max(1) as f64 / 1_000_000.0;
        let usage = process_usage();
        let (sent, received) = self.metrics.traffic.totals();
        Snapshot {
            id: self.id.to_string(),
            report,
            stats: Stats {
                elapsed_us,
                discovery_us: progress.discovery_us,
                service_us: progress.service_us,
                diagnostics_us: progress.diagnostics_us,
                discovery_ports_per_second: report.coverage.completed as f64 / discovery_seconds,
                outcomes: progress.outcomes,
                process_cpu_us: usage
                    .cpu_us
                    .zip(self.cpu_start)
                    .map(|(now, start)| now.saturating_sub(start)),
                process_peak_rss_bytes: usage.peak_rss_bytes,
                probe_bytes_sent: sent,
                probe_bytes_received: received,
                probe_bytes_per_second: (sent + received) as f64 / probe_seconds,
            },
            port_timings: &progress.timings,
        }
    }

    fn response(&self, status: StatusCode) -> Response {
        fn cached(status: StatusCode, body: &Bytes) -> Response {
            (
                status,
                [(header::CONTENT_TYPE, "application/json")],
                body.clone(),
            )
                .into_response()
        }

        if let Some(body) = self.terminal.get() {
            return cached(status, body);
        }
        let report = lock(&self.report);
        match self.terminal.get() {
            Some(body) => cached(status, body),
            None => (
                status,
                Json(self.snapshot(&report, &self.metrics.progress())),
            )
                .into_response(),
        }
    }

    fn freeze(&self) -> usize {
        let mut report = lock(&self.report);
        let findings = report.findings.len();
        let mut progress = self.metrics.progress();
        if let Ok(body) = serde_json::to_vec(&self.snapshot(&report, &progress))
            && self.terminal.set(Bytes::from(body)).is_ok()
        {
            report.findings = Vec::new();
            progress.timings = Vec::new();
        }
        findings
    }
}

struct ActiveJob {
    job: Arc<Job>,
    worker: Option<JoinHandle<()>>,
}

#[derive(Default)]
struct Jobs {
    active: Vec<ActiveJob>,
    terminal: VecDeque<(Instant, usize, Arc<Job>)>,
    retained_findings: usize,
}

impl Jobs {
    fn prune(&mut self, now: Instant) {
        while self
            .terminal
            .front()
            .is_some_and(|(finished, _, _)| now.duration_since(*finished) >= RETENTION)
        {
            self.expire_oldest();
        }
    }

    fn expire_oldest(&mut self) {
        if let Some((_, findings, _)) = self.terminal.pop_front() {
            self.retained_findings -= findings;
        }
    }

    fn reserve(
        &mut self,
        request: ScanRequest,
        ignore_cache: bool,
        shutdown: &CancellationToken,
    ) -> Result<(Arc<Job>, StatusCode), ApiError> {
        if shutdown.is_cancelled() {
            return Err(shutting_down());
        }
        let now = Instant::now();
        self.prune(now);
        let existing = self
            .active
            .iter()
            .map(|active| &active.job)
            .find(|job| job.request == request);
        if let Some(job) = existing {
            return Ok((Arc::clone(job), StatusCode::OK));
        }
        if !ignore_cache
            && let Some((_, _, job)) = self.terminal.iter().rev().find(|(finished, _, job)| {
                job.request == request
                    && (now.duration_since(*finished) < PARTIAL_REUSE
                        || matches!(lock(&job.report).status, Status::Completed))
            })
        {
            return Ok((Arc::clone(job), StatusCode::OK));
        }
        let can_share_budget = request.addresses.iter().all(IpAddr::is_loopback)
            && crate::request::socket_budget().is_ok_and(|budget| budget >= MAX_ACTIVE_JOBS);
        let socket_budget_divisor = if can_share_budget { MAX_ACTIVE_JOBS } else { 1 };
        if self.active.len() >= socket_budget_divisor
            || self
                .active
                .iter()
                .any(|active| active.job.socket_budget_divisor == 1)
        {
            return Err(ApiError(
                StatusCode::CONFLICT,
                "A different scan is active".into(),
            ));
        }
        let job = Arc::new(Job {
            id: Uuid::new_v4(),
            report: Mutex::new(ScanReport::new(&request)).into(),
            terminal: OnceLock::new(),
            request,
            cancel: shutdown.child_token(),
            metrics: Arc::new(ScanMetrics::default()),
            cpu_start: process_usage().cpu_us,
            socket_budget_divisor,
        });
        self.active.push(ActiveJob {
            job: Arc::clone(&job),
            worker: None,
        });
        Ok((job, StatusCode::ACCEPTED))
    }

    fn get(&mut self, id: Uuid) -> Option<Arc<Job>> {
        self.prune(Instant::now());
        self.active
            .iter()
            .map(|active| &active.job)
            .chain(self.terminal.iter().map(|(_, _, job)| job))
            .find(|job| job.id == id)
            .cloned()
    }

    fn finish(&mut self, id: Uuid, findings: usize) {
        if let Some(index) = self.active.iter().position(|active| active.job.id == id) {
            let ActiveJob { job, .. } = self.active.swap_remove(index);
            let now = Instant::now();
            self.prune(now);
            while !self.terminal.is_empty()
                && (self.terminal.len() == MAX_TERMINAL_JOBS
                    || self.retained_findings + findings > RETAINED_FINDING_BUDGET)
            {
                self.expire_oldest();
            }
            self.retained_findings += findings;
            self.terminal.push_back((now, findings, job));
        }
    }
}

struct Api {
    allowed: Vec<IpAddr>,
    fingerprints: FingerprintCache,
    address: SocketAddr,
    shutdown: CancellationToken,
    jobs: Mutex<Jobs>,
    saved_os_slot: Arc<Semaphore>,
}

struct FingerprintCache {
    path: Option<PathBuf>,
    previous: Arc<AsyncMutex<Option<Arc<RuleSet>>>>,
}

impl FingerprintCache {
    async fn rules(
        &self,
        prepare_tcp: bool,
        catalog_directory: Option<CatalogSnapshot>,
    ) -> Result<Arc<RuleSet>, ApiError> {
        let path = self.path.clone().ok_or_else(fingerprints_required)?;
        let mut previous = Arc::clone(&self.previous).lock_owned().await;
        tokio::task::spawn_blocking(move || {
            let rules = RuleSet::refresh(
                &path,
                catalog_directory.as_ref(),
                previous.as_ref(),
                prepare_tcp,
            )?;
            *previous = Some(Arc::clone(&rules));
            Ok(rules)
        })
        .await
        .map_err(|error| ApiError(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))?
        .map_err(|error: io::Error| match error.kind() {
            io::ErrorKind::NotFound => fingerprints_required(),
            _ => ApiError(
                StatusCode::SERVICE_UNAVAILABLE,
                format!("Cannot load the service fingerprint cache ({error}). Run port update."),
            ),
        })
    }
}

fn fingerprints_required() -> ApiError {
    ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "Version scans require a service fingerprint cache. Run port update.".into(),
    )
}

pub async fn serve(bind: SocketAddr, allowed: Vec<IpAddr>) -> io::Result<()> {
    if !bind.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "The API must bind to a loopback address",
        ));
    }
    let listener = TcpListener::bind(bind).await?;
    let address = listener.local_addr()?;
    let shutdown = CancellationToken::new();
    let api = Arc::new(Api {
        allowed: allowed.into_iter().map(|ip| ip.to_canonical()).collect(),
        fingerprints: FingerprintCache {
            path: Options::service_match_cache(),
            previous: Arc::new(AsyncMutex::new(None)),
        },
        address,
        shutdown: shutdown.clone(),
        jobs: Mutex::new(Jobs::default()),
        saved_os_slot: Arc::new(Semaphore::new(1)),
    });
    let app = Router::new()
        .route("/v1/scans", post(submit))
        .route("/v1/scans/{id}", get(poll).delete(cancel))
        .route("/v1/os/match", post(match_saved_os))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&api),
            same_origin,
        ))
        .with_state(Arc::clone(&api));

    eprintln!("port API listening on http://{address}");
    let mut result = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            shutdown.cancel();
        })
        .await;
    api.shutdown.cancel();
    let workers = lock(&api.jobs)
        .active
        .iter_mut()
        .filter_map(|active| active.worker.take())
        .collect::<Vec<_>>();
    for worker in workers {
        if let Err(error) = worker.await {
            result = result.and(Err(io::Error::other(error)));
        }
    }
    result
}

async fn shutdown_signal() {
    #[cfg(unix)]
    if let Ok(mut terminate) =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn shutting_down() -> ApiError {
    ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "The API is shutting down".into(),
    )
}

async fn same_origin(
    State(api): State<Arc<Api>>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let headers = request.headers();
    let mut hosts = headers.get_all(header::HOST).iter();
    let host = hosts.next().and_then(|host| host.to_str().ok());
    let authority = host.and_then(|host| host.parse::<Authority>().ok());
    let valid_host = authority.as_ref().is_some_and(|authority| {
        let host = authority.host();
        let ip = host.trim_matches(['[', ']']).parse::<IpAddr>();
        authority.port_u16().unwrap_or(80) == api.address.port()
            && (host.eq_ignore_ascii_case("localhost") || ip.is_ok_and(|ip| ip == api.address.ip()))
    });
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let valid_origin = match origins.next() {
        None => true,
        Some(origin) => host
            .zip(origin.to_str().ok())
            .is_some_and(|(host, origin)| origin.eq_ignore_ascii_case(&format!("http://{host}"))),
    };
    if !valid_host || hosts.next().is_some() || !valid_origin || origins.next().is_some() {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "Use the API directly on its loopback origin".into(),
        ));
    }
    let mut response = tokio::select! {
        biased;
        _ = api.shutdown.cancelled() => shutting_down().into_response(),
        response = next.run(request) => response,
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

async fn submit(
    State(api): State<Arc<Api>>,
    payload: Result<Json<Submission>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(body) = payload.map_err(json_error)?;
    let options = Options::parse(&body.flags)
        .map_err(|message| ApiError(StatusCode::BAD_REQUEST, message))?;
    let mut request = scan::resolve_target(&body.target, options)
        .await
        .map_err(|message| ApiError(StatusCode::BAD_REQUEST, message))?;
    if !api.allowed.is_empty()
        && request
            .addresses
            .iter()
            .any(|ip| !api.allowed.contains(&ip.to_canonical()))
    {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "The target is outside the configured IP allowlist".into(),
        ));
    }
    request
        .options
        .pin_catalog(|| api.fingerprints.path.clone())
        .await
        .map_err(|error| ApiError(StatusCode::SERVICE_UNAVAILABLE, error.to_string()))?;
    request.options.resolve_ports().await.map_err(|error| {
        let status = if error.kind() == io::ErrorKind::InvalidInput {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        ApiError(status, error.to_string())
    })?;
    request.options.prepare_inventory().await.map_err(|error| {
        let status = if error.kind() == io::ErrorKind::InvalidInput {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        ApiError(status, error.to_string())
    })?;
    if request.options.needs_service_rules() {
        request.options.service_rules = Some(
            api.fingerprints
                .rules(
                    !request.options.tcp.is_empty(),
                    request.options.catalog_directory.clone(),
                )
                .await?,
        );
    }
    scan::normalize_options(&mut request.options);

    let mut jobs = lock(&api.jobs);
    let (job, status) = jobs.reserve(request, body.ignore_cache, &api.shutdown)?;
    if status == StatusCode::ACCEPTED {
        let task = Arc::clone(&job);
        let api = Arc::clone(&api);
        let worker = tokio::spawn(async move {
            scan::run_job(
                task.request.clone(),
                Arc::clone(&task.report),
                task.cancel.clone(),
                true,
                Some(Arc::clone(&task.metrics)),
                task.socket_budget_divisor,
            )
            .await;
            let findings = task.freeze();
            lock(&api.jobs).finish(task.id, findings);
        });
        jobs.active.last_mut().unwrap().worker = Some(worker);
    }
    drop(jobs);
    Ok(job.response(status))
}

fn json_error(error: JsonRejection) -> ApiError {
    let status = if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
        StatusCode::PAYLOAD_TOO_LARGE
    } else {
        StatusCode::BAD_REQUEST
    };
    ApiError(status, error.body_text())
}

async fn match_saved_os(
    State(api): State<Arc<Api>>,
    payload: Result<Json<SavedOsSubmission>, JsonRejection>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Json(body) = payload.map_err(json_error)?;
    let slot = Arc::clone(&api.saved_os_slot)
        .try_acquire_owned()
        .map_err(|_| {
            ApiError(
                StatusCode::CONFLICT,
                "OS fingerprint matching is already active".into(),
            )
        })?;
    let result = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let matched = Options::match_os_fingerprint(&body.fingerprint)?;
        serde_json::to_value(matched).map_err(io::Error::other)
    })
    .await
    .map_err(|_| {
        ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "OS fingerprint matching failed".into(),
        )
    })?
    .map_err(|error| {
        let status = if error.kind() == io::ErrorKind::InvalidInput {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        ApiError(status, error.to_string())
    })?;
    Ok(Json(result))
}

fn find_job(api: &Api, id: &str) -> Result<Arc<Job>, ApiError> {
    id.parse::<Uuid>()
        .ok()
        .and_then(|id| lock(&api.jobs).get(id))
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "Unknown or expired scan ID".into()))
}

async fn poll(State(api): State<Arc<Api>>, Path(id): Path<String>) -> Result<Response, ApiError> {
    Ok(find_job(&api, &id)?.response(StatusCode::OK))
}

async fn cancel(
    State(api): State<Arc<Api>>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let job = find_job(&api, &id)?;
    if matches!(lock(&job.report).status, Status::Running) {
        job.cancel.cancel();
        return Ok(StatusCode::ACCEPTED);
    }
    Ok(StatusCode::NO_CONTENT)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::{sync::Barrier, thread};

    use super::*;

    #[tokio::test]
    async fn fingerprint_cache_refresh_preserves_loaded_snapshots() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("service-matches");
        let cache = FingerprintCache {
            path: Some(path.clone()),
            previous: Arc::new(AsyncMutex::new(None)),
        };
        std::fs::write(&path, "match original m|^fixture|\n").unwrap();
        let initial = cache.rules(true, None).await.unwrap();
        assert!(Arc::ptr_eq(
            &initial,
            &cache.rules(true, None).await.unwrap()
        ));
        assert!(Arc::ptr_eq(
            &initial,
            &cache.rules(false, None).await.unwrap()
        ));

        std::fs::write(&path, "match replacement m|^fixture|\n").unwrap();
        let refreshed = cache.rules(true, None).await.unwrap();
        assert!(!Arc::ptr_eq(&initial, &refreshed));
        assert_eq!(initial.identify_tcp(b"fixture").unwrap().name, "original");
        assert_eq!(
            refreshed.identify_tcp(b"fixture").unwrap().name,
            "replacement"
        );
    }

    #[tokio::test]
    async fn concurrent_duplicate_submissions_share_a_job() {
        let request = scan::resolve("127.0.0.1", Options::parse(&[]).unwrap())
            .await
            .unwrap();
        let jobs = Mutex::new(Jobs::default());
        let shutdown = CancellationToken::new();
        let barrier = Barrier::new(2);
        let submit = |ignore_cache| {
            barrier.wait();
            lock(&jobs)
                .reserve(request.clone(), ignore_cache, &shutdown)
                .unwrap()
        };
        let (first, second) = thread::scope(|scope| {
            let first = scope.spawn(|| submit(false));
            let second = scope.spawn(|| submit(true));
            (first.join().unwrap(), second.join().unwrap())
        });
        assert_eq!(first.0.id, second.0.id);
        assert_eq!(
            [first.1, second.1]
                .into_iter()
                .filter(|status| *status == StatusCode::ACCEPTED)
                .count(),
            1
        );
        first.0.cancel.cancel();
        let (cancelling, status) = lock(&jobs).reserve(request, true, &shutdown).unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(cancelling.id, first.0.id);
    }

    #[tokio::test]
    async fn concurrent_jobs_require_loopback_targets() {
        let options = Options::parse(&["-p".into(), "80".into()]).unwrap();
        let local = scan::resolve_target("127.0.0.1", options.clone())
            .await
            .unwrap();
        let remote = scan::resolve_target("192.0.2.1", options).await.unwrap();
        let shutdown = CancellationToken::new();

        let mut jobs = Jobs::default();
        let (first, _) = jobs.reserve(local.clone(), false, &shutdown).unwrap();
        assert_eq!(first.socket_budget_divisor, MAX_ACTIVE_JOBS);
        assert!(matches!(
            jobs.reserve(remote.clone(), false, &shutdown),
            Err(ApiError(StatusCode::CONFLICT, _))
        ));

        let mut jobs = Jobs::default();
        let (first, _) = jobs.reserve(remote, false, &shutdown).unwrap();
        assert_eq!(first.socket_budget_divisor, 1);
        assert!(matches!(
            jobs.reserve(local, false, &shutdown),
            Err(ApiError(StatusCode::CONFLICT, _))
        ));
    }

    #[tokio::test]
    async fn result_cache_prefers_the_latest_success_until_expiry() {
        let request = scan::resolve("127.0.0.1", Options::parse(&[]).unwrap())
            .await
            .unwrap();
        let mut jobs = Jobs::default();
        let shutdown = CancellationToken::new();
        let (first, _) = jobs.reserve(request.clone(), false, &shutdown).unwrap();
        lock(&first.report).status = Status::Completed;
        jobs.finish(first.id, first.freeze());
        jobs.prune(Instant::now() + Duration::from_secs(29 * 60));
        let (retained, _) = jobs.reserve(request.clone(), false, &shutdown).unwrap();
        assert_eq!(first.id, retained.id);
        let (refreshed, status) = jobs.reserve(request.clone(), true, &shutdown).unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_ne!(first.id, refreshed.id);
        lock(&refreshed.report).status = Status::Completed;
        jobs.finish(refreshed.id, refreshed.freeze());
        let (retained, _) = jobs.reserve(request.clone(), false, &shutdown).unwrap();
        assert_eq!(refreshed.id, retained.id);
        jobs.prune(Instant::now() + RETENTION);
        let (fresh, status) = jobs.reserve(request, false, &shutdown).unwrap();
        assert_ne!(refreshed.id, fresh.id);
        assert_eq!(status, StatusCode::ACCEPTED);
        lock(&fresh.report).status = Status::Cancelled;
        jobs.finish(fresh.id, fresh.freeze());
        let (retained, _) = jobs
            .reserve(fresh.request.clone(), false, &shutdown)
            .unwrap();
        assert_eq!(fresh.id, retained.id);
        jobs.terminal.front_mut().unwrap().0 -= PARTIAL_REUSE;
        let (retry, status) = jobs
            .reserve(fresh.request.clone(), false, &shutdown)
            .unwrap();
        assert_ne!(fresh.id, retry.id);
        assert_eq!(status, StatusCode::ACCEPTED);
        shutdown.cancel();
        assert!(matches!(
            jobs.reserve(retry.request.clone(), false, &shutdown),
            Err(ApiError(StatusCode::SERVICE_UNAVAILABLE, _))
        ));
        assert!(retry.cancel.is_cancelled());
    }
}
