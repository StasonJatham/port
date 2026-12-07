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
use tokio::{net::TcpListener, sync::Mutex as AsyncMutex, task::JoinHandle};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{
    options::Options,
    report::{ScanReport, Status},
    scan::{self, ScanRequest},
    service_rules::RuleSet,
};

const RETENTION: Duration = Duration::from_secs(60);
const MAX_TERMINAL_JOBS: usize = 32;
const RETAINED_FINDING_BUDGET: usize = 262_144;
const MAX_BODY_BYTES: usize = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    target: String,
    #[serde(default)]
    flags: Vec<String>,
}

#[derive(Serialize)]
struct Snapshot<'a> {
    id: String,
    report: &'a ScanReport,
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
}

impl Job {
    fn snapshot<'a>(&self, report: &'a ScanReport) -> Snapshot<'a> {
        Snapshot {
            id: self.id.to_string(),
            report,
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
            None => (status, Json(self.snapshot(&report))).into_response(),
        }
    }

    fn freeze(&self) -> usize {
        let mut report = lock(&self.report);
        let findings = report.findings.len();
        if let Ok(body) = serde_json::to_vec(&self.snapshot(&report))
            && self.terminal.set(Bytes::from(body)).is_ok()
        {
            report.findings = Vec::new();
        }
        findings
    }
}

#[derive(Default)]
struct Jobs {
    active: Option<Arc<Job>>,
    worker: Option<JoinHandle<()>>,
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
        shutdown: &CancellationToken,
    ) -> Result<(Arc<Job>, StatusCode), ApiError> {
        if shutdown.is_cancelled() {
            return Err(shutting_down());
        }
        self.prune(Instant::now());
        let existing = self
            .active
            .iter()
            .chain(self.terminal.iter().map(|(_, _, job)| job))
            .find(|job| job.request == request);
        if let Some(job) = existing {
            return Ok((Arc::clone(job), StatusCode::OK));
        }
        if self.active.is_some() {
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
        });
        self.active = Some(Arc::clone(&job));
        Ok((job, StatusCode::ACCEPTED))
    }

    fn get(&mut self, id: Uuid) -> Option<Arc<Job>> {
        self.prune(Instant::now());
        self.active
            .iter()
            .chain(self.terminal.iter().map(|(_, _, job)| job))
            .find(|job| job.id == id)
            .cloned()
    }

    fn finish(&mut self, findings: usize) {
        if let Some(job) = self.active.take() {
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
    fingerprints: FingerprintSource,
    address: SocketAddr,
    shutdown: CancellationToken,
    jobs: Mutex<Jobs>,
}

enum FingerprintSource {
    Override(Arc<RuleSet>),
    Cache {
        path: PathBuf,
        previous: Arc<AsyncMutex<Option<Arc<RuleSet>>>>,
    },
    Unconfigured,
}

impl FingerprintSource {
    fn new(service_matches: Option<&std::path::Path>) -> io::Result<Self> {
        if let Some(path) = service_matches {
            return RuleSet::refresh(path, None).map(Self::Override);
        }
        Ok(match Options::service_match_cache() {
            Some(path) => Self::Cache {
                path,
                previous: Arc::new(AsyncMutex::new(None)),
            },
            None => Self::Unconfigured,
        })
    }

    async fn rules(&self) -> Result<Arc<RuleSet>, ApiError> {
        match self {
            Self::Override(rules) => Ok(Arc::clone(rules)),
            Self::Unconfigured => Err(fingerprints_required()),
            Self::Cache { path, previous } => {
                let path = path.clone();
                let mut previous = Arc::clone(previous).lock_owned().await;
                tokio::task::spawn_blocking(move || {
                    let rules = RuleSet::refresh(&path, previous.as_ref())?;
                    *previous = Some(Arc::clone(&rules));
                    Ok(rules)
                })
                .await
                .map_err(|error| ApiError(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))?
                .map_err(|error: io::Error| match error.kind() {
                    io::ErrorKind::NotFound => fingerprints_required(),
                    _ => ApiError(
                        StatusCode::BAD_REQUEST,
                        format!(
                            "Cannot load the service fingerprint cache ({error}). Run port update --service-probes <file>."
                        ),
                    ),
                })
            }
        }
    }
}

fn fingerprints_required() -> ApiError {
    ApiError(
        StatusCode::BAD_REQUEST,
        "Version scans require a service fingerprint cache. Run port update --service-probes <file>."
            .into(),
    )
}

pub async fn serve(bind: SocketAddr, allowed: Vec<IpAddr>) -> io::Result<()> {
    serve_with_service_matches(bind, allowed, None).await
}

pub async fn serve_with_service_matches(
    bind: SocketAddr,
    allowed: Vec<IpAddr>,
    service_matches: Option<&std::path::Path>,
) -> io::Result<()> {
    if !bind.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "The API must bind to a loopback address",
        ));
    }
    let fingerprints = FingerprintSource::new(service_matches)?;
    let listener = TcpListener::bind(bind).await?;
    let address = listener.local_addr()?;
    let shutdown = CancellationToken::new();
    let api = Arc::new(Api {
        allowed: allowed.into_iter().map(|ip| ip.to_canonical()).collect(),
        fingerprints,
        address,
        shutdown: shutdown.clone(),
        jobs: Mutex::new(Jobs::default()),
    });
    let app = Router::new()
        .route("/v1/scans", post(submit))
        .route("/v1/scans/{id}", get(poll).delete(cancel))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&api),
            same_origin,
        ))
        .with_state(Arc::clone(&api));

    eprintln!("port API listening on http://{address}");
    let result = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            shutdown.cancel();
        })
        .await;
    api.shutdown.cancel();
    let worker = lock(&api.jobs).worker.take();
    if let Some(worker) = worker {
        worker.await.map_err(io::Error::other)?;
    }
    result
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
    let Json(body) = payload.map_err(|error| {
        let status = if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
            StatusCode::PAYLOAD_TOO_LARGE
        } else {
            StatusCode::BAD_REQUEST
        };
        ApiError(status, error.body_text())
    })?;
    let mut options = Options::parse(&body.flags)
        .map_err(|message| ApiError(StatusCode::BAD_REQUEST, message))?;
    if options.version {
        options.service_rules = Some(api.fingerprints.rules().await?);
    }
    let request = scan::resolve(&body.target, options)
        .await
        .map_err(|message| ApiError(StatusCode::BAD_REQUEST, message))?;
    if request.addresses.is_empty()
        || request
            .addresses
            .iter()
            .any(|ip| !api.allowed.contains(&ip.to_canonical()))
    {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "The target is outside the configured IP allowlist".into(),
        ));
    }

    let mut jobs = lock(&api.jobs);
    let (job, status) = jobs.reserve(request, &api.shutdown)?;
    if status == StatusCode::ACCEPTED {
        let task = Arc::clone(&job);
        let api = Arc::clone(&api);
        jobs.worker = Some(tokio::spawn(async move {
            scan::run(
                task.request.clone(),
                Arc::clone(&task.report),
                task.cancel.clone(),
            )
            .await;
            let findings = task.freeze();
            lock(&api.jobs).finish(findings);
        }));
    }
    drop(jobs);
    Ok(job.response(status))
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
        let cache = FingerprintSource::Cache {
            path: path.clone(),
            previous: Arc::new(AsyncMutex::new(None)),
        };
        assert!(matches!(
            cache.rules().await,
            Err(ApiError(StatusCode::BAD_REQUEST, message))
                if message.contains("port update --service-probes <file>")
        ));

        std::fs::write(&path, "match original m|^fixture|\n").unwrap();
        let initial = cache.rules().await.unwrap();
        assert!(Arc::ptr_eq(&initial, &cache.rules().await.unwrap()));
        let explicit = FingerprintSource::new(Some(&path)).unwrap();

        std::fs::write(&path, "match replacement m|^fixture|\n").unwrap();
        let refreshed = cache.rules().await.unwrap();
        assert!(!Arc::ptr_eq(&initial, &refreshed));
        assert_eq!(initial.identify_tcp(b"fixture").unwrap().name, "original");
        assert_eq!(
            refreshed.identify_tcp(b"fixture").unwrap().name,
            "replacement"
        );
        assert_eq!(explicit.rules().await.unwrap(), initial);
    }

    #[tokio::test]
    async fn concurrent_duplicate_submissions_share_a_job() {
        let request = scan::resolve("127.0.0.1", Options::parse(&[]).unwrap())
            .await
            .unwrap();
        let jobs = Mutex::new(Jobs::default());
        let shutdown = CancellationToken::new();
        let barrier = Barrier::new(2);
        let submit = || {
            barrier.wait();
            lock(&jobs).reserve(request.clone(), &shutdown).unwrap()
        };
        let (first, second) = thread::scope(|scope| {
            let first = scope.spawn(submit);
            let second = scope.spawn(submit);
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
    }

    #[tokio::test]
    async fn expired_job_allows_a_fresh_submission() {
        let request = scan::resolve("127.0.0.1", Options::parse(&[]).unwrap())
            .await
            .unwrap();
        let mut jobs = Jobs::default();
        let shutdown = CancellationToken::new();
        let (first, _) = jobs.reserve(request.clone(), &shutdown).unwrap();
        jobs.finish(first.freeze());
        let (retained, _) = jobs.reserve(request.clone(), &shutdown).unwrap();
        assert_eq!(first.id, retained.id);
        jobs.prune(Instant::now() + RETENTION);
        let (fresh, status) = jobs.reserve(request, &shutdown).unwrap();
        assert_ne!(first.id, fresh.id);
        assert_eq!(status, StatusCode::ACCEPTED);
        shutdown.cancel();
        assert!(matches!(
            jobs.reserve(fresh.request.clone(), &shutdown),
            Err(ApiError(StatusCode::SERVICE_UNAVAILABLE, _))
        ));
        assert!(fresh.cancel.is_cancelled());
    }
}
