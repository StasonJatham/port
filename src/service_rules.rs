use crate::options::{Options, select};
use crate::report::{Confidence, Protocol, Service, ServiceFingerprint};
use regex::bytes::{Regex, RegexBuilder};
use regex_automata::{Input, MatchKind, PatternID, PatternSet, meta, nfa::thompson, util::syntax};
use regex_syntax::hir::Hir;
use std::cell::Cell;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::OnceCell;

pub(crate) mod active;
pub(crate) mod catalog;
mod http;
mod import;
pub(crate) mod nse;
pub(crate) mod os;
mod pattern;
pub(crate) mod ports;
mod template;
pub(crate) mod udp;

use template::{Captures, Template};

const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_PROBE_FILE_BYTES: usize = 8 * 1024 * 1024;
const MAX_RULES: usize = 4096;
const MAX_HTTP_RULES: usize = 8192;
const MAX_REDIS_RULES: usize = 16;
const MAX_UDP_RULES: usize = 256;
const MAX_UNINDEXED_RULES: usize = 64;
const INDEX_BATCH_RULES: usize = 256;
const MAX_LINE_BYTES: usize = 4096;
const MAX_REGEX_BYTES: usize = 128 * 1024;
const MAX_INDEX_BYTES: usize = 4 * 1024 * 1024;
const MAX_TEMPLATE_BYTES: usize = 128;
const MAX_GREETING_BYTES: usize = 512;
const MAX_COMPATIBILITY_RULES: usize = 256;
const MAX_COMPATIBILITY_SUBJECT_BYTES: usize = 4096;
const PCRE_LIMITS: &str = "(*NO_JIT)(*LIMIT_HEAP=64)(*LIMIT_DEPTH=128)(*LIMIT_MATCH=10000)";
const MAX_PASSIVE_WAIT_MS: u32 = 1_000;
const HTTP_PROBE_HEADER: &str = "\nProbe TCP GetRequest q|GET / HTTP/1.0\\r\\n\\r\\n|\n";
pub(crate) const HTTP_REQUEST: &[u8] = b"GET / HTTP/1.0\r\n\r\n";
const REDIS_PROBE_HEADER: &str = "\nProbe TCP redis-server q|*1\\r\\n$4\\r\\ninfo\\r\\n|\n";
const REDIS_PORT: u16 = 6379;
pub(crate) const REDIS_REQUEST: &[u8] = b"*1\r\n$4\r\ninfo\r\n";
const CACHE_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const REFRESH_RETRY: Duration = Duration::from_secs(5 * 60);
const SCAN_REFRESH_TIMEOUT: Duration = Duration::from_secs(5);
const UPDATE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub(crate) struct RuleSet {
    source: String,
    catalog_source_path: Option<PathBuf>,
    catalog_snapshot: Option<catalog::Snapshot>,
    passive: Option<Matcher>,
    http_rules: Option<HttpRules>,
    redis_rules: Option<Matcher>,
    probes: Vec<active::Probe>,
    udp_rules: Vec<udp::Rules>,
    excluded_tcp: Vec<u16>,
    excluded_udp: Vec<u16>,
    http_ports: Vec<u16>,
    https_ports: Vec<u16>,
    passive_wait: Option<Duration>,
    tcpwrapped_wait: Option<Duration>,
}

#[derive(Debug)]
struct Matcher {
    rules: Vec<Rule>,
    index: Vec<MatchBatch>,
}

#[derive(Debug)]
struct MatchBatch {
    linear: meta::Regex,
    compatibility: Vec<PatternID>,
}

#[derive(Debug)]
struct HttpRules {
    source: Range<usize>,
    matcher: OnceCell<Option<http::HttpMatcher>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HttpTransport {
    Plain,
    Tls,
}

impl PartialEq for RuleSet {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source && self.catalog_source_path == other.catalog_source_path
    }
}

impl Eq for RuleSet {}

#[derive(Debug)]
struct Rule {
    name: String,
    soft: bool,
    pattern: Pattern,
    metadata: Metadata,
}

#[derive(Debug)]
enum Pattern {
    Source(String),
    Compiled(Regex),
    Compatibility(pcre2::bytes::Regex),
}

struct PatternValidator {
    linear: thompson::Compiler,
    compatibility: Cell<usize>,
}

impl Pattern {
    fn validator() -> thompson::Compiler {
        let mut compiler = thompson::NFA::compiler();
        compiler
            .configure(
                thompson::Config::new()
                    .nfa_size_limit(Some(MAX_REGEX_BYTES))
                    .utf8(false),
            )
            .syntax(syntax::Config::new().unicode(false).utf8(false));
        compiler
    }

    fn prepare(&mut self, remaining: &mut usize) -> io::Result<Option<Hir>> {
        let Self::Source(source) = self else {
            return Err(invalid("service match rule is already prepared"));
        };
        let syntax = syntax::Config::new().unicode(false).utf8(false);
        let normalized = pattern::normalize(source);
        if let Ok(hir) = syntax::parse_with(&normalized, &syntax)
            && !pattern::uses_possessive_quantifier(&normalized)
        {
            return Ok(Some(hir));
        }
        if *remaining == 0 {
            return Err(invalid(
                "service match exceeds the compatibility regex limit",
            ));
        }
        if source.contains("(*") {
            return Err(invalid("service match contains unsupported regex controls"));
        }
        let regex = pcre2::bytes::RegexBuilder::new()
            .jit(false)
            .utf(false)
            .build(&format!("{PCRE_LIMITS}{source}"))
            .map_err(|error| invalid(format!("invalid byte regex: {error}")))?;
        *remaining -= 1;
        *self = Self::Compatibility(regex);
        Ok(None)
    }

    fn compile(source: &str) -> io::Result<Regex> {
        RegexBuilder::new(&pattern::normalize(source))
            .unicode(false)
            .size_limit(MAX_REGEX_BYTES)
            .dfa_size_limit(MAX_REGEX_BYTES)
            .build()
            .map_err(|error| invalid(format!("invalid byte regex: {error}")))
    }
}

impl PatternValidator {
    fn new() -> Self {
        Self {
            linear: Pattern::validator(),
            compatibility: Cell::new(MAX_COMPATIBILITY_RULES),
        }
    }

    fn reset(&self) {
        self.compatibility.set(MAX_COMPATIBILITY_RULES);
    }

    fn supports(&self, mut pattern: Pattern) -> bool {
        let mut remaining = self.compatibility.get();
        match pattern.prepare(&mut remaining) {
            Ok(Some(hir)) => self.linear.build_from_hir(&hir).is_ok(),
            Ok(None) => {
                self.compatibility.set(remaining);
                true
            }
            Err(_) => false,
        }
    }
}

#[derive(Debug, Default)]
struct Metadata {
    product: Option<Template>,
    version: Option<Template>,
    info: Option<Template>,
    hostname: Option<Template>,
    os: Option<Template>,
    device: Option<Template>,
    cpes: Vec<Template>,
}

impl Options {
    pub(crate) fn needs_service_rules(&self) -> bool {
        self.version
            && (!self.tcp.is_empty()
                || udp::PROBES.iter().any(|probe| {
                    probe
                        .ports
                        .iter()
                        .any(|port| self.udp.binary_search(port).is_ok())
                }))
    }

    pub fn service_match_cache() -> Option<PathBuf> {
        let variable = |name| {
            std::env::var_os(name)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        };
        let folder = if let Some(folder) = variable("PORT_CACHE_DIR") {
            folder
        } else {
            let folder = if cfg!(target_os = "macos") {
                std::env::home_dir()?.join("Library").join("Caches")
            } else if cfg!(windows) {
                variable("LOCALAPPDATA")?
            } else {
                variable("XDG_CACHE_HOME")
                    .filter(|path| path.is_absolute())
                    .or_else(|| std::env::home_dir().map(|home| home.join(".cache")))?
            };
            folder.join("port")
        };
        Some(folder.join("service-matches"))
    }

    pub(crate) fn service_allowed(&self, port: u16) -> bool {
        self.all_service_ports
            || self
                .service_rules
                .as_ref()
                .is_none_or(|rules| !rules.excludes(port))
    }

    pub(crate) fn has_service_exclusions(&self) -> bool {
        self.service_rules.as_ref().is_some_and(|rules| {
            rules
                .excluded_tcp
                .iter()
                .any(|port| self.tcp.binary_search(port).is_ok())
                || rules
                    .excluded_udp
                    .iter()
                    .any(|port| self.udp.binary_search(port).is_ok())
        })
    }

    pub fn update_fingerprints() -> io::Result<(usize, usize)> {
        let cache = Self::service_match_cache()
            .ok_or_else(|| invalid("could not find the fingerprint cache directory"))?;
        let lock = refresh_lock(&cache)?;
        mark_attempt(&lock)?;
        import::update(&cache, UPDATE_TIMEOUT, false).map(|(_, counts)| counts)
    }

    pub fn update_port_frequencies() -> io::Result<()> {
        ports::update()
    }

    pub fn update_catalogs() -> io::Result<(usize, usize)> {
        Self::update_catalogs_with_report()
            .map(|(imported, unsupported, _)| (imported, unsupported))
    }

    pub fn update_catalogs_with_report() -> io::Result<(usize, usize, PathBuf)> {
        let update = Self::update_catalogs_with_summary()?;
        Ok((update.imported, update.unsupported, update.report_path()))
    }

    pub fn update_catalogs_with_summary() -> io::Result<catalog::CatalogUpdate> {
        let cache = Self::service_match_cache()
            .ok_or_else(|| invalid("could not find the Nmap catalog cache directory"))?;
        catalog::update(&cache)
    }

    pub fn catalog_report_path() -> io::Result<PathBuf> {
        let cache = Self::service_match_cache()
            .ok_or_else(|| invalid("could not find the Nmap catalog cache directory"))?;
        catalog::report_path(&cache)
    }
}

fn cache_directory(cache: &Path) -> &Path {
    cache
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn refresh_lock(cache: &Path) -> io::Result<File> {
    fs::create_dir_all(cache_directory(cache))?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(cache.with_extension("lock"))?;
    lock.lock()?;
    Ok(lock)
}

fn mark_attempt(lock: &File) -> io::Result<()> {
    lock.set_len(1)?;
    lock.set_modified(SystemTime::now())
}

fn is_recent(metadata: &fs::Metadata, max_age: Duration) -> bool {
    metadata
        .modified()
        .is_ok_and(|modified| modified.elapsed().unwrap_or_default() < max_age)
}

fn cache_recent(path: &Path) -> bool {
    path.metadata()
        .is_ok_and(|metadata| is_recent(&metadata, CACHE_AGE))
}

fn persist_rules(cache: &Path, source: &str) -> io::Result<()> {
    let parent = cache_directory(cache);
    fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(source.as_bytes())?;
    file.as_file().sync_all()?;
    file.persist(cache)?;
    Ok(())
}

fn read_source(path: &Path, limit: usize, limit_message: &str) -> io::Result<String> {
    let metadata = path.metadata()?;
    if !metadata.is_file() {
        return Err(invalid("service match rules require a regular file"));
    }
    let capacity = metadata.len().saturating_add(1).min((limit + 1) as u64);
    let mut source = String::with_capacity(capacity as usize);
    File::open(path)?
        .take((limit + 1) as u64)
        .read_to_string(&mut source)?;
    if source.len() > limit {
        return Err(invalid(limit_message));
    }
    Ok(source)
}

fn refresh_data<T>(
    path: &Path,
    cached: impl Fn() -> io::Result<T>,
    download: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    if cache_recent(path) {
        return cached();
    }
    let updated = (|| {
        let lock = refresh_lock(path)?;
        let attempt = lock.metadata()?;
        if cache_recent(path) || (attempt.len() > 0 && is_recent(&attempt, REFRESH_RETRY)) {
            return Ok(None);
        }
        mark_attempt(&lock)?;
        download().map(Some)
    })();
    match updated {
        Ok(Some(data)) => Ok(data),
        Ok(None) => cached(),
        Err(error) => cached().or(Err(error)),
    }
}

impl RuleSet {
    #[cfg(test)]
    pub(crate) fn read(path: &Path) -> io::Result<Self> {
        Self::parse(read_source(
            path,
            MAX_FILE_BYTES,
            "service match rules exceed 2 MiB",
        )?)
    }

    pub(crate) fn refresh(
        path: &Path,
        catalog_snapshot: Option<&catalog::Snapshot>,
        previous: Option<&Arc<Self>>,
        prepare_tcp: bool,
    ) -> io::Result<Arc<Self>> {
        if let Some(snapshot) = catalog_snapshot {
            return Self::cached(
                &snapshot.join("service-matches"),
                previous,
                prepare_tcp,
                Some(snapshot),
            );
        }
        Self::refresh_with(path, previous, prepare_tcp, |path| {
            import::update(path, SCAN_REFRESH_TIMEOUT, prepare_tcp).map(|(rules, _)| rules)
        })
    }

    fn refresh_with(
        path: &Path,
        previous: Option<&Arc<Self>>,
        prepare_tcp: bool,
        download: impl FnOnce(&Path) -> io::Result<Self>,
    ) -> io::Result<Arc<Self>> {
        refresh_data(
            path,
            || Self::cached(path, previous, prepare_tcp, None),
            || download(path).map(Arc::new),
        )
    }

    fn cached(
        path: &Path,
        previous: Option<&Arc<Self>>,
        prepare_tcp: bool,
        catalog_snapshot: Option<&catalog::Snapshot>,
    ) -> io::Result<Arc<Self>> {
        let catalog_source_path = catalog_snapshot.and_then(|_| catalog::probe_source(path));
        let source = read_source(path, MAX_FILE_BYTES, "service match rules exceed 2 MiB")?;
        if let Some(previous) = previous.filter(|previous| {
            previous.source == source
                && (!prepare_tcp || previous.passive.is_some())
                && previous.catalog_source_path == catalog_source_path
        }) {
            return Ok(Arc::clone(previous));
        }
        let mut rules = Self::parse_for(source, prepare_tcp)?;
        rules.catalog_source_path = catalog_source_path;
        rules.catalog_snapshot = catalog_snapshot.cloned();
        Ok(Arc::new(rules))
    }

    #[cfg(test)]
    fn parse(source: String) -> io::Result<Self> {
        Self::parse_for(source, true)
    }

    fn parse_for(source: String, prepare_tcp: bool) -> io::Result<Self> {
        let (tcp, udp_rules) = udp::parse(&source)?;
        let (tcp, probes) = active::parse(tcp, prepare_tcp)?;
        let (tcp, redis_rules) = match tcp.split_once(REDIS_PROBE_HEADER) {
            Some((tcp, tail)) => {
                let (ports, rules) = tail.split_once('\n').unwrap_or((tail, ""));
                let ports = probe_ports(ports, "ports ")?;
                validate_match_lines(rules, MAX_REDIS_RULES, redis_match_line)?;
                let matcher = (prepare_tcp && ports.contains(&REDIS_PORT) && !rules.is_empty())
                    .then(|| Matcher::parse(rules))
                    .transpose()?;
                (tcp, matcher)
            }
            None => (tcp, None),
        };
        let (passive, http_ports, https_ports, http_rules) = match tcp.split_once(HTTP_PROBE_HEADER)
        {
            Some((passive, http)) => {
                let (plain, tail) = http.split_once('\n').unwrap_or((http, ""));
                let plain = probe_ports(plain, "ports ")?;
                let (tls, rules) = if tail.starts_with("sslports ") {
                    let (tls, rules) = tail.split_once('\n').unwrap_or((tail, ""));
                    (probe_ports(tls, "sslports ")?, rules)
                } else {
                    (Vec::new(), tail)
                };
                let rules = if rules.trim().is_empty() {
                    None
                } else {
                    validate_match_lines(rules, MAX_HTTP_RULES, http_match_line)?;
                    let offset = tcp.len() - rules.len();
                    Some(HttpRules {
                        source: offset..tcp.len(),
                        matcher: OnceCell::new(),
                    })
                };
                (passive, plain, tls, rules)
            }
            None => (tcp, Vec::new(), Vec::new(), None),
        };
        let mut rules = Vec::new();
        let mut rule_count = 0;
        let mut header_seen = false;
        let mut excluded = None;
        let mut passive_wait = None;
        let mut tcpwrapped_wait = None;
        for (index, line) in passive.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.len() > MAX_LINE_BYTES {
                return Err(invalid(format!(
                    "service match line {} exceeds 4 KiB",
                    index + 1
                )));
            }
            let line_error = |error| invalid(format!("service match line {}: {error}", index + 1));
            let (directive, value) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            match directive {
                "Exclude" => {
                    if excluded.is_some() || header_seen || rule_count != 0 {
                        return Err(line_error(invalid(
                            "Exclude can only appear once before the probe header and rules",
                        )));
                    }
                    excluded = Some(
                        select(value.trim(), true, true)
                            .map_err(invalid)
                            .map_err(line_error)?,
                    );
                }
                "Probe" => {
                    if header_seen || rule_count != 0 || !passive_header(line) {
                        return Err(line_error(invalid(
                            "only an optional initial Probe TCP NULL q|| header is supported",
                        )));
                    }
                    header_seen = true;
                }
                "totalwaitms" | "tcpwrappedms" => {
                    let wait = if directive == "totalwaitms" {
                        &mut passive_wait
                    } else {
                        &mut tcpwrapped_wait
                    };
                    let millis = value.trim().parse::<u32>().ok().filter(|&value| value > 0);
                    if !header_seen || wait.is_some() || millis.is_none() {
                        return Err(line_error(invalid(format!(
                            "{directive} needs a positive duration and can appear once after the TCP NULL header",
                        ))));
                    }
                    *wait = millis
                        .map(|value| Duration::from_millis(value.min(MAX_PASSIVE_WAIT_MS).into()));
                }
                _ => {
                    if rule_count == MAX_RULES {
                        return Err(line_error(invalid(
                            "service match rules exceed the 4,096-rule limit",
                        )));
                    }
                    rule_count += 1;
                    if prepare_tcp {
                        rules.push((index + 1, Rule::parse(line).map_err(line_error)?));
                    } else if !matches!(directive, "match" | "softmatch") {
                        return Err(line_error(syntax_error()));
                    }
                }
            }
        }
        if rule_count == 0 {
            return Err(invalid("service match file has no rules"));
        }
        let (excluded_tcp, excluded_udp) = excluded.unwrap_or_default();
        Ok(Self {
            source,
            catalog_source_path: None,
            catalog_snapshot: None,
            passive: prepare_tcp.then(|| Matcher::build(rules)).transpose()?,
            http_rules,
            redis_rules,
            probes,
            udp_rules,
            excluded_tcp,
            excluded_udp,
            http_ports,
            https_ports,
            passive_wait,
            tcpwrapped_wait,
        })
    }

    fn excludes(&self, port: u16) -> bool {
        self.excluded_tcp.binary_search(&port).is_ok()
    }

    pub(crate) fn passive_wait(&self) -> Option<Duration> {
        self.passive_wait
    }

    pub(crate) fn tcpwrapped_wait(&self) -> Option<Duration> {
        self.tcpwrapped_wait
    }

    pub(crate) fn http_probe(&self, port: u16) -> Option<HttpTransport> {
        if self.https_ports.binary_search(&port).is_ok() {
            Some(HttpTransport::Tls)
        } else if self.http_ports.binary_search(&port).is_ok() {
            Some(HttpTransport::Plain)
        } else {
            None
        }
    }

    pub(crate) fn identify_tcp(&self, greeting: &[u8]) -> Option<Service> {
        self.passive
            .as_ref()?
            .identify(&greeting[..greeting.len().min(MAX_GREETING_BYTES)])
    }

    pub(crate) fn redis_probe(&self, port: u16) -> bool {
        port == REDIS_PORT && self.redis_rules.is_some()
    }

    pub(crate) fn identify_redis(&self, response: &[u8]) -> Option<Service> {
        let mut service = self.redis_rules.as_ref()?.identify(response)?;
        service.evidence = None;
        Some(service)
    }

    pub(crate) fn probes(&self, port: u16) -> impl Iterator<Item = &active::Probe> {
        active::select(&self.probes, port)
    }

    pub(crate) fn probe_eligible(
        &self,
        probe: &active::Probe,
        port: u16,
        intensity: u8,
        soft_service: Option<&str>,
    ) -> bool {
        probe.eligible(&self.source, port, intensity, soft_service)
    }

    pub(crate) async fn identify_probe(
        self: &Arc<Self>,
        probe: &active::Probe,
        response: &[u8],
    ) -> Option<Service> {
        if let Some(service) = self.identify_reviewed_response(probe, response).await {
            return Some(service);
        }
        self.identify_fallbacks(&probe.fallbacks, Protocol::Tcp, response)
            .await
            .or_else(|| self.identify_tcp(response))
    }

    pub(crate) async fn identify_udp_response(
        self: &Arc<Self>,
        inventory: udp::Inventory<'_>,
        response: &[u8],
    ) -> Option<Service> {
        if !inventory.correlates(response) {
            return None;
        }
        if let Some(service) = inventory.match_response(response) {
            return Some(service);
        }
        self.identify_fallbacks(inventory.fallbacks(), Protocol::Udp, response)
            .await
            .or_else(|| inventory.protocol_response())
    }

    async fn identify_fallbacks(
        self: &Arc<Self>,
        fallbacks: &[active::Fallback],
        protocol: Protocol,
        response: &[u8],
    ) -> Option<Service> {
        for fallback in fallbacks {
            let name = fallback.name.as_str();
            let udp = udp::fallback(&self.udp_rules, &self.source, name);
            let service = match name {
                _ if protocol == Protocol::Udp
                    && let Some(probe) = udp =>
                {
                    probe.match_response(response)
                }
                _ if protocol == Protocol::Udp && self.catalog_source_path.is_some() => {
                    self.identify_archived_response(fallback, protocol, response)
                        .await
                }
                "NULL" => self.identify_tcp(response),
                "GetRequest" => self.identify_http(response).await,
                "redis-server" => self.identify_redis(response),
                _ if let Some(probe) = active::by_name(&self.probes, name) => {
                    self.identify_reviewed_response(probe, response).await
                }
                _ if let Some(probe) = udp => probe.match_response(response),
                _ => {
                    self.identify_archived_response(fallback, protocol, response)
                        .await
                }
            };
            if service.is_some() {
                return service;
            }
        }
        None
    }

    async fn identify_reviewed_response(
        self: &Arc<Self>,
        probe: &active::Probe,
        response: &[u8],
    ) -> Option<Service> {
        let matcher = probe
            .matcher
            .get_or_init(|| async {
                let source = probe.source.clone();
                let rules = Arc::clone(self);
                tokio::task::spawn_blocking(move || Matcher::parse(&rules.source[source]))
                    .await
                    .ok()
                    .and_then(Result::ok)
            })
            .await;
        matcher.as_ref()?.identify(response)
    }

    async fn identify_archived_response(
        &self,
        fallback: &active::Fallback,
        protocol: Protocol,
        response: &[u8],
    ) -> Option<Service> {
        let path = self.catalog_source_path.as_ref()?;
        let matcher = fallback
            .matcher
            .get_or_init(|| async {
                let path = path.clone();
                let name = fallback.name.clone();
                let snapshot = self.catalog_snapshot.clone();
                tokio::task::spawn_blocking(move || {
                    let _snapshot = snapshot;
                    archived_matcher(&path, &name, protocol)
                })
                .await
                .ok()
                .flatten()
            })
            .await;
        matcher.as_ref()?.identify(response)
    }

    pub(crate) fn udp_probes(
        &self,
        port: u16,
        all_ports: bool,
    ) -> impl Iterator<Item = udp::Inventory<'_>> {
        let excluded = !all_ports && self.excluded_udp.binary_search(&port).is_ok();
        self.udp_rules
            .iter()
            .filter(move |_| !excluded)
            .filter_map(move |rules| rules.inventory(port, &self.source))
    }

    pub(crate) async fn identify_http(self: &Arc<Self>, response: &[u8]) -> Option<Service> {
        let http = self.http_rules.as_ref()?;
        let matcher = http
            .matcher
            .get_or_init(|| async {
                let rule_set = Arc::clone(self);
                let range = http.source.clone();
                tokio::task::spawn_blocking(move || {
                    http::HttpMatcher::parse(&rule_set.source[range])
                })
                .await
                .ok()
                .and_then(Result::ok)
            })
            .await;
        matcher.as_ref()?.identify(response)
    }
}

fn archived_matcher(path: &Path, name: &str, preferred: Protocol) -> Option<Matcher> {
    let source = read_source(path, MAX_PROBE_FILE_BYTES, "Nmap probes exceed 8 MiB").ok()?;
    let preferred_name = match preferred {
        Protocol::Tcp => "TCP",
        Protocol::Udp => "UDP",
    };
    let mut matching_body = None;
    for (index, section) in source.split("\nProbe ").enumerate() {
        let section = if index == 0 {
            let Some(section) = section.strip_prefix("Probe ") else {
                continue;
            };
            section
        } else {
            section
        };
        let Some((header, body)) = section.split_once('\n') else {
            continue;
        };
        let mut fields = header.split_ascii_whitespace();
        let protocol = fields.next();
        if fields.next() != Some(name) {
            continue;
        }
        if protocol == Some(preferred_name) {
            matching_body = Some(body);
            break;
        }
        matching_body.get_or_insert(body);
    }
    let validator = PatternValidator::new();
    let mut rules = String::new();
    for (index, line) in matching_body?
        .lines()
        .map(str::trim)
        .filter(|line| active::match_line(line))
        .enumerate()
    {
        if index >= active::MAX_MATCHES {
            return None;
        }
        if line.len() <= MAX_LINE_BYTES
            && Rule::parse(line).is_ok_and(|rule| validator.supports(rule.pattern))
        {
            rules.push_str(line);
            rules.push('\n');
        }
    }
    Matcher::parse(&rules).ok()
}

fn validate_match_lines(
    source: &str,
    max: usize,
    allowed: impl Fn(&str) -> bool,
) -> io::Result<()> {
    for (index, line) in source.lines().enumerate() {
        if index >= max || line.len() > MAX_LINE_BYTES || !allowed(line) {
            return Err(invalid("invalid Nmap active match rule"));
        }
    }
    Ok(())
}

fn http_match_line(line: &str) -> bool {
    let mut fields = line.split_whitespace();
    matches!(fields.next(), Some("match" | "softmatch"))
        && matches!(fields.next(), Some("http" | "http-proxy"))
}

fn redis_match_line(line: &str) -> bool {
    let mut fields = line.split_whitespace();
    matches!(fields.next(), Some("match" | "softmatch")) && fields.next() == Some("redis")
}

impl Matcher {
    fn parse(source: &str) -> io::Result<Self> {
        let rules = source
            .lines()
            .enumerate()
            .map(|(line, rule)| Rule::parse(rule).map(|rule| (line + 1, rule)))
            .collect::<io::Result<Vec<_>>>()?;
        Self::build(rules)
    }

    fn build(mut rules: Vec<(usize, Rule)>) -> io::Result<Self> {
        rules.sort_by_key(|(_, rule)| rule.soft);
        let mut remaining = MAX_COMPATIBILITY_RULES;
        let index = if rules.len() > MAX_UNINDEXED_RULES {
            let validator = Pattern::validator();
            let mut builder = meta::Regex::builder();
            builder.configure(
                meta::Config::new()
                    .match_kind(MatchKind::All)
                    .utf8_empty(false)
                    .which_captures(thompson::WhichCaptures::None)
                    .nfa_size_limit(Some(MAX_INDEX_BYTES))
                    .hybrid(false)
                    .dfa(false)
                    .onepass(false)
                    .backtrack(false),
            );
            rules
                .chunks_mut(INDEX_BATCH_RULES)
                .map(|batch| {
                    let mut compatibility = Vec::new();
                    let patterns = batch
                        .iter_mut()
                        .enumerate()
                        .map(|(id, (line, rule))| {
                            let expression =
                                rule.pattern.prepare(&mut remaining).map_err(|error| {
                                    invalid(format!("service match line {line}: {error}"))
                                })?;
                            if let Some(expression) = expression {
                                validator.build_from_hir(&expression).map_err(|error| {
                                    invalid(format!(
                                        "service match line {line}: invalid byte regex: {error}"
                                    ))
                                })?;
                                Ok(expression)
                            } else {
                                compatibility.push(PatternID::must(id));
                                Ok(Hir::fail())
                            }
                        })
                        .collect::<io::Result<Vec<_>>>()?;
                    let linear = builder.build_many_from_hir(&patterns).map_err(|error| {
                        invalid(format!("invalid service regex index: {error}"))
                    })?;
                    Ok(MatchBatch {
                        linear,
                        compatibility,
                    })
                })
                .collect::<io::Result<Vec<_>>>()?
        } else {
            for (line, rule) in &mut rules {
                rule.pattern
                    .prepare(&mut remaining)
                    .map_err(|error| invalid(format!("service match line {line}: {error}")))?;
                if let Pattern::Source(source) = &rule.pattern {
                    rule.pattern =
                        Pattern::Compiled(Pattern::compile(source).map_err(|error| {
                            invalid(format!("service match line {line}: {error}"))
                        })?);
                }
            }
            Vec::new()
        };
        let rules = rules.into_iter().map(|(_, rule)| rule).collect();
        Ok(Self { rules, index })
    }

    fn identify(&self, greeting: &[u8]) -> Option<Service> {
        if self.index.is_empty() {
            return self.rules.iter().find_map(|rule| rule.identify(greeting));
        }
        let input = Input::new(greeting);
        let mut matches = PatternSet::new(INDEX_BATCH_RULES);
        self.index
            .iter()
            .zip(self.rules.chunks(INDEX_BATCH_RULES))
            .find_map(|(batch, rules)| {
                matches.clear();
                batch.linear.which_overlapping_matches(&input, &mut matches);
                for &id in &batch.compatibility {
                    matches.insert(id);
                }
                matches
                    .iter()
                    .find_map(|id| rules[id.as_usize()].identify(greeting))
            })
    }
}

fn probe_ports(line: &str, prefix: &str) -> io::Result<Vec<u16>> {
    let ports = line
        .strip_prefix(prefix)
        .filter(|value| {
            !value.is_empty()
                && value.len() <= MAX_LINE_BYTES
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || matches!(byte, b'-' | b','))
        })
        .ok_or_else(|| invalid("invalid Nmap probe port list"))?;
    select(ports, true, false)
        .map(|(tcp, _)| tcp)
        .map_err(invalid)
}

impl Rule {
    fn parse(line: &str) -> io::Result<Self> {
        let (directive, rest) = line
            .split_once(char::is_whitespace)
            .ok_or_else(syntax_error)?;
        let soft = match directive {
            "match" => false,
            "softmatch" => true,
            _ => return Err(syntax_error()),
        };
        let (name, rest) = rest
            .trim_start()
            .split_once(char::is_whitespace)
            .ok_or_else(syntax_error)?;
        let service = name.strip_prefix("ssl/").unwrap_or(name);
        if service.is_empty()
            || service.len() > 32
            || !service
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(invalid("invalid service name"));
        }
        let expression = rest
            .trim_start()
            .strip_prefix('m')
            .ok_or_else(syntax_error)?;
        let (expression, rest) = delimited(expression).ok_or_else(syntax_error)?;
        let flags = rest.split_whitespace().next().unwrap_or_default();
        let flags = if rest.starts_with(char::is_whitespace) {
            ""
        } else {
            flags
        };
        if !flags.bytes().all(|flag| matches!(flag, b'i' | b's')) {
            return Err(invalid("patterns accept only the i and s flags"));
        }

        let prefix = match (flags.contains('i'), flags.contains('s')) {
            (true, true) => "(?is)",
            (true, false) => "(?i)",
            (false, true) => "(?s)",
            (false, false) => "",
        };
        let pattern = Pattern::Source(if prefix.is_empty() {
            expression.into()
        } else {
            format!("{prefix}{expression}")
        });
        let mut metadata = Metadata::default();
        metadata.parse_fields(rest[flags.len()..].trim_start())?;
        Ok(Self {
            name: name.into(),
            soft,
            pattern,
            metadata,
        })
    }

    fn identify(&self, greeting: &[u8]) -> Option<Service> {
        let captures = match &self.pattern {
            Pattern::Source(source) => {
                Captures::Linear(Pattern::compile(source).ok()?.captures(greeting)?)
            }
            Pattern::Compiled(pattern) => Captures::Linear(pattern.captures(greeting)?),
            Pattern::Compatibility(pattern) => {
                if greeting.len() > MAX_COMPATIBILITY_SUBJECT_BYTES {
                    return None;
                }
                Captures::Compatibility(pattern.captures(greeting).ok()??)
            }
        };
        let render = |field: &Option<Template>| field.as_ref()?.render(&captures, false);
        let fingerprint = ServiceFingerprint {
            info: render(&self.metadata.info),
            hostname: render(&self.metadata.hostname),
            os: render(&self.metadata.os),
            device: render(&self.metadata.device),
            http_server: None,
            http_title: None,
            scripts: Default::default(),
            cpes: self
                .metadata
                .cpes
                .iter()
                .filter_map(|template| template.render(&captures, true))
                .filter(|value| valid_cpe(value))
                .map(|value| format!("cpe:/{value}"))
                .collect(),
        };
        let has_fingerprint = fingerprint.info.is_some()
            || fingerprint.hostname.is_some()
            || fingerprint.os.is_some()
            || fingerprint.device.is_some()
            || !fingerprint.cpes.is_empty();
        Some(Service {
            name: self.name.clone(),
            confidence: if self.soft {
                Confidence::Hint
            } else {
                Confidence::Observed
            },
            product: render(&self.metadata.product),
            version: render(&self.metadata.version),
            evidence: Some(clean(&greeting[..greeting.len().min(MAX_GREETING_BYTES)])),
            fingerprint: has_fingerprint.then(|| Box::new(fingerprint)),
        })
    }
}

impl Metadata {
    fn parse_fields(&mut self, mut fields: &str) -> io::Result<()> {
        while !fields.is_empty() {
            if let Some(field) = fields.strip_prefix("cpe:") {
                let (value, tail) = delimited(field).ok_or_else(syntax_error)?;
                if !valid_cpe_part(value) || (!value.contains('$') && !valid_cpe(value)) {
                    return Err(invalid("invalid CPE URI components"));
                }
                fields = tail.strip_prefix('a').unwrap_or(tail);
                self.cpes.push(metadata_template(value)?);
            } else {
                let slot = match fields.as_bytes()[0] {
                    b'p' => &mut self.product,
                    b'v' => &mut self.version,
                    b'i' => &mut self.info,
                    b'h' => &mut self.hostname,
                    b'o' => &mut self.os,
                    b'd' => &mut self.device,
                    _ => {
                        return Err(invalid(
                            "match metadata accepts only p, v, i, h, o, d, and cpe",
                        ));
                    }
                };
                let (value, tail) = delimited(&fields[1..]).ok_or_else(syntax_error)?;
                if slot.is_some() {
                    return Err(invalid("duplicate match metadata"));
                }
                fields = tail;
                *slot = Some(metadata_template(value)?);
            }
            if !fields.is_empty() && !fields.starts_with(char::is_whitespace) {
                return Err(invalid("unexpected match metadata suffix"));
            }
            fields = fields.trim_start();
        }
        Ok(())
    }
}

fn metadata_template(value: &str) -> io::Result<Template> {
    if value.len() > MAX_TEMPLATE_BYTES {
        return Err(invalid("oversized match metadata"));
    }
    Template::parse(value)
}

fn passive_header(line: &str) -> bool {
    let mut tokens = line.split_whitespace();
    tokens.by_ref().take(3).eq(["Probe", "TCP", "NULL"])
        && tokens
            .next()
            .and_then(|token| delimited(token.strip_prefix('q')?))
            == Some(("", ""))
        && tokens.next().is_none()
}

fn valid_cpe_part(value: &str) -> bool {
    value
        .split_once(':')
        .is_some_and(|(part, _)| matches!(part, "a" | "o" | "h"))
}

fn valid_cpe(value: &str) -> bool {
    let mut components = value.split(':');
    let part = components.next();
    if !matches!(part, Some("a" | "o" | "h")) {
        return false;
    }
    let Some(vendor) = components.next() else {
        return false;
    };
    if vendor.is_empty() || !valid_cpe_component(vendor.as_bytes()) {
        return false;
    }
    let Some(product) = components.next() else {
        return part == Some("h");
    };
    !product.is_empty()
        && std::iter::once(product)
            .chain(components)
            .enumerate()
            .all(|(index, component)| index < 5 && valid_cpe_component(component.as_bytes()))
}

fn valid_cpe_component(mut component: &[u8]) -> bool {
    while let Some((byte, rest)) = component.split_first() {
        component = match byte {
            b'%' => match rest {
                [high, low, tail @ ..]
                    if high.is_ascii_hexdigit()
                        && low.is_ascii_hexdigit()
                        && (*high != b'0' || *low != b'0') =>
                {
                    tail
                }
                _ => return false,
            },
            b'.' | b'_' | b'~' | b'-' => rest,
            byte if byte.is_ascii_alphanumeric() => rest,
            _ => return false,
        };
    }
    true
}

fn delimited(text: &str) -> Option<(&str, &str)> {
    let (&delimiter, tail) = text.as_bytes().split_first()?;
    if !delimiter.is_ascii_punctuation() || delimiter == b'\\' {
        return None;
    }
    let mut escaped = false;
    for (index, &byte) in tail.iter().enumerate() {
        if !escaped && byte == delimiter {
            return Some((&text[1..index + 1], &text[index + 2..]));
        }
        escaped = !escaped && byte == b'\\';
    }
    None
}

fn clean(bytes: &[u8]) -> String {
    bytes
        .iter()
        .copied()
        .filter(|&byte| byte.is_ascii_graphic() || byte == b' ')
        .take(256)
        .map(char::from)
        .collect()
}

fn syntax_error() -> io::Error {
    invalid("expected a passive match or softmatch rule with an m-delimited pattern")
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;

    #[tokio::test]
    async fn tcp_probes_use_retained_and_archived_fallbacks_in_order() {
        let source = format!(
            "{}\nProbe UDP {}\nports 53\n{}\n",
            r"match other m|^DNS fixture|
Probe TCP DNSVersionBindReqTCP q|\0\x1E\0\x06\x01\0\0\x01\0\0\0\0\0\0\x07version\x04bind\0\0\x10\0\x03|
fallback DNSVersionBindReq
softmatch domain m|^DNS fixture, ambiguous|
Probe TCP DNSStatusRequestTCP q|\0\x0C\0\0\x10\0\0\0\0\0\0\0\0\0|
fallback DNSStatusRequest",
            udp::PROBES[0].header,
            r"match domain m|^DNS fixture, (?:ambiguous )?version ([0-9.]+)| p/Fixture DNS/ v/$1/ cpe:/a:example:dns:$1/",
        );
        let archive = tempfile::NamedTempFile::new().unwrap();
        fs::write(
            archive.path(),
            r"Probe UDP DNSStatusRequest q||
match domain m|^DNS fixture, version ([0-9.]+)| p/Fixture UDP DNS/ v/$1/
Probe TCP DNSStatusRequest q||
match domain m|^DNS fixture, version ([0-9.]+)| p/Fixture TCP DNS/ v/$1/
",
        )
        .unwrap();
        let mut rules = RuleSet::parse(source).unwrap();
        rules.catalog_source_path = Some(archive.path().into());
        let rules = Arc::new(rules);
        let version = active::by_name(&rules.probes, "DNSVersionBindReqTCP").unwrap();
        let service = rules
            .identify_probe(version, b"DNS fixture, version 9.4")
            .await
            .unwrap();
        assert_eq!(service.name, "domain");
        assert_eq!(service.version.as_deref(), Some("9.4"));
        assert_eq!(
            service.fingerprint.unwrap().cpes,
            ["cpe:/a:example:dns:9.4"]
        );
        assert_eq!(
            rules
                .identify_probe(version, b"DNS fixture, ambiguous version 9.4")
                .await
                .unwrap()
                .confidence,
            Confidence::Hint
        );
        let status = active::by_name(&rules.probes, "DNSStatusRequestTCP").unwrap();
        let service = rules
            .identify_probe(status, b"DNS fixture, version 9.4")
            .await
            .unwrap();
        assert_eq!(service.product.as_deref(), Some("Fixture TCP DNS"));
    }

    #[test]
    fn bounded_tcp_match_rules_prefer_observed_captures() {
        let rules = RuleSet::parse(
            "softmatch example m|^ACME|i\nmatch echo m|^ACME-echo ([0-9.]+)|i p/Acme Echo/ v/$1/\n"
                .into(),
        )
        .unwrap();
        let service = rules.identify_tcp(b"ACME-echo 2.4\r\n").unwrap();
        assert_eq!(service.confidence, Confidence::Observed);
        assert_eq!(service.product.as_deref(), Some("Acme Echo"));
        assert_eq!(service.version.as_deref(), Some("2.4"));
        assert_eq!(
            rules.identify_tcp(b"ACME").unwrap().confidence,
            Confidence::Hint
        );
        assert!(RuleSet::parse("Probe TCP example q||".into()).is_err());
    }

    #[test]
    fn preserves_qualified_service_names_and_hardware_vendor_cpes() {
        let source = concat!(
            "Probe TCP NULL q||\n",
            "match fixture.323 m|^Device fixture| cpe:/h:example/\n",
            "match ssl/fixture m|^Secured fixture ([0-9.]+)| v/$1/\n",
        );
        let (rules, counts) = import::compile(source, true).unwrap();
        assert_eq!(counts, (2, 0));
        let hardware = rules.identify_tcp(b"Device fixture").unwrap();
        assert_eq!(hardware.name, "fixture.323");
        assert_eq!(hardware.fingerprint.unwrap().cpes, ["cpe:/h:example"]);
        let secured = rules.identify_tcp(b"Secured fixture 3.2").unwrap();
        assert_eq!(secured.name, "ssl/fixture");
        assert_eq!(secured.version.as_deref(), Some("3.2"));
        assert!(Rule::parse("match arbitrary/service m|^Fixture|").is_err());
    }

    #[test]
    fn indexed_rules_preserve_first_hard_match_and_capture_semantics() {
        let mut source = String::from(
            "softmatch hint m|^PROBE|i\n\
             match extended m|^PCRE\\xff([0-9.]+)=\\1$| p/Extended/ v/$1/ cpe:/a:example:extended:$1/\n\
             match linear m|^PCRE|\n\
             match possessive m%^LOCK a++(?:a|b)$%\n\
             match linearlock m|^LOCK aa+$|\n\
             match priority m|MARK\\0([0-9.]+)|ii p/First/ v/$1/\n",
        );
        for index in 0..INDEX_BATCH_RULES {
            writeln!(source, "match filler m|^fixture-{index}: ([0-9]+)| v/$1/").unwrap();
        }
        source.push_str("match fallback m|^PROBE.*MARK|is\n");
        let rules = RuleSet::parse(source).unwrap();
        assert_eq!(rules.passive.as_ref().unwrap().index.len(), 2);
        let priority = rules.identify_tcp(b"PROBE\nmark\x0022.4").unwrap();
        assert_eq!(priority.name, "priority");
        assert_eq!(priority.version.as_deref(), Some("22.4"));
        assert_eq!(priority.confidence, Confidence::Observed);
        let extended = rules.identify_tcp(b"PCRE\xff2.4=2.4").unwrap();
        assert_eq!(extended.version.as_deref(), Some("2.4"));
        assert_eq!(
            extended.fingerprint.unwrap().cpes,
            ["cpe:/a:example:extended:2.4"]
        );
        assert_eq!(
            rules.identify_tcp(b"PCRE\xff2.4=2.5").unwrap().name,
            "linear"
        );
        assert_eq!(rules.identify_tcp(b"LOCK aa").unwrap().name, "linearlock");
        assert_eq!(rules.identify_tcp(b"LOCK ab").unwrap().name, "possessive");
        assert_eq!(
            rules.identify_tcp(b"probe\nmarker").unwrap().name,
            "fallback"
        );
        assert_eq!(
            rules.identify_tcp(b"probe only").unwrap().confidence,
            Confidence::Hint
        );
        assert!(rules.identify_tcp(b"unrelated").is_none());
    }

    #[test]
    fn passive_directives_scope_port_exclusions_and_cap_wait() {
        let source = "Exclude T:9100-9102,U:5060\nProbe TCP NULL q||\ntotalwaitms 5000\ntcpwrappedms 2000\nmatch sample m|^Sample|\n";
        let rules = Arc::new(RuleSet::parse(source.into()).unwrap());
        let mut options = Options::parse(&["-sV".into(), "-p".into(), "9101".into()]).unwrap();
        options.service_rules = Some(Arc::clone(&rules));
        assert_eq!(rules.passive_wait(), Some(Duration::from_secs(1)));
        assert_eq!(rules.tcpwrapped_wait(), Some(Duration::from_secs(1)));
        assert!(options.has_service_exclusions());
        assert!(!options.service_allowed(9101));
        options.all_service_ports = true;
        assert!(options.service_allowed(9101));

        for invalid in [
            "Exclude T:80\nExclude U:53\nmatch sample m|^Sample|",
            "totalwaitms 200\nmatch sample m|^Sample|",
            "Probe TCP NULL q||\ntotalwaitms 0\nmatch sample m|^Sample|",
            "Probe TCP NULL q||\ntotalwaitms 200\ntotalwaitms 300\nmatch sample m|^Sample|",
            "tcpwrappedms 200\nmatch sample m|^Sample|",
            "Probe TCP NULL q||\ntcpwrappedms 0\nmatch sample m|^Sample|",
            "Probe TCP NULL q||\ntcpwrappedms 200\ntcpwrappedms 300\nmatch sample m|^Sample|",
        ] {
            assert!(RuleSet::parse(invalid.into()).is_err(), "{invalid}");
        }
    }

    #[test]
    fn passive_header_reports_version_metadata_and_cpe_uris() {
        let rules = RuleSet::parse(
            "Probe TCP NULL q||\n\
             softmatch lantern m|^LANTERN|\n\
             match lantern m|^LANTERN-([0-9.]+) at ([a-z.]+) \\[([^]]+)\\]| \
             p/Lantern Agent/ v/$1/ i/build $3/ h/$2/ o/Lantern OS/ d/gateway/ \
             cpe:/a:lantern:agent:$3/ cpe:/o:lantern:lantern_os:$1/a"
                .into(),
        )
        .unwrap();
        let service = rules
            .identify_tcp(b"LANTERN-2.7 at lamp.local [Build:R/2 #A]\r\n")
            .unwrap();
        assert_eq!(service.confidence, Confidence::Observed);
        assert_eq!(service.product.as_deref(), Some("Lantern Agent"));
        assert_eq!(service.version.as_deref(), Some("2.7"));
        let fingerprint = service.fingerprint.unwrap();
        assert_eq!(fingerprint.info.as_deref(), Some("build Build:R/2 #A"));
        assert_eq!(fingerprint.hostname.as_deref(), Some("lamp.local"));
        assert_eq!(fingerprint.os.as_deref(), Some("Lantern OS"));
        assert_eq!(fingerprint.device.as_deref(), Some("gateway"));
        assert_eq!(
            fingerprint.cpes,
            [
                "cpe:/a:lantern:agent:build%3ar%2f2_%23a",
                "cpe:/o:lantern:lantern_os:2.7"
            ]
        );
        let hint = rules.identify_tcp(b"LANTERN").unwrap();
        assert_eq!(hint.confidence, Confidence::Hint);
        assert!(hint.fingerprint.is_none());
    }

    #[test]
    fn rejects_active_headers_and_invalid_cpe_syntax() {
        let rule = "match lantern m|^LANTERN|";
        for header in [
            "Probe UDP NULL q||",
            "Probe TCP Banner q||",
            "Probe TCP NULL q| |",
            "Probe TCP NULL q|\\0|",
            "Probe TCP NULL q|| no-payload",
            "Probe TCP NULL q||\nProbe TCP NULL q||",
        ] {
            assert!(
                RuleSet::parse(format!("{header}\n{rule}")).is_err(),
                "{header}"
            );
        }
        for field in [
            "cpe:/unknown:lantern:agent/",
            "cpe:/a:lantern:/",
            "cpe:/a:lantern:agent:%00/",
            "cpe:/a:lantern:agent:%x/",
            "cpe:/a:lantern:agent:with?query/",
            "cpe:/a:lantern:agent/b",
            "i/first/ i/second/",
        ] {
            assert!(
                RuleSet::parse(format!("{rule} {field}")).is_err(),
                "{field}"
            );
        }
        let rules = RuleSet::parse(format!("{rule} cpe:/a:$1:agent/")).unwrap();
        assert!(
            rules
                .identify_tcp(b"LANTERN")
                .unwrap()
                .fingerprint
                .is_none()
        );
    }

    #[test]
    fn updating_cache_preserves_last_valid_rules() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache").join("service-matches");
        let first = "Probe TCP NULL q||\nmatch fixture m|^hello| p/First/\n";
        let second = "Probe TCP NULL q||\nmatch fixture m|^hello| p/Second/\n";
        import::install(first, &cache, true).unwrap();
        assert!(import::install("invalid", &cache, true).is_err());
        assert_eq!(fs::read_to_string(&cache).unwrap(), first);
        import::install(second, &cache, true).unwrap();
        let rules = RuleSet::read(&cache).unwrap();
        assert_eq!(rules.source, second);
    }

    #[test]
    fn refresh_downloads_missing_or_expired_rules_and_keeps_good_data_after_failure() {
        let directory = tempfile::tempdir().unwrap();
        let cache = directory.path().join("service-matches");
        let original = "Probe TCP NULL q||\nmatch original m|^fixture|\n";
        let revised = "Probe TCP NULL q||\nmatch revised m|^fixture|\n";
        let first = RuleSet::refresh_with(&cache, None, true, |path| {
            import::install(original, path, true).map(|(rules, _)| rules)
        })
        .unwrap();
        let fresh = RuleSet::refresh_with(&cache, Some(&first), true, |_| {
            panic!("fresh cache downloaded")
        })
        .unwrap();
        assert!(Arc::ptr_eq(&first, &fresh));

        File::open(&cache)
            .unwrap()
            .set_modified(SystemTime::now() - CACHE_AGE - Duration::from_secs(1))
            .unwrap();
        let attempt = File::open(cache.with_extension("lock")).unwrap();
        attempt
            .set_modified(SystemTime::now() - REFRESH_RETRY - Duration::from_secs(1))
            .unwrap();
        let stale = RuleSet::refresh_with(&cache, Some(&first), true, |_| {
            Err(io::Error::other("offline"))
        })
        .unwrap();
        assert!(Arc::ptr_eq(&first, &stale));
        assert_eq!(fs::read_to_string(&cache).unwrap(), original);
        RuleSet::refresh_with(&cache, Some(&first), true, |_| {
            panic!("retry backoff was ignored")
        })
        .unwrap();

        attempt
            .set_modified(SystemTime::now() - REFRESH_RETRY - Duration::from_secs(1))
            .unwrap();
        let updated = RuleSet::refresh_with(&cache, Some(&first), true, |path| {
            import::install(revised, path, true).map(|(rules, _)| rules)
        })
        .unwrap();
        assert_eq!(first.identify_tcp(b"fixture").unwrap().name, "original");
        assert_eq!(updated.identify_tcp(b"fixture").unwrap().name, "revised");
    }
}
