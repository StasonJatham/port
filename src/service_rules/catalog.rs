use super::{
    MAX_FILE_BYTES, MAX_PROBE_FILE_BYTES, SCAN_REFRESH_TIMEOUT, UPDATE_TIMEOUT, cache_directory,
    cache_recent, import, invalid, mark_attempt, nse, os, persist_rules, ports, read_source,
    refresh_data, refresh_lock,
};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const REVISION_URL: &str = "https://api.github.com/repos/nmap/nmap/commits/master";
const RAW_BASE: &str = "https://raw.githubusercontent.com/nmap/nmap";
const LEGACY_POINTER: &str = "nmap-catalog.current";
const LEGACY_PREFIX: &str = "nmap-catalog-";
const POINTER: &str = "nmap-catalog-v2.current";
const GENERATION_PREFIX: &str = "nmap-catalog-v2-";
const GENERATION_SUFFIX_LENGTH: usize = 16;
const PUBLICATION_LOCK: &str = "nmap-catalog-v2-publish.lock";
const LEASE: &str = "lease.lock";
const REPORT: &str = "coverage.json";
const SERVICES: &str = "nmap-services";
const SERVICE_PROBES: &str = "nmap-service-probes";
const OS_DB: &str = "nmap-os-db";
const PROJECTION: &str = "service-matches";
const MAX_REPORT_BYTES: usize = 512 * 1024;

pub struct CatalogUpdate {
    directory: PathBuf,
    pub imported: usize,
    pub unsupported: usize,
    pub files_changed: usize,
    pub files_total: usize,
}

impl CatalogUpdate {
    pub fn report_path(&self) -> PathBuf {
        self.directory.join(REPORT)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Snapshot {
    directory: PathBuf,
    _lease: Option<Arc<File>>,
}

impl Deref for Snapshot {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.directory
    }
}

impl PartialEq for Snapshot {
    fn eq(&self, other: &Self) -> bool {
        self.directory == other.directory
    }
}

impl Eq for Snapshot {}

#[derive(Deserialize)]
struct UpstreamCommit {
    sha: String,
}

#[derive(Deserialize, Serialize)]
struct Coverage {
    schema_version: u32,
    upstream_revision: String,
    generation: String,
    files: BTreeMap<String, FileCoverage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reviewed_script: Option<ReviewedScriptCoverage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    reviewed_scripts: Vec<ReviewedScriptCoverage>,
    runtime_projection_sha256: String,
    passive_imported: usize,
    passive_unsupported: usize,
    #[serde(default)]
    service_table_runtime_omissions: Vec<ServiceTableOmission>,
    service_probe_runtime_omissions: Vec<Omission>,
    #[serde(default)]
    os_fingerprint_coverage: Option<OsFingerprintCoverage>,
}

#[derive(Deserialize, PartialEq, Serialize)]
struct FileCoverage {
    sha256: String,
    bytes: usize,
    records: BTreeMap<String, usize>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
struct ReviewedScriptCoverage {
    file: String,
    upstream_revision: String,
    sha256: String,
    bytes: usize,
}

#[derive(Deserialize, Serialize)]
struct Omission {
    probe: String,
    directive: String,
    count: usize,
    reason: String,
    source_lines: Vec<usize>,
}

#[derive(Deserialize, PartialEq, Serialize)]
struct ServiceTableOmission {
    protocol: String,
    count: usize,
    reason: String,
    source_lines: Vec<usize>,
}

#[derive(Deserialize, PartialEq, Serialize)]
struct OsFingerprintCoverage {
    archive: String,
    ipv4_references: usize,
    offline_ipv4: String,
    offline_ipv6: String,
    live: String,
}

pub(crate) fn snapshot_directory(path: &Path) -> io::Result<Option<Snapshot>> {
    let directory = cache_directory(path);
    let pointer = directory.join(POINTER);
    let legacy_pointer = directory.join(LEGACY_POINTER);
    let legacy_paths = [PROJECTION, SERVICES, OS_DB].map(|file| directory.join(file));
    if !pointer.exists()
        && !legacy_pointer.exists()
        && legacy_paths.iter().any(|path| cache_recent(path))
    {
        return Ok(None);
    }
    let cached = || {
        cached_directory(path)?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "No cached Nmap catalog snapshot")
        })
    };
    let result = if !pointer.exists() && cache_recent(&legacy_pointer) {
        cached()
    } else {
        refresh_data(&pointer, cached, || {
            download_snapshot(&pointer, SCAN_REFRESH_TIMEOUT)?;
            cached()
        })
    };
    match result {
        Ok(snapshot) => Ok(Some(snapshot)),
        Err(_) if legacy_paths.iter().any(|path| path.is_file()) => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn update(path: &Path) -> io::Result<CatalogUpdate> {
    let pointer = cache_directory(path).join(POINTER);
    let lock = refresh_lock(&pointer)?;
    mark_attempt(&lock)?;
    download_snapshot(&pointer, UPDATE_TIMEOUT)
}

pub(super) fn report_path(path: &Path) -> io::Result<PathBuf> {
    cached_directory(path)?
        .map(|snapshot| snapshot.join(REPORT))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "No cached Nmap catalog report"))
}

pub(super) fn cached_directory(path: &Path) -> io::Result<Option<Snapshot>> {
    let directory = cache_directory(path);
    let pointer = directory.join(POINTER);
    if pointer.try_exists()? {
        let publication = File::open(directory.join(PUBLICATION_LOCK))?;
        publication.lock_shared()?;
        let directory = current(&pointer)?;
        let lease = File::open(directory.join(LEASE))?;
        lease.lock_shared()?;
        return Ok(Some(Snapshot {
            directory,
            _lease: Some(Arc::new(lease)),
        }));
    }
    Ok(
        cached(&directory.join(LEGACY_POINTER))?.map(|directory| Snapshot {
            directory,
            _lease: None,
        }),
    )
}

fn cached(pointer: &Path) -> io::Result<Option<PathBuf>> {
    match current(pointer) {
        Ok(directory) => Ok(Some(directory)),
        Err(error) if error.kind() == io::ErrorKind::NotFound && !pointer.exists() => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn probe_source(path: &Path) -> Option<PathBuf> {
    let snapshot = path.parent()?;
    let name = snapshot.file_name()?.to_str()?;
    if !managed_generation(name) && !legacy_generation(name) {
        return None;
    }
    let source = snapshot.join(SERVICE_PROBES);
    source.is_file().then_some(source)
}

fn current(pointer: &Path) -> io::Result<PathBuf> {
    let generation = read_source(pointer, 128, "invalid Nmap catalog pointer")?;
    let generation = generation.trim_end();
    let legacy = pointer.ends_with(LEGACY_POINTER);
    let valid_name = if legacy {
        legacy_generation(generation)
    } else {
        managed_generation(generation)
    };
    if !valid_name {
        return Err(invalid("invalid Nmap catalog generation"));
    }
    let snapshot = cache_directory(pointer).join(generation);
    if !legacy {
        lease_path(&snapshot)?;
    }
    if ![REPORT, SERVICES, SERVICE_PROBES, OS_DB, PROJECTION]
        .iter()
        .all(|file| snapshot.join(file).is_file())
        || (!legacy
            && nse::Kind::ALL
                .iter()
                .any(|kind| !snapshot.join(kind.file_name()).is_file()))
        || (legacy
            && !snapshot.join(nse::Kind::Title.file_name()).is_file()
            && read_coverage(&snapshot)?.reviewed_script.is_some())
    {
        return Err(invalid("incomplete Nmap catalog generation"));
    }
    Ok(snapshot)
}

fn legacy_generation(name: &str) -> bool {
    name.strip_prefix(LEGACY_PREFIX).is_some_and(|suffix| {
        !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
    })
}

fn managed_generation(name: &str) -> bool {
    name.strip_prefix(GENERATION_PREFIX).is_some_and(|suffix| {
        suffix.len() == GENERATION_SUFFIX_LENGTH
            && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
    })
}

fn cache_entry_type(path: &Path) -> io::Result<fs::FileType> {
    let metadata = path.symlink_metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & REPARSE_POINT != 0 {
            return Err(invalid("invalid Nmap catalog cache entry"));
        }
    }
    Ok(metadata.file_type())
}

fn lease_path(snapshot: &Path) -> io::Result<PathBuf> {
    let path = snapshot.join(LEASE);
    if !cache_entry_type(snapshot)?.is_dir() || !cache_entry_type(&path)?.is_file() {
        return Err(invalid("invalid Nmap catalog lease"));
    }
    Ok(path)
}

fn cleanup_obsolete(active: &Path) {
    let Ok(entries) = fs::read_dir(cache_directory(active)) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if active.file_name() == Some(name.as_os_str())
            || !name.to_str().is_some_and(managed_generation)
        {
            continue;
        }
        let snapshot = entry.path();
        if let Ok(path) = lease_path(&snapshot)
            && let Ok(lease) = File::options().read(true).write(true).open(path)
            && lease.try_lock().is_ok()
        {
            drop(lease);
            let _ = fs::remove_dir_all(snapshot);
        }
    }
}

fn read_coverage(snapshot: &Path) -> io::Result<Coverage> {
    let source = read_source(
        &snapshot.join(REPORT),
        MAX_REPORT_BYTES,
        "Nmap catalog report exceeds 512 KiB",
    )?;
    serde_json::from_str(&source).map_err(io::Error::other)
}

fn download_snapshot(pointer: &Path, timeout: Duration) -> io::Result<CatalogUpdate> {
    let revision: UpstreamCommit =
        serde_json::from_str(&import::download(REVISION_URL, 128 * 1024, timeout)?)
            .map_err(io::Error::other)?;
    if revision.sha.len() != 40 || !revision.sha.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid("invalid Nmap upstream revision"));
    }
    let fetch = |file, limit| {
        import::download(
            &format!("{RAW_BASE}/{}/{file}", revision.sha),
            limit,
            timeout,
        )
    };
    let services = fetch(SERVICES, MAX_FILE_BYTES)?;
    let probes = fetch(SERVICE_PROBES, MAX_PROBE_FILE_BYTES)?;
    let os = fetch(OS_DB, MAX_PROBE_FILE_BYTES)?;
    let scripts = nse::Kind::ALL
        .into_iter()
        .map(|kind| nse::Script::download(kind, timeout))
        .collect::<io::Result<Vec<_>>>()?;
    publish(
        pointer,
        revision.sha.as_str(),
        &services,
        &probes,
        &os,
        &scripts,
    )
}

fn publish(
    pointer: &Path,
    revision: &str,
    services: &str,
    probes: &str,
    os: &str,
    scripts: &[nse::Script],
) -> io::Result<CatalogUpdate> {
    ports::validate_snapshot(services)?;
    os::validate_snapshot(os)?;
    let (runtime, (passive_imported, passive_unsupported)) = import::compile(probes, false)?;
    let sources = [(SERVICES, services), (SERVICE_PROBES, probes), (OS_DB, os)];
    let files = sources
        .iter()
        .map(|&(file, source)| (file.to_owned(), file_coverage(file, source)))
        .collect::<BTreeMap<_, _>>();
    let reviewed_scripts = scripts
        .iter()
        .map(|script| ReviewedScriptCoverage {
            file: script.kind().file_name().into(),
            upstream_revision: nse::SOURCE_REVISION.into(),
            sha256: sha256(script.source()),
            bytes: script.source().len(),
        })
        .collect::<Vec<_>>();
    let reviewed_script = reviewed_scripts
        .iter()
        .find(|script| script.file == nse::Kind::Title.file_name())
        .cloned();
    let sources = sources.into_iter().chain(
        scripts
            .iter()
            .map(|script| (script.kind().file_name(), script.source())),
    );
    let service_table_runtime_omissions = service_table_omissions(services);
    let os_fingerprint_coverage = Some(OsFingerprintCoverage {
        archive: "Complete upstream nmap-os-db".into(),
        ipv4_references: files[OS_DB]
            .records
            .get("Fingerprint")
            .copied()
            .unwrap_or_default(),
        offline_ipv4: "Scores saved IPv4 subject fingerprints using upstream MatchPoints".into(),
        offline_ipv6: "Unsupported: Nmap uses a separate IPv6 model".into(),
        live: "Remote OS hints use observed service evidence; no live stack fingerprint scoring"
            .into(),
    });
    let runtime_sha256 = sha256(&runtime.source);
    let _publication = refresh_lock(&pointer.with_file_name(PUBLICATION_LOCK))?;
    let active = current(pointer).ok();
    let previous = active
        .clone()
        .or_else(|| current(&pointer.with_file_name(LEGACY_POINTER)).ok());
    let files_total = sources.clone().count();
    let files_changed = sources
        .clone()
        .filter(|&(name, data)| {
            previous.as_ref().is_none_or(|directory| {
                !read_source(
                    &directory.join(name),
                    data.len(),
                    "invalid cached catalog data",
                )
                .is_ok_and(|contents| contents == data)
            })
        })
        .count();
    let outcome = |directory| CatalogUpdate {
        directory,
        imported: passive_imported,
        unsupported: passive_unsupported,
        files_changed,
        files_total,
    };
    if files_changed == 0
        && let Some(previous) = active
        && let Ok(old) = read_coverage(&previous)
        && previous.file_name().and_then(|name| name.to_str()) == Some(old.generation.as_str())
        && old.upstream_revision == revision
        && old.files == files
        && old.reviewed_script == reviewed_script
        && old.reviewed_scripts == reviewed_scripts
        && old.runtime_projection_sha256 == runtime_sha256
        && old.passive_imported == passive_imported
        && old.passive_unsupported == passive_unsupported
        && old.service_table_runtime_omissions == service_table_runtime_omissions
        && old.os_fingerprint_coverage == os_fingerprint_coverage
        && let Ok(existing) = read_source(
            &previous.join(PROJECTION),
            MAX_FILE_BYTES,
            "invalid cached service projection",
        )
        && existing == runtime.source
    {
        persist_rules(pointer, &old.generation)?;
        cleanup_obsolete(&previous);
        return Ok(outcome(previous));
    }

    let staging = tempfile::Builder::new()
        .prefix(GENERATION_PREFIX)
        .rand_bytes(GENERATION_SUFFIX_LENGTH)
        .tempdir_in(cache_directory(pointer))?;
    let directory = staging.path();
    let generation = directory
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| invalid("invalid Nmap catalog staging path"))?;
    File::create_new(directory.join(LEASE))?;
    let report = Coverage {
        schema_version: 1,
        upstream_revision: revision.into(),
        generation: generation.into(),
        files,
        reviewed_script,
        reviewed_scripts,
        runtime_projection_sha256: runtime_sha256,
        passive_imported,
        passive_unsupported,
        service_table_runtime_omissions,
        service_probe_runtime_omissions: probe_omissions(probes, &runtime.source),
        os_fingerprint_coverage,
    };
    let serialized = serde_json::to_string(&report).map_err(io::Error::other)?;
    if serialized.len() > MAX_REPORT_BYTES {
        return Err(invalid("Nmap catalog report exceeds 512 KiB"));
    }
    for (name, source) in sources {
        persist_rules(&directory.join(name), source)?;
    }
    persist_rules(&directory.join(PROJECTION), &runtime.source)?;
    persist_rules(&directory.join(REPORT), &serialized)?;
    persist_rules(pointer, generation)?;
    let snapshot = staging.keep();
    cleanup_obsolete(&snapshot);
    Ok(outcome(snapshot))
}

fn sha256(source: &str) -> String {
    digest(&SHA256, source.as_bytes())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn file_coverage(name: &str, source: &str) -> FileCoverage {
    let mut records = BTreeMap::new();
    for line in data_lines(source) {
        let mut fields = line.split_whitespace();
        let directive = fields.next().unwrap_or_default();
        let key = if name == SERVICES {
            fields
                .next()
                .and_then(|service| service.split_once('/'))
                .map_or("unknown", |(_, protocol)| protocol)
        } else if name == OS_DB {
            directive.split('(').next().unwrap_or_default()
        } else {
            directive
        };
        *records.entry(key.to_owned()).or_default() += 1;
    }
    FileCoverage {
        sha256: sha256(source),
        bytes: source.len(),
        records,
    }
}

fn data_lines(source: &str) -> impl Iterator<Item = &str> {
    source
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

fn service_table_omissions(source: &str) -> Vec<ServiceTableOmission> {
    let mut seen = BTreeSet::new();
    let mut omissions = BTreeMap::<(&str, &str), Vec<usize>>::new();
    for (index, line) in source.lines().enumerate() {
        let fields = line.split('#').next().unwrap_or_default();
        let Some((port, protocol)) = fields
            .split_whitespace()
            .nth(1)
            .and_then(|entry| entry.split_once('/'))
        else {
            continue;
        };
        let reason = match protocol {
            "tcp" | "udp" => {
                if port
                    .parse::<u16>()
                    .is_ok_and(|port| !seen.insert((protocol, port)))
                {
                    "duplicate TCP or UDP port entry; live catalog uses the first registration"
                } else {
                    continue;
                }
            }
            _ => "protocol unsupported by live discovery",
        };
        omissions
            .entry((protocol, reason))
            .or_default()
            .push(index + 1);
    }
    omissions
        .into_iter()
        .map(|((protocol, reason), source_lines)| ServiceTableOmission {
            protocol: protocol.into(),
            count: source_lines.len(),
            reason: reason.into(),
            source_lines,
        })
        .collect()
}

fn probe_omissions(upstream: &str, projection: &str) -> Vec<Omission> {
    let mut runtime = BTreeMap::new();
    let mut executable = BTreeSet::new();
    for (_, probe, line) in probe_lines(projection) {
        if line.starts_with("Probe ") {
            executable.insert(probe.clone());
        }
        *runtime.entry((probe, line)).or_insert(0usize) += 1;
    }
    let mut omissions = BTreeMap::<(String, &str), Vec<usize>>::new();
    for (number, probe, line) in probe_lines(upstream) {
        let key = (probe, line);
        if let Some(count) = runtime.get_mut(&key)
            && *count > 0
        {
            *count -= 1;
            continue;
        }
        let directive = line.split_whitespace().next().unwrap_or_default();
        omissions
            .entry((key.0, directive))
            .or_default()
            .push(number);
    }
    omissions
        .into_iter()
        .map(|((probe, directive), source_lines)| {
            let reason = match (executable.contains(&probe), directive) {
                (false, _) if !probe.is_empty() => {
                    "probe outside the reviewed execution projection"
                }
                (_, "match" | "softmatch") => {
                    "match unsupported by bounded importer or outside reviewed matching scope"
                }
                _ => "directive unused by the current runtime projection",
            };
            Omission {
                probe,
                directive: directive.into(),
                count: source_lines.len(),
                reason: reason.into(),
                source_lines,
            }
        })
        .collect()
}

fn probe_lines(source: &str) -> impl Iterator<Item = (usize, String, &str)> {
    let mut probe = String::new();
    source
        .lines()
        .enumerate()
        .filter_map(move |(number, line)| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            if let Some(header) = line.strip_prefix("Probe ") {
                probe = header
                    .split_whitespace()
                    .take(2)
                    .collect::<Vec<_>>()
                    .join(" ");
            }
            Some((number + 1, probe.clone(), line))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::Options;
    use crate::report::Protocol;
    use crate::service_rules::{RuleSet, active};

    fn scripts() -> [nse::Script; 2] {
        nse::Kind::ALL.map(|kind| nse::Script::fixture(kind, kind.name()))
    }

    #[test]
    fn publication_preserves_legacy_cache_and_keeps_current_on_error() {
        let directory = tempfile::tempdir().unwrap();
        let pointer = directory.path().join(POINTER);
        let legacy_pointer = directory.path().join(LEGACY_POINTER);
        let legacy_generation = "nmap-catalog-Legacy0";
        let legacy = directory.path().join(legacy_generation);
        let unrelated = directory.path().join("nmap-catalog-v2-unrelatedFixture");
        fs::create_dir(&unrelated).unwrap();
        let cache = directory.path().join(PROJECTION);
        let services =
            "example 123/tcp 0.1\nexample 123/udp 0.1\nexample 123/sctp 0.1\nother 123/tcp 0.1\n";
        let probes = "Probe TCP NULL q||\nmatch fixture m|^Fixture|\nProbe TCP Outside q|unused|\nmatch unused m|^Unused|\n";
        let os = "MatchPoints\nFingerprint Fixture\nClass Vendor | FixtureOS | 1 | server\n";
        let scripts = scripts();
        let first = publish(&pointer, "fixture", services, probes, os, &scripts).unwrap();
        assert_eq!(
            (first.files_changed, first.files_total, first.imported),
            (5, 5, 1)
        );
        let unchanged = publish(&pointer, "fixture", services, probes, os, &scripts).unwrap();
        assert_eq!(unchanged.directory, first.directory);
        assert_eq!(unchanged.files_changed, 0);
        persist_rules(&first.directory.join(SERVICES), "corrupted").unwrap();
        let repaired = publish(&pointer, "fixture", services, probes, os, &scripts).unwrap();
        assert_eq!(repaired.files_changed, 1);
        assert_ne!(repaired.directory, first.directory);
        let first = repaired.directory;
        fs::rename(&first, &legacy).unwrap();
        fs::remove_file(&pointer).unwrap();
        fs::remove_file(legacy.join(LEASE)).unwrap();
        persist_rules(&legacy_pointer, legacy_generation).unwrap();
        let manifest = legacy.join(REPORT);
        let mut old_report: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&manifest).unwrap()).unwrap();
        let fields = old_report.as_object_mut().unwrap();
        fields.insert("generation".into(), legacy_generation.into());
        fields.remove("service_table_runtime_omissions");
        fields.remove("os_fingerprint_coverage");
        fields.remove("reviewed_script");
        fields.remove("reviewed_scripts");
        persist_rules(&manifest, &old_report.to_string()).unwrap();
        for kind in nse::Kind::ALL {
            fs::remove_file(legacy.join(kind.file_name())).unwrap();
        }
        assert_eq!(
            cached_directory(&cache).unwrap().as_deref(),
            Some(legacy.as_path())
        );
        assert!(
            read_coverage(&legacy)
                .unwrap()
                .os_fingerprint_coverage
                .is_none()
        );
        let upgraded = publish(&pointer, "fixture", services, probes, os, &scripts).unwrap();
        assert_eq!(upgraded.files_changed, 2);
        let upgraded = upgraded.directory;
        assert!(publish(&pointer, "invalid", services, probes, "broken", &scripts).is_err());
        assert_eq!(current(&pointer).unwrap(), upgraded);
        assert_eq!(current(&legacy_pointer).unwrap(), legacy);
        assert!(unrelated.is_dir());
        assert_eq!(
            cached_directory(&cache).unwrap().as_deref(),
            Some(upgraded.as_path())
        );
        assert_eq!(
            std::fs::read_to_string(upgraded.join(SERVICE_PROBES)).unwrap(),
            probes
        );
        let report = read_coverage(&upgraded).unwrap();
        assert_eq!(report.files[SERVICE_PROBES].records["Probe"], 2);
        assert_eq!(report.service_table_runtime_omissions[0].protocol, "sctp");
        assert_eq!(report.service_table_runtime_omissions[0].source_lines, [3]);
        assert_eq!(report.service_table_runtime_omissions[1].source_lines, [4]);
        assert_eq!(report.os_fingerprint_coverage.unwrap().ipv4_references, 1);
        assert_eq!(report.service_probe_runtime_omissions.len(), 2);
        assert_eq!(report.service_probe_runtime_omissions[0].source_lines, [3]);
        assert_eq!(report.passive_imported, 1);
        assert_eq!(
            report.reviewed_script.as_ref(),
            report.reviewed_scripts.first()
        );
        assert_eq!(report.reviewed_scripts.len(), scripts.len());
        for (reviewed, script) in report.reviewed_scripts.iter().zip(&scripts) {
            let kind = script.kind();
            assert_eq!(reviewed.file, kind.file_name());
            assert_eq!(reviewed.upstream_revision, nse::SOURCE_REVISION);
            assert_eq!(reviewed.sha256, sha256(script.source()));
            assert_eq!(reviewed.bytes, script.source().len());
            assert_eq!(
                fs::read_to_string(upgraded.join(kind.file_name())).unwrap(),
                script.source()
            );
            assert_eq!(
                nse::Script::load(kind, Some(&upgraded)).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        fs::remove_file(upgraded.join(nse::Kind::Headers.file_name())).unwrap();
        assert!(current(&pointer).is_err());
    }

    #[tokio::test]
    async fn scan_keeps_its_catalog_after_publish() {
        let directory = tempfile::tempdir().unwrap();
        let pointer = directory.path().join(POINTER);
        let cache = directory.path().join(PROJECTION);
        let scripts = scripts();
        let old = publish(
            &pointer,
            "old",
            "example 123/tcp 0.1\nexample 53/udp 0.1\n",
            "Probe TCP NULL q||\nmatch old m|^Fixture|\nProbe TCP Outside q|unused|\nmatch old m|^Archived|\n",
            "MatchPoints\nFingerprint Fixture\nClass Vendor | OldOS | 1 | server\n",
            &scripts,
        )
        .unwrap()
        .directory;
        let mut options = Options::parse(&["-O".into(), "-p".into(), "example".into()]).unwrap();
        options.pin_catalog(|| Some(cache.clone())).await.unwrap();
        let saved_os = cached_directory(&cache).unwrap().unwrap();
        let publish_next = || {
            publish(
                &pointer,
                "new",
                "replacement 123/tcp 0.1\nexample 456/tcp 0.1\nexample 53/udp 0.1\n",
                "Probe TCP NULL q||\nmatch new m|^Fixture|\n",
                "MatchPoints\nFingerprint Fixture\nClass Vendor | NewOS | 1 | server\n",
                &scripts,
            )
            .unwrap()
            .directory
        };
        let new = publish_next();
        assert_eq!(current(&pointer).unwrap(), new);
        assert_eq!(options.catalog_directory.as_deref(), Some(old.as_path()));
        options.resolve_ports().await.unwrap();
        options.prepare_inventory().await.unwrap();
        assert_eq!(options.tcp, [123]);
        assert!(
            options
                .os_catalog
                .as_ref()
                .unwrap()
                .reference("OldOS")
                .is_some()
        );
        let pinned = options.catalog_directory.as_ref();
        let rules = RuleSet::refresh(&cache, pinned, None, true).unwrap();
        assert_eq!(rules.identify_tcp(b"Fixture").unwrap().name, "old");
        assert_eq!(rules.catalog_source_path, Some(old.join(SERVICE_PROBES)));
        assert_eq!(
            ports::load(options.catalog_directory.as_deref())
                .unwrap()
                .service_name(123, Protocol::Tcp),
            Some("example")
        );
        drop(options);
        drop(saved_os);
        assert_eq!(publish_next(), new);
        assert!(old.is_dir());
        let fallback = active::Fallback {
            name: "Outside".into(),
            matcher: Default::default(),
        };
        assert_eq!(
            rules
                .identify_archived_response(&fallback, Protocol::Tcp, b"Archived fixture")
                .await
                .unwrap()
                .name,
            "old"
        );
        drop(rules);
        assert_eq!(publish_next(), new);
        assert!(!old.exists());
        assert!(new.is_dir());
    }
}
