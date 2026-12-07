use super::{
    MAX_FILE_BYTES, MAX_PROBE_FILE_BYTES, SCAN_REFRESH_TIMEOUT, UPDATE_TIMEOUT, cache_directory,
    cache_recent, import, invalid, mark_attempt, nse, os, persist_rules, ports, read_source,
    refresh_data, refresh_lock,
};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

const REVISION_URL: &str = "https://api.github.com/repos/nmap/nmap/commits/master";
const RAW_BASE: &str = "https://raw.githubusercontent.com/nmap/nmap";
const POINTER: &str = "nmap-catalog.current";
const GENERATION_PREFIX: &str = "nmap-catalog-";
const REPORT: &str = "coverage.json";
const SERVICES: &str = "nmap-services";
const SERVICE_PROBES: &str = "nmap-service-probes";
const OS_DB: &str = "nmap-os-db";
const PROJECTION: &str = "service-matches";
const MAX_REPORT_BYTES: usize = 512 * 1024;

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

#[derive(Deserialize, PartialEq, Serialize)]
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

pub(crate) fn snapshot_directory(path: &Path) -> io::Result<Option<PathBuf>> {
    let directory = cache_directory(path);
    let pointer = directory.join(POINTER);
    let legacy_paths = [PROJECTION, SERVICES, OS_DB].map(|file| directory.join(file));
    if !pointer.exists() && legacy_paths.iter().any(|path| cache_recent(path)) {
        return Ok(None);
    }
    match refresh_data(
        &pointer,
        || current(&pointer),
        || download_snapshot(&pointer, SCAN_REFRESH_TIMEOUT),
    ) {
        Ok(snapshot) => Ok(Some(snapshot)),
        Err(_) if legacy_paths.iter().any(|path| path.is_file()) => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn update(path: &Path) -> io::Result<(usize, usize, PathBuf)> {
    let pointer = cache_directory(path).join(POINTER);
    let lock = refresh_lock(&pointer)?;
    mark_attempt(&lock)?;
    let snapshot = download_snapshot(&pointer, UPDATE_TIMEOUT)?;
    let coverage = read_coverage(&snapshot)?;
    Ok((
        coverage.passive_imported,
        coverage.passive_unsupported,
        snapshot.join(REPORT),
    ))
}

pub(super) fn report_path(path: &Path) -> io::Result<PathBuf> {
    let pointer = cache_directory(path).join(POINTER);
    Ok(current(&pointer)?.join(REPORT))
}

pub(super) fn cached_directory(path: &Path) -> io::Result<Option<PathBuf>> {
    let pointer = cache_directory(path).join(POINTER);
    match current(&pointer) {
        Ok(snapshot) => Ok(Some(snapshot)),
        Err(error) if error.kind() == io::ErrorKind::NotFound && !pointer.exists() => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn probe_source(path: &Path) -> Option<PathBuf> {
    let snapshot = path.parent()?;
    if !generation_name(snapshot.file_name()?.to_str()?) {
        return None;
    }
    let source = snapshot.join(SERVICE_PROBES);
    source.is_file().then_some(source)
}

fn current(pointer: &Path) -> io::Result<PathBuf> {
    let generation = read_source(pointer, 128, "invalid Nmap catalog pointer")?;
    let generation = generation.trim_end();
    if !generation_name(generation) {
        return Err(invalid("invalid Nmap catalog generation"));
    }
    let snapshot = cache_directory(pointer).join(generation);
    if ![REPORT, SERVICES, SERVICE_PROBES, OS_DB, PROJECTION]
        .iter()
        .all(|file| snapshot.join(file).is_file())
        || (!snapshot.join(nse::FILE_NAME).is_file()
            && read_coverage(&snapshot)?.reviewed_script.is_some())
    {
        return Err(invalid("incomplete Nmap catalog generation"));
    }
    Ok(snapshot)
}

fn generation_name(name: &str) -> bool {
    name.strip_prefix(GENERATION_PREFIX).is_some_and(|suffix| {
        !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
    })
}

fn read_coverage(snapshot: &Path) -> io::Result<Coverage> {
    let source = read_source(
        &snapshot.join(REPORT),
        MAX_REPORT_BYTES,
        "Nmap catalog report exceeds 512 KiB",
    )?;
    serde_json::from_str(&source).map_err(io::Error::other)
}

fn download_snapshot(pointer: &Path, timeout: Duration) -> io::Result<PathBuf> {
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
    let script = nse::Script::download(timeout)?;
    publish(
        pointer,
        revision.sha.as_str(),
        &services,
        &probes,
        &os,
        &script,
    )
}

fn publish(
    pointer: &Path,
    revision: &str,
    services: &str,
    probes: &str,
    os: &str,
    script: &nse::Script,
) -> io::Result<PathBuf> {
    ports::validate_snapshot(services)?;
    os::validate_snapshot(os)?;
    let (runtime, (passive_imported, passive_unsupported)) = import::compile(probes, false)?;
    let sources = [(SERVICES, services), (SERVICE_PROBES, probes), (OS_DB, os)];
    let files = sources
        .iter()
        .map(|&(file, source)| (file.to_owned(), file_coverage(file, source)))
        .collect::<BTreeMap<_, _>>();
    let reviewed_script = Some(ReviewedScriptCoverage {
        file: nse::FILE_NAME.into(),
        upstream_revision: nse::SOURCE_REVISION.into(),
        sha256: sha256(script.source()),
        bytes: script.source().len(),
    });
    let sources = sources
        .into_iter()
        .chain([(nse::FILE_NAME, script.source())]);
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
    if let Ok(previous) = current(pointer)
        && let Ok(old) = read_coverage(&previous)
        && previous.file_name().and_then(|name| name.to_str()) == Some(old.generation.as_str())
        && old.upstream_revision == revision
        && old.files == files
        && old.reviewed_script == reviewed_script
        && old.runtime_projection_sha256 == runtime_sha256
        && old.service_table_runtime_omissions == service_table_runtime_omissions
        && old.os_fingerprint_coverage == os_fingerprint_coverage
        && let Ok(existing) = read_source(
            &previous.join(PROJECTION),
            MAX_FILE_BYTES,
            "invalid cached service projection",
        )
        && existing == runtime.source
        && sources.clone().all(|(name, data)| {
            read_source(
                &previous.join(name),
                data.len(),
                "invalid cached catalog data",
            )
            .is_ok_and(|contents| contents == data)
        })
    {
        persist_rules(pointer, &old.generation)?;
        return Ok(previous);
    }

    let staging = tempfile::Builder::new()
        .prefix(GENERATION_PREFIX)
        .tempdir_in(cache_directory(pointer))?;
    let directory = staging.path();
    let generation = directory
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| invalid("invalid Nmap catalog staging path"))?;
    let report = Coverage {
        schema_version: 1,
        upstream_revision: revision.into(),
        generation: generation.into(),
        files,
        reviewed_script,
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
    for (name, source) in sources.chain([
        (PROJECTION, runtime.source.as_str()),
        (REPORT, serialized.as_str()),
    ]) {
        persist_rules(&directory.join(name), source)?;
    }
    persist_rules(pointer, generation)?;
    Ok(staging.keep())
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
    use crate::service_rules::RuleSet;

    #[test]
    fn invalid_snapshot_keeps_current_generation() {
        let directory = tempfile::tempdir().unwrap();
        let pointer = directory.path().join(POINTER);
        let services =
            "example 123/tcp 0.1\nexample 123/udp 0.1\nexample 123/sctp 0.1\nother 123/tcp 0.1\n";
        let probes = "Probe TCP NULL q||\nmatch fixture m|^Fixture|\nProbe TCP Outside q|unused|\nmatch unused m|^Unused|\n";
        let os = "MatchPoints\nFingerprint Fixture\nClass Vendor | FixtureOS | 1 | server\n";
        let script = nse::Script::fixture("fixture");
        let first = publish(&pointer, "fixture", services, probes, os, &script).unwrap();
        let unchanged = publish(&pointer, "fixture", services, probes, os, &script).unwrap();
        assert_eq!(first, unchanged);
        let manifest = first.join(REPORT);
        let mut old_report: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&manifest).unwrap()).unwrap();
        let fields = old_report.as_object_mut().unwrap();
        fields.remove("service_table_runtime_omissions");
        fields.remove("os_fingerprint_coverage");
        fields.remove("reviewed_script");
        persist_rules(&manifest, &old_report.to_string()).unwrap();
        std::fs::remove_file(first.join(nse::FILE_NAME)).unwrap();
        assert_eq!(current(&pointer).unwrap(), first);
        assert!(
            read_coverage(&first)
                .unwrap()
                .os_fingerprint_coverage
                .is_none()
        );
        let upgraded = publish(&pointer, "fixture", services, probes, os, &script).unwrap();
        assert_ne!(first, upgraded);
        assert!(publish(&pointer, "invalid", services, probes, "broken", &script).is_err());
        assert_eq!(current(&pointer).unwrap(), upgraded);
        assert_eq!(
            std::fs::read_to_string(upgraded.join(nse::FILE_NAME)).unwrap(),
            script.source()
        );
        assert_eq!(
            nse::Script::load(Some(&upgraded)).unwrap_err().kind(),
            io::ErrorKind::InvalidData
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
        let reviewed_script = report.reviewed_script.unwrap();
        assert_eq!(reviewed_script.file, nse::FILE_NAME);
        assert_eq!(reviewed_script.upstream_revision, nse::SOURCE_REVISION);
        assert_eq!(reviewed_script.sha256, sha256(script.source()));
        assert_eq!(reviewed_script.bytes, script.source().len());
        std::fs::remove_file(upgraded.join(nse::FILE_NAME)).unwrap();
        assert!(current(&pointer).is_err());
    }

    #[tokio::test]
    async fn scan_keeps_its_catalog_after_publish() {
        let directory = tempfile::tempdir().unwrap();
        let pointer = directory.path().join(POINTER);
        let cache = directory.path().join(PROJECTION);
        let script = nse::Script::fixture("fixture");
        let old = publish(
            &pointer,
            "old",
            "example 123/tcp 0.1\nexample 53/udp 0.1\n",
            "Probe TCP NULL q||\nmatch old m|^Fixture|\n",
            "MatchPoints\nFingerprint Fixture\nClass Vendor | OldOS | 1 | server\n",
            &script,
        )
        .unwrap();
        let mut options = Options::parse(&["-O".into(), "-p".into(), "example".into()]).unwrap();
        options.pin_catalog(|| Some(cache.clone())).await.unwrap();
        let new = publish(
            &pointer,
            "new",
            "replacement 123/tcp 0.1\nexample 456/tcp 0.1\nexample 53/udp 0.1\n",
            "Probe TCP NULL q||\nmatch new m|^Fixture|\n",
            "MatchPoints\nFingerprint Fixture\nClass Vendor | NewOS | 1 | server\n",
            &script,
        )
        .unwrap();
        assert_eq!(current(&pointer).unwrap(), new);
        assert_eq!(options.catalog_directory.as_ref(), Some(&old));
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
        let pinned = options.catalog_directory.as_deref();
        let rules = RuleSet::refresh(&cache, pinned, None, true).unwrap();
        assert_eq!(rules.identify_tcp(b"Fixture").unwrap().name, "old");
        assert_eq!(rules.catalog_source_path, Some(old.join(SERVICE_PROBES)));
        assert_eq!(
            ports::load(pinned)
                .unwrap()
                .service_name(123, Protocol::Tcp),
            Some("example")
        );
    }
}
