use super::{
    SCAN_REFRESH_TIMEOUT, UPDATE_TIMEOUT, import::download, invalid, mark_attempt, persist_rules,
    read_source, refresh_data, refresh_lock,
};
use crate::options::Options;
use crate::report::NmapOsReference;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

const DATABASE_URL: &str = "https://raw.githubusercontent.com/nmap/nmap/master/nmap-os-db";
const MAX_DATABASE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct OsCatalog(BTreeMap<String, NmapOsReference>);

impl OsCatalog {
    pub(crate) fn reference(&self, family: &str) -> Option<&NmapOsReference> {
        self.0.get(&family.trim().to_ascii_lowercase())
    }
}

pub(crate) fn load() -> io::Result<OsCatalog> {
    let path = cache()?;
    refresh_data(
        &path,
        || {
            parse(&read_source(
                &path,
                MAX_DATABASE_BYTES,
                "Nmap OS database exceeds 8 MiB",
            )?)
        },
        || fetch(&path, SCAN_REFRESH_TIMEOUT),
    )
}

pub(crate) fn update() -> io::Result<()> {
    let path = cache()?;
    let lock = refresh_lock(&path)?;
    mark_attempt(&lock)?;
    fetch(&path, UPDATE_TIMEOUT).map(|_| ())
}

fn cache() -> io::Result<PathBuf> {
    Options::service_match_cache()
        .map(|path| path.with_file_name("nmap-os-db"))
        .ok_or_else(|| io::Error::other("could not find the Nmap OS reference cache directory"))
}

fn fetch(path: &Path, timeout: Duration) -> io::Result<OsCatalog> {
    let source = download(DATABASE_URL, MAX_DATABASE_BYTES, timeout)?;
    let catalog = parse(&source)?;
    persist_rules(path, &source)?;
    Ok(catalog)
}

fn parse(source: &str) -> io::Result<OsCatalog> {
    if !source.lines().any(|line| line.trim() == "MatchPoints") {
        return Err(invalid("Nmap OS database has no MatchPoints section"));
    }
    let mut families = BTreeMap::new();
    for fields in source
        .lines()
        .filter_map(|line| line.strip_prefix("Class "))
    {
        let mut fields = fields.split('|').map(str::trim);
        let (Some(vendor), Some(family), Some(_generation), Some(device_type), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(invalid("invalid Nmap OS class"));
        };
        if family.is_empty() || vendor.is_empty() || device_type.is_empty() {
            return Err(invalid("incomplete Nmap OS class"));
        }
        let (_, vendors, devices) = families
            .entry(family.to_ascii_lowercase())
            .or_insert_with(|| (family, BTreeSet::new(), BTreeSet::new()));
        vendors.insert(vendor);
        devices.insert(device_type);
    }
    if families.is_empty() {
        return Err(invalid("Nmap OS database has no reference classes"));
    }
    Ok(OsCatalog(
        families
            .into_iter()
            .map(|(key, (family, vendors, devices))| {
                (
                    key,
                    NmapOsReference {
                        family: family.into(),
                        vendors: vendors.into_iter().map(str::to_owned).collect(),
                        device_types: devices.into_iter().map(str::to_owned).collect(),
                    },
                )
            })
            .collect(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publishes_exact_catalog_classes_without_comparing_missing_packet_fields() {
        let catalog = parse("MatchPoints\nFingerprint Fixture\nClass Vendor A | FixtureOS | 1 | server\nClass Vendor B | FixtureOS | 2 | router\nClass Vendor B | Fixtureos | 3 | router\n").unwrap();
        let reference = catalog.reference("fixtureos").unwrap();
        assert_eq!(reference.family, "FixtureOS");
        assert_eq!(reference.vendors, ["Vendor A", "Vendor B"]);
        assert_eq!(reference.device_types, ["router", "server"]);
        assert!(catalog.reference("FixtureOS 1").is_none());
    }
}
