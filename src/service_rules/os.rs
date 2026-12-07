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

mod fingerprint;

const DATABASE_URL: &str = "https://raw.githubusercontent.com/nmap/nmap/master/nmap-os-db";
const MAX_DATABASE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct OsCatalog {
    families: BTreeMap<String, NmapOsReference>,
    cpe_families: BTreeMap<String, Option<String>>,
}

impl OsCatalog {
    pub(crate) fn reference(&self, family: &str) -> Option<&NmapOsReference> {
        self.families.get(&family.trim().to_ascii_lowercase())
    }

    pub(crate) fn reference_for_cpe(&self, cpe: &str) -> Option<&NmapOsReference> {
        self.reference(
            self.cpe_families
                .get(cpe)
                .or_else(|| self.cpe_families.get(os_product(cpe)?))?
                .as_deref()?,
        )
    }
}

impl Options {
    pub fn match_os_fingerprint(input: &str) -> io::Result<impl serde::Serialize> {
        if input.len() > 64 * 1024 {
            return Err(invalid("OS subject fingerprint exceeds 64 KiB"));
        }
        let wrapped: String = input
            .lines()
            .filter_map(|line| line.trim().strip_prefix("OS:"))
            .collect();
        let subject =
            fingerprint::Subject::parse(if wrapped.is_empty() { input } else { &wrapped })?;
        if subject.ipv6 {
            return Ok(fingerprint::OsMatch::unknown(
                "IPv6 fingerprints require Nmap's separate IPv6 model",
            ));
        }
        let directory = super::catalog::snapshot_directory(&cache()?)?;
        with_database(directory.as_deref(), |source| subject.classify(source))
    }
}

pub(crate) fn load(catalog_directory: Option<&Path>) -> io::Result<OsCatalog> {
    with_database(catalog_directory, parse)
}

pub(super) fn validate_snapshot(source: &str) -> io::Result<()> {
    parse(source).map(|_| ())
}

fn with_database<T>(
    catalog_directory: Option<&Path>,
    parse: impl Fn(&str) -> io::Result<T>,
) -> io::Result<T> {
    if let Some(directory) = catalog_directory {
        return parse(&read_source(
            &directory.join("nmap-os-db"),
            MAX_DATABASE_BYTES,
            "Nmap OS database exceeds 8 MiB",
        )?);
    }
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
        || fetch(&path, SCAN_REFRESH_TIMEOUT, &parse),
    )
}

pub(crate) fn update() -> io::Result<()> {
    let path = cache()?;
    let lock = refresh_lock(&path)?;
    mark_attempt(&lock)?;
    fetch(&path, UPDATE_TIMEOUT, validate_snapshot)
}

fn cache() -> io::Result<PathBuf> {
    Options::service_match_cache()
        .map(|path| path.with_file_name("nmap-os-db"))
        .ok_or_else(|| io::Error::other("could not find the Nmap OS reference cache directory"))
}

fn fetch<T>(
    path: &Path,
    timeout: Duration,
    parse: impl FnOnce(&str) -> io::Result<T>,
) -> io::Result<T> {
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
    let mut cpe_families = BTreeMap::<&str, Option<&str>>::new();
    let mut current_family = None;
    for line in source.lines() {
        if let Some(fields) = line.strip_prefix("CPE ") {
            if let Some(family) = current_family
                && let Some(cpe) = fields.split_ascii_whitespace().next()
                && let Some(product) = os_product(cpe)
            {
                for key in [cpe, product] {
                    let entry = cpe_families.entry(key).or_insert(Some(family));
                    if entry.is_some_and(|known| !known.eq_ignore_ascii_case(family)) {
                        *entry = None;
                    }
                }
            }
            continue;
        }
        let Some(fields) = line.strip_prefix("Class ") else {
            current_family = None;
            continue;
        };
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
        current_family = Some(family);
        let (_, vendors, devices) = families
            .entry(family.to_ascii_lowercase())
            .or_insert_with(|| (family, BTreeSet::new(), BTreeSet::new()));
        vendors.insert(vendor);
        devices.insert(device_type);
    }
    if families.is_empty() {
        return Err(invalid("Nmap OS database has no reference classes"));
    }
    Ok(OsCatalog {
        families: families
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
        cpe_families: cpe_families
            .into_iter()
            .map(|(cpe, family)| (cpe.to_owned(), family.map(str::to_owned)))
            .collect(),
    })
}

fn os_product(cpe: &str) -> Option<&str> {
    let (vendor, rest) = cpe.strip_prefix("cpe:/o:")?.split_once(':')?;
    let product = rest.split(':').next()?;
    if vendor.is_empty() || product.is_empty() {
        return None;
    }
    Some(&cpe[..cpe.len() - rest.len() + product.len()])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publishes_exact_catalog_classes_without_comparing_missing_packet_fields() {
        let catalog = parse("MatchPoints\nFingerprint Fixture\nClass Vendor A | FixtureOS | 1 | server\nCPE cpe:/o:fixture:fixture_os:1\nClass Vendor B | FixtureOS | 2 | router\nCPE cpe:/o:fixture:fixture_os:2 auto\nCPE cpe:/h:fixture:hardware\nClass Vendor B | Fixtureos | 3 | router\nCPE cpe:/o:fixture:other_os:3\nFingerprint Other\nClass Vendor C | OtherOS | 4 | server\nCPE cpe:/o:fixture:fixture_os:4\n").unwrap();
        let reference = catalog.reference("fixtureos").unwrap();
        assert_eq!(reference.family, "FixtureOS");
        assert_eq!(reference.vendors, ["Vendor A", "Vendor B"]);
        assert_eq!(reference.device_types, ["router", "server"]);
        assert!(catalog.reference("FixtureOS 1").is_none());
        assert_eq!(
            catalog.reference_for_cpe("cpe:/o:fixture:fixture_os:2"),
            Some(reference)
        );
        assert_eq!(
            catalog.reference_for_cpe("cpe:/o:fixture:other_os:5"),
            Some(reference)
        );
        assert!(
            catalog
                .reference_for_cpe("cpe:/o:fixture:fixture_os")
                .is_none()
        );
        assert!(
            catalog
                .reference_for_cpe("cpe:/h:fixture:hardware")
                .is_none()
        );
    }
}
