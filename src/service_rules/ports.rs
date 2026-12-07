use super::{
    MAX_FILE_BYTES, SCAN_REFRESH_TIMEOUT, UPDATE_TIMEOUT, import::download, invalid, mark_attempt,
    persist_rules, read_source, refresh_data, refresh_lock,
};
use crate::options::Options;
use crate::report::Protocol;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

const SERVICES_URL: &str = "https://raw.githubusercontent.com/nmap/nmap/master/nmap-services";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Rank {
    Count(u16),
    Ratio(u64),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Selection {
    pub(crate) rank: Rank,
    pub(crate) tcp: bool,
    pub(crate) udp: bool,
    pub(crate) restricted: bool,
    pub(crate) excluded: (Vec<u16>, Vec<u16>),
}

impl Selection {
    pub(crate) fn resolve(
        self,
        allowed: (Vec<u16>, Vec<u16>),
        catalog_directory: Option<&Path>,
    ) -> io::Result<(Vec<u16>, Vec<u16>)> {
        with_catalog(catalog_directory, |catalog| {
            self.resolve_in(allowed, catalog)
        })
    }

    pub(crate) fn resolve_in(
        self,
        allowed: (Vec<u16>, Vec<u16>),
        catalog: &Catalog,
    ) -> io::Result<(Vec<u16>, Vec<u16>)> {
        let choose = |enabled, entries, allowed, excluded| {
            if enabled {
                choose(entries, self.rank, self.restricted, allowed, excluded)
            } else {
                Vec::new()
            }
        };
        let tcp = choose(
            self.tcp,
            catalog.tcp.as_slice(),
            allowed.0.as_slice(),
            self.excluded.0.as_slice(),
        );
        let udp = choose(
            self.udp,
            catalog.udp.as_slice(),
            allowed.1.as_slice(),
            self.excluded.1.as_slice(),
        );
        if tcp.is_empty() && udp.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no ports match the requested frequencies and protocols",
            ));
        }
        Ok((tcp, udp))
    }
}

pub(crate) fn with_catalog<T>(
    catalog_directory: Option<&Path>,
    select: impl FnOnce(&Catalog) -> io::Result<T>,
) -> io::Result<T> {
    select(&load(catalog_directory)?)
}

pub(crate) fn load(catalog_directory: Option<&Path>) -> io::Result<Catalog> {
    if let Some(directory) = catalog_directory {
        return parse(read_source(
            &directory.join("nmap-services"),
            MAX_FILE_BYTES,
            "Nmap services exceed 2 MiB",
        )?);
    }
    let path = cache()?;
    refresh_data(
        &path,
        || {
            parse(read_source(
                &path,
                MAX_FILE_BYTES,
                "Nmap services exceed 2 MiB",
            )?)
        },
        || fetch(&path, SCAN_REFRESH_TIMEOUT),
    )
    .map_err(|error| {
        io::Error::other(format!(
            "could not load Nmap services: {error}. Run port update."
        ))
    })
}

pub(super) fn update() -> io::Result<()> {
    let path = cache()?;
    let lock = refresh_lock(&path)?;
    mark_attempt(&lock)?;
    fetch(&path, UPDATE_TIMEOUT).map(|_| ())
}

fn cache() -> io::Result<PathBuf> {
    Options::service_match_cache()
        .map(|path| path.with_file_name("nmap-services"))
        .ok_or_else(|| io::Error::other("could not find the Nmap port frequency cache directory"))
}

fn fetch(path: &Path, timeout: Duration) -> io::Result<Catalog> {
    let source = download(SERVICES_URL, MAX_FILE_BYTES, timeout)?;
    let catalog = parse(source)?;
    persist_rules(path, &catalog.source)?;
    Ok(catalog)
}

#[derive(Default)]
pub(crate) struct Catalog {
    source: String,
    tcp: Vec<Service>,
    udp: Vec<Service>,
}

struct Service {
    ratio: f64,
    name_start: u32,
    name_len: u16,
    port: u16,
}

impl Catalog {
    pub(crate) fn service_name(&self, port: u16, protocol: Protocol) -> Option<&str> {
        let entries = match protocol {
            Protocol::Tcp => &self.tcp,
            Protocol::Udp => &self.udp,
        };
        let entry = &entries[entries
            .binary_search_by_key(&port, |entry| entry.port)
            .ok()?];
        let start = entry.name_start as usize;
        Some(&self.source[start..start + usize::from(entry.name_len)])
    }

    pub(crate) fn ports_in_range(
        &self,
        tcp: bool,
        udp: bool,
        first: u16,
        last: u16,
    ) -> (Vec<u16>, Vec<u16>) {
        let select = |entries: &[Service], enabled: bool| {
            if !enabled {
                return Vec::new();
            }
            let start = entries.partition_point(|entry| entry.port < first.max(1));
            let entries = &entries[start..];
            let end = entries.partition_point(|entry| entry.port <= last);
            entries[..end].iter().map(|entry| entry.port).collect()
        };
        (select(&self.tcp, tcp), select(&self.udp, udp))
    }

    pub(crate) fn matching_ports(
        &self,
        tcp: bool,
        udp: bool,
        matches: impl Fn(&str) -> bool,
    ) -> (Vec<u16>, Vec<u16>) {
        let select = |entries: &[Service], enabled| {
            let mut ports = Vec::new();
            if enabled {
                for entry in entries.iter().filter(|entry| entry.port != 0) {
                    let start = entry.name_start as usize;
                    let name = &self.source[start..start + usize::from(entry.name_len)];
                    if matches(name) {
                        ports.push(entry.port);
                    }
                }
            }
            ports
        };
        (select(&self.tcp, tcp), select(&self.udp, udp))
    }
}

fn parse(source: String) -> io::Result<Catalog> {
    let mut catalog = Catalog::default();
    let mut offset = 0;
    for raw in source.split_inclusive('\n') {
        let line = raw.trim_start();
        let name_start = offset + raw.len() - line.len();
        offset += raw.len();
        let mut fields = line
            .split('#')
            .next()
            .unwrap_or_default()
            .split_whitespace();
        let Some(name) = fields.next() else {
            continue;
        };
        let (port, protocol) = fields
            .next()
            .and_then(|value| value.split_once('/'))
            .ok_or_else(|| invalid("invalid Nmap service port"))?;
        let entries = match protocol {
            "tcp" => &mut catalog.tcp,
            "udp" => &mut catalog.udp,
            _ => continue,
        };
        let port = port
            .parse::<u16>()
            .map_err(|_| invalid("invalid Nmap service port"))?;
        let value = fields
            .next()
            .ok_or_else(|| invalid("missing Nmap port frequency"))?;
        let ratio = if let Some((numerator, denominator)) = value.split_once('/') {
            numerator
                .parse::<u32>()
                .ok()
                .zip(denominator.parse::<u32>().ok())
                .filter(|&(_, denominator)| denominator != 0)
                .map(|(numerator, denominator)| f64::from(numerator) / f64::from(denominator))
        } else {
            value.parse::<f64>().ok()
        };
        let ratio = ratio
            .filter(|ratio| (0.0..=1.0).contains(ratio))
            .ok_or_else(|| invalid("invalid Nmap port frequency"))?;
        entries.push(Service {
            ratio,
            name_start: u32::try_from(name_start)
                .map_err(|_| invalid("invalid Nmap service name offset"))?,
            name_len: u16::try_from(name.len())
                .map_err(|_| invalid("invalid Nmap service name length"))?,
            port,
        });
    }
    for entries in [&mut catalog.tcp, &mut catalog.udp] {
        if !entries.iter().any(|entry| entry.ratio > 0.0) {
            return Err(invalid(
                "Nmap service file has no positive port frequencies",
            ));
        }
        entries.sort_by_key(|entry| entry.port);
        entries.dedup_by_key(|entry| entry.port);
    }
    catalog.source = source;
    Ok(catalog)
}

pub(super) fn validate_snapshot(source: &str) -> io::Result<()> {
    parse(source.to_owned()).map(|_| ())
}

fn choose(
    entries: &[Service],
    rank: Rank,
    restricted: bool,
    allowed: &[u16],
    excluded: &[u16],
) -> Vec<u16> {
    let (limit, threshold) = match rank {
        Rank::Count(limit) => (usize::from(limit), 0.0),
        Rank::Ratio(ratio) => (usize::MAX, f64::from_bits(ratio)),
    };
    let mut eligible = entries
        .iter()
        .filter(|entry| entry.ratio >= threshold)
        .filter(|entry| {
            let port = &entry.port;
            (restricted && allowed.binary_search(port).is_ok()) || (!restricted && *port != 0)
        })
        .filter(|entry| excluded.binary_search(&entry.port).is_err())
        .collect::<Vec<_>>();
    if limit < eligible.len() {
        eligible.select_nth_unstable_by(limit, |left, right| {
            right
                .ratio
                .total_cmp(&left.ratio)
                .then_with(|| left.port.cmp(&right.port))
        });
        eligible.truncate(limit);
        eligible.sort_unstable_by_key(|entry| entry.port);
    }
    eligible.into_iter().map(|entry| entry.port).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranks_allowed_ports_after_exclusions_with_stable_ties() {
        let catalog =
            parse("ssh 22/tcp 0.20\nhttp 80/tcp 1/5\nhttps 443/tcp 0.3\ndns 53/udp 0.1\n".into())
                .unwrap();
        assert_eq!(
            choose(&catalog.tcp, Rank::Count(1), false, &[], &[443]),
            [22]
        );
        assert_eq!(
            choose(&catalog.tcp, Rank::Count(1), true, &[80, 443], &[443]),
            [80]
        );
        assert_eq!(
            choose(
                &catalog.tcp,
                Rank::Ratio(0.20_f64.to_bits()),
                false,
                &[],
                &[]
            ),
            [22, 80, 443]
        );
        assert_eq!(choose(&catalog.udp, Rank::Count(1), false, &[], &[]), [53]);
        assert!(parse("ssh 22/tcp NaN".into()).is_err());
    }

    #[test]
    fn service_names_share_the_ranked_catalog_and_protocol_membership() {
        let catalog = parse(
            "# test\n  domain 53/tcp 0.2 # tcp\r\n\tdomain 53/udp 0.5\nhttp-alt 8080/tcp 0.3\n\nunknown 54/udp 0.1".into(),
        )
        .unwrap();
        assert_eq!(catalog.service_name(8080, Protocol::Tcp), Some("http-alt"));
        assert_eq!(catalog.service_name(53, Protocol::Tcp), Some("domain"));
        assert_eq!(catalog.service_name(8080, Protocol::Udp), None);
        assert_eq!(catalog.service_name(54, Protocol::Udp), Some("unknown"));
        assert_eq!(
            catalog.matching_ports(true, true, |name| name == "domain"),
            (vec![53], vec![53])
        );
        assert_eq!(
            catalog.matching_ports(true, false, |name| name.starts_with("http")),
            (vec![8080], vec![])
        );
        assert_eq!(
            catalog.ports_in_range(true, true, 53, 54),
            (vec![53], vec![53, 54])
        );
    }
}
