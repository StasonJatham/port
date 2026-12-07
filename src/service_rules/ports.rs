use super::{
    MAX_FILE_BYTES, SCAN_REFRESH_TIMEOUT, UPDATE_TIMEOUT, import::download, invalid, mark_attempt,
    persist_rules, read_source, refresh_data, refresh_lock,
};
use crate::options::Options;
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
    pub(crate) fn resolve(self, allowed: (Vec<u16>, Vec<u16>)) -> io::Result<(Vec<u16>, Vec<u16>)> {
        let path = cache()?;
        let catalog = refresh_data(
            &path,
            || {
                parse(&read_source(
                    &path,
                    MAX_FILE_BYTES,
                    "Nmap port frequencies exceed 2 MiB",
                )?)
            },
            || fetch(&path, SCAN_REFRESH_TIMEOUT),
        )
        .map_err(|error| {
            io::Error::other(format!(
                "could not load Nmap port frequencies: {error}. Run port -update."
            ))
        })?;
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
    let catalog = parse(&source)?;
    persist_rules(path, &source)?;
    Ok(catalog)
}

#[derive(Default)]
struct Catalog {
    tcp: Vec<(u16, f64)>,
    udp: Vec<(u16, f64)>,
}

fn parse(source: &str) -> io::Result<Catalog> {
    let mut catalog = Catalog::default();
    for line in source.lines() {
        let mut fields = line
            .split('#')
            .next()
            .unwrap_or_default()
            .split_whitespace();
        if fields.next().is_none() {
            continue;
        }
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
        entries.push((port, ratio));
    }
    for entries in [&mut catalog.tcp, &mut catalog.udp] {
        if !entries.iter().any(|&(_, ratio)| ratio > 0.0) {
            return Err(invalid(
                "Nmap service file has no positive port frequencies",
            ));
        }
        entries.sort_by_key(|&(port, _)| port);
        entries.dedup_by_key(|&mut (port, _)| port);
        entries.sort_by(|left, right| right.1.total_cmp(&left.1));
    }
    Ok(catalog)
}

fn choose(
    entries: &[(u16, f64)],
    rank: Rank,
    restricted: bool,
    allowed: &[u16],
    excluded: &[u16],
) -> Vec<u16> {
    let (limit, threshold) = match rank {
        Rank::Count(limit) => (usize::from(limit), 0.0),
        Rank::Ratio(ratio) => (usize::MAX, f64::from_bits(ratio)),
    };
    let mut ports = entries
        .iter()
        .take_while(|&&(_, frequency)| frequency >= threshold)
        .map(|&(port, _)| port)
        .filter(|port| {
            (restricted && allowed.binary_search(port).is_ok()) || (!restricted && *port != 0)
        })
        .filter(|port| excluded.binary_search(port).is_err())
        .take(limit)
        .collect::<Vec<_>>();
    ports.sort_unstable();
    ports
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranks_allowed_ports_after_exclusions_with_stable_ties() {
        let catalog =
            parse("ssh 22/tcp 0.20\nhttp 80/tcp 1/5\nhttps 443/tcp 0.3\ndns 53/udp 0.1\n").unwrap();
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
        assert!(parse("ssh 22/tcp NaN").is_err());
    }
}
