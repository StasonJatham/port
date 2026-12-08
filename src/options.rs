pub use crate::service_rules::catalog::CatalogUpdate;
use crate::service_rules::{
    HttpTransport, catalog,
    nse::{Kind, Script},
    os::{self, OsCatalog},
    ports::{self, Catalog, Rank, Selection},
};
use std::collections::BTreeSet;
use std::io;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const TCP_COMMON: &[u16] = &[
    21, 22, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 631, 993, 995, 1433, 1521,
    2049, 2375, 3000, 3306, 3389, 5432, 5672, 5900, 6379, 8000, 8080, 8443, 8888, 9200, 27017,
];
const UDP_COMMON: &[u16] = &[53, 67, 68, 69, 123, 137, 161, 500, 514, 1900, 4500, 5353];

pub(crate) const DEFAULT_VERSION_INTENSITY: u8 = 9;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Options {
    pub tcp: Vec<u16>,
    pub udp: Vec<u16>,
    pub ipv6: bool,
    pub version: bool,
    pub(crate) version_intensity: u8,
    pub(crate) all_service_ports: bool,
    http_ports: Vec<u16>,
    https_ports: Vec<u16>,
    pub os: bool,
    pub(crate) os_catalog: Option<Arc<OsCatalog>>,
    pub(crate) http_scripts: Vec<Arc<Script>>,
    run_http_title: bool,
    run_http_headers: bool,
    pub traceroute: bool,
    pub open_only: bool,
    pub tcp_timeout: Duration,
    pub udp_timeout: Duration,
    pub host_timeout: Option<Duration>,
    pub scan_delay: Duration,
    pub max_retries: u8,
    pub max_rate: Option<NonZeroU32>,
    pub(crate) service_rules: Option<std::sync::Arc<crate::service_rules::RuleSet>>,
    pub(crate) catalog_directory: Option<catalog::Snapshot>,
    ranked_ports: Option<Selection>,
    named_ports: Option<NamedSelection>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct NamedSelection {
    include: Option<String>,
    exclude: Option<String>,
    tcp: bool,
    udp: bool,
}

impl Options {
    pub fn parse(flags: &[String]) -> Result<Self, String> {
        let mut tcp = false;
        let mut udp = false;
        let mut ipv6 = false;
        let mut version = false;
        let mut version_intensity = DEFAULT_VERSION_INTENSITY;
        let mut all_service_ports = false;
        let mut http_ports = None;
        let mut https_ports = None;
        let mut os = false;
        let mut run_http_title = false;
        let mut run_http_headers = false;
        let mut details_and_diagnostics = false;
        let mut traceroute = false;
        let mut open_only = false;
        let mut ports = None;
        let mut fast = false;
        let mut rank = None;
        let mut exclude = None;
        let mut tcp_timeout = None;
        let mut udp_timeout = None;
        let mut host_timeout = None;
        let mut scan_delay = None;
        let mut max_retries = None;
        let mut max_rate = None;
        let mut args = flags.iter().map(String::as_str);
        while let Some(flag) = args.next() {
            if let Some(attached) = flag.strip_prefix("-p").filter(|val| !val.is_empty()) {
                set_once(&mut ports, attached, "-p")?;
                continue;
            }
            let (name, value) = match flag.split_once('=') {
                Some((name, value)) if takes_value(name) => (name, Some(value)),
                _ => (flag, None),
            };
            let mut required = || {
                value
                    .or_else(|| args.next())
                    .ok_or_else(|| format!("{name} needs a value"))
            };
            match name {
                "-sT" => tcp = true,
                "-sU" => udp = true,
                "-6" => ipv6 = true,
                "-sV" => version = true,
                "--version-light" => version_intensity = 2,
                "--version-all" => version_intensity = 9,
                "--reason" => {}
                "--version-intensity" => {
                    version_intensity = number::<u8>(required()?, name)?;
                    if version_intensity > 9 {
                        return Err("version intensity must be between 0 and 9".into());
                    }
                }
                "--allports" => all_service_ports = true,
                "--http-ports" => {
                    set_once(&mut http_ports, select(required()?, true, false)?.0, name)?
                }
                "--https-ports" => {
                    set_once(&mut https_ports, select(required()?, true, false)?.0, name)?
                }
                "-n" | "-Pn" | "-r" => {}
                "--open" => open_only = true,
                "--details" => version = true,
                "-O" => {
                    os = true;
                    version = true;
                }
                "--traceroute" => traceroute = true,
                "-A" => {
                    version = true;
                    os = true;
                    traceroute = true;
                    details_and_diagnostics = true;
                }
                "-p" => set_once(&mut ports, required()?, name)?,
                "-F" => fast = true,
                "--top-ports" => {
                    let count = number::<u16>(required()?, name)?;
                    if count == 0 {
                        return Err("--top-ports needs a count between 1 and 65535".into());
                    }
                    set_once(&mut rank, Rank::Count(count), "--top-ports / --port-ratio")?;
                }
                "--port-ratio" => {
                    let ratio = required()?
                        .parse::<f64>()
                        .ok()
                        .filter(|&value| value > 0.0 && value < 1.0)
                        .ok_or("--port-ratio needs a ratio above 0 and below 1")?;
                    set_once(
                        &mut rank,
                        Rank::Ratio(ratio.to_bits()),
                        "--top-ports / --port-ratio",
                    )?;
                }
                "--exclude-ports" => set_once(&mut exclude, required()?, name)?,
                "--tcp-timeout" => set_once(&mut tcp_timeout, duration(required()?, name)?, name)?,
                "--udp-timeout" => set_once(&mut udp_timeout, duration(required()?, name)?, name)?,
                "--host-timeout" => {
                    set_once(&mut host_timeout, nmap_duration(required()?, name)?, name)?
                }
                "--scan-delay" => {
                    set_once(&mut scan_delay, nmap_duration(required()?, name)?, name)?
                }
                "--max-retries" => set_once(&mut max_retries, number(required()?, name)?, name)?,
                "--max-rate" => set_once(&mut max_rate, number(required()?, name)?, name)?,
                "-sC" => run_http_title = true,
                "--script" => match required()? {
                    "http-title" => run_http_title = true,
                    "http-headers" => run_http_headers = true,
                    _ => {
                        return Err(
                            "the supported NSE scripts are http-title and http-headers".into()
                        );
                    }
                },
                _ => return Err(format!("unknown scan option {flag:?}")),
            }
        }
        if !udp {
            tcp = true;
        }
        run_http_title |= tcp && details_and_diagnostics;
        if run_http_title || run_http_headers {
            if !tcp {
                let kind = if run_http_title {
                    Kind::Title
                } else {
                    Kind::Headers
                };
                return Err(format!("{} requires a TCP scan", kind.name()));
            }
            version = true;
        }
        let http_ports = http_ports.unwrap_or_default();
        let https_ports = https_ports.unwrap_or_default();
        if !http_ports.is_empty() || !https_ports.is_empty() {
            if !tcp {
                return Err("HTTP service probes require a TCP scan".into());
            }
            if http_ports
                .iter()
                .any(|port| https_ports.binary_search(port).is_ok())
            {
                return Err(
                    "each port can be assigned to either --http-ports or --https-ports".into(),
                );
            }
            version = true;
        }
        if fast && ports.is_some() {
            return Err(
                "-F cannot be combined with -p. Use --top-ports to rank an explicit range.".into(),
            );
        }
        let rank = rank.or(fast.then_some(Rank::Count(100)));
        let restricted = ports.is_some();
        let named_ports = [ports, exclude]
            .into_iter()
            .flatten()
            .any(uses_service_catalog)
            .then(|| NamedSelection {
                include: ports.map(str::to_owned),
                exclude: exclude.map(str::to_owned),
                tcp,
                udp,
            });
        let select = |value| {
            let source = if named_ports.is_some() {
                ServiceNames::Preview
            } else {
                ServiceNames::BuiltIn
            };
            select_ports(value, tcp, udp, source)
        };
        let excluded = exclude.map(select).transpose()?.unwrap_or_default();

        let mut selected = if let Some(ports) = ports {
            select(ports)?
        } else if rank.is_none() {
            default_ports(tcp, udp)
        } else {
            (Vec::new(), Vec::new())
        };
        let ranked_ports = if let Some(rank) = rank {
            Some(Selection {
                rank,
                tcp,
                udp,
                restricted,
                excluded,
            })
        } else {
            exclude_ports(&mut selected, &excluded);
            if named_ports.is_none() && selected.0.is_empty() && selected.1.is_empty() {
                return Err("no ports selected for the requested protocols".into());
            }
            None
        };

        Ok(Self {
            tcp: selected.0,
            udp: selected.1,
            ipv6,
            version,
            version_intensity,
            all_service_ports,
            http_ports,
            https_ports,
            os,
            os_catalog: None,
            http_scripts: Vec::new(),
            run_http_title,
            run_http_headers,
            traceroute,
            open_only,
            tcp_timeout: tcp_timeout.unwrap_or(Duration::from_millis(500)),
            udp_timeout: udp_timeout.unwrap_or(Duration::from_millis(300)),
            host_timeout: host_timeout.filter(|timeout| !timeout.is_zero()),
            scan_delay: scan_delay.unwrap_or_default(),
            max_retries: max_retries.unwrap_or_default(),
            max_rate,
            service_rules: None,
            catalog_directory: None,
            ranked_ports,
            named_ports,
        })
    }

    pub(crate) async fn pin_catalog(
        &mut self,
        cache: impl FnOnce() -> Option<PathBuf>,
    ) -> io::Result<()> {
        if (self.version || self.os || self.named_ports.is_some() || self.ranked_ports.is_some())
            && let Some(cache) = cache()
        {
            self.catalog_directory =
                tokio::task::spawn_blocking(move || catalog::snapshot_directory(&cache))
                    .await
                    .map_err(io::Error::other)??;
        }
        Ok(())
    }

    pub(crate) async fn resolve_ports(&mut self) -> io::Result<()> {
        let ranked = self.ranked_ports.take();
        let directory = self.catalog_directory.clone();
        if let Some(named) = self.named_ports.take() {
            (self.tcp, self.udp) =
                tokio::task::spawn_blocking(move || named.resolve(ranked, directory.as_deref()))
                    .await
                    .map_err(io::Error::other)??;
        } else if let Some(selection) = ranked {
            let allowed = (std::mem::take(&mut self.tcp), std::mem::take(&mut self.udp));
            (self.tcp, self.udp) = tokio::task::spawn_blocking(move || {
                selection.resolve(allowed, directory.as_deref())
            })
            .await
            .map_err(io::Error::other)??;
        }
        self.http_ports
            .retain(|port| self.tcp.binary_search(port).is_ok());
        self.https_ports
            .retain(|port| self.tcp.binary_search(port).is_ok());
        Ok(())
    }

    pub(crate) fn explicit_http(&self, port: u16) -> Option<HttpTransport> {
        if self.http_ports.binary_search(&port).is_ok() {
            Some(HttpTransport::Plain)
        } else if self.https_ports.binary_search(&port).is_ok() {
            Some(HttpTransport::Tls)
        } else {
            None
        }
    }

    pub(crate) async fn prepare_inventory(&mut self) -> io::Result<()> {
        let os = self.os;
        let scripts = [
            (Kind::Title, self.run_http_title),
            (Kind::Headers, self.run_http_headers),
        ];
        let has_tcp = !self.tcp.is_empty();
        if !os && (!has_tcp || !scripts.iter().any(|&(_, enabled)| enabled)) {
            return Ok(());
        }
        let directory = self.catalog_directory.clone();
        (self.os_catalog, self.http_scripts) = tokio::task::spawn_blocking(move || {
            let catalog = os
                .then(|| os::load(directory.as_deref()))
                .transpose()
                .ok()
                .flatten()
                .map(Arc::new);
            let scripts = scripts
                .into_iter()
                .filter(|&(_, enabled)| has_tcp && enabled)
                .map(|(kind, _)| Script::load(kind, directory.as_deref()).map(Arc::new))
                .collect::<io::Result<_>>()?;
            Ok::<_, io::Error>((catalog, scripts))
        })
        .await
        .map_err(io::Error::other)??;
        Ok(())
    }

    pub fn update_inventory() -> io::Result<()> {
        os::update()?;
        Script::update()
    }
}

impl NamedSelection {
    fn resolve(
        self,
        ranked: Option<Selection>,
        catalog_directory: Option<&Path>,
    ) -> io::Result<(Vec<u16>, Vec<u16>)> {
        ports::with_catalog(catalog_directory, |catalog| {
            let select = |value| {
                select_ports(value, self.tcp, self.udp, ServiceNames::Upstream(catalog))
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
            };
            let excluded = self
                .exclude
                .as_deref()
                .map(select)
                .transpose()?
                .unwrap_or_default();
            let mut selected = match self.include.as_deref() {
                Some(ports) => select(ports)?,
                None if ranked.is_some() => (Vec::new(), Vec::new()),
                None => default_ports(self.tcp, self.udp),
            };
            if let Some(mut selection) = ranked {
                selection.excluded = excluded;
                return selection.resolve_in(selected, catalog);
            }
            exclude_ports(&mut selected, &excluded);
            if selected.0.is_empty() && selected.1.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "no ports selected for the requested protocols",
                ));
            }
            Ok(selected)
        })
    }
}

fn uses_service_catalog(value: &str) -> bool {
    value.split(',').any(|token| {
        let term = token.split_once(':').map_or(token, |(_, term)| term).trim();
        term.contains(['[', '*', '?'])
            || term.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
    })
}

fn default_ports(tcp: bool, udp: bool) -> (Vec<u16>, Vec<u16>) {
    (
        if tcp { TCP_COMMON.to_vec() } else { Vec::new() },
        if udp { UDP_COMMON.to_vec() } else { Vec::new() },
    )
}

fn exclude_ports(ports: &mut (Vec<u16>, Vec<u16>), excluded: &(Vec<u16>, Vec<u16>)) {
    ports
        .0
        .retain(|port| excluded.0.binary_search(port).is_err());
    ports
        .1
        .retain(|port| excluded.1.binary_search(port).is_err());
}

pub fn takes_value(flag: &str) -> bool {
    matches!(
        flag,
        "-p" | "--exclude-ports"
            | "--script"
            | "--tcp-timeout"
            | "--udp-timeout"
            | "--host-timeout"
            | "--scan-delay"
            | "--max-retries"
            | "--max-rate"
            | "--version-intensity"
            | "--top-ports"
            | "--port-ratio"
            | "--http-ports"
            | "--https-ports"
    )
}

fn set_once<T>(slot: &mut Option<T>, value: T, flag: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("{flag} can only be specified once"));
    }
    *slot = Some(value);
    Ok(())
}

fn number<T: std::str::FromStr>(input: &str, flag: &str) -> Result<T, String> {
    if input.bytes().all(|byte| byte.is_ascii_digit())
        && let Ok(value) = input.parse()
    {
        return Ok(value);
    }
    Err(format!("invalid value for {flag}: {input:?}"))
}

fn duration(input: &str, flag: &str) -> Result<Duration, String> {
    let (value, units) = if let Some(value) = input.strip_suffix("ms") {
        (value, 1)
    } else if let Some(value) = input.strip_suffix('s') {
        (value, 1_000)
    } else if let Some(value) = input.strip_suffix('m') {
        (value, 60_000)
    } else {
        (input, 1)
    };
    let millis = number::<u32>(value, flag)?
        .checked_mul(units)
        .filter(|&value| value != 0)
        .ok_or_else(|| {
            format!("{flag} requires a positive duration representable in milliseconds")
        })?;
    Ok(Duration::from_millis(millis.into()))
}

fn nmap_duration(input: &str, flag: &str) -> Result<Duration, String> {
    let input = input.to_ascii_lowercase();
    let (value, units) = if let Some(value) = input.strip_suffix("ms") {
        (value, 1.0)
    } else if let Some(value) = input.strip_suffix('s') {
        (value, 1_000.0)
    } else if let Some(value) = input.strip_suffix('m') {
        (value, 60_000.0)
    } else if let Some(value) = input.strip_suffix('h') {
        (value, 3_600_000.0)
    } else {
        (input.as_str(), 1_000.0)
    };
    let millis = value
        .parse::<f64>()
        .ok()
        .map(|amount| amount * units)
        .filter(|&amount| (0.0..=f64::from(i32::MAX)).contains(&amount))
        .ok_or_else(|| format!("invalid duration for {flag}: {input:?}"))?;
    Ok(Duration::from_millis(millis as u64))
}

pub(crate) fn select(value: &str, tcp: bool, udp: bool) -> Result<(Vec<u16>, Vec<u16>), String> {
    select_ports(value, tcp, udp, ServiceNames::BuiltIn)
}

enum ServiceNames<'a> {
    BuiltIn,
    Preview,
    Upstream(&'a Catalog),
}

fn select_ports(
    value: &str,
    tcp: bool,
    udp: bool,
    source: ServiceNames<'_>,
) -> Result<(Vec<u16>, Vec<u16>), String> {
    let mut tcp_ports = Vec::new();
    let mut udp_ports = Vec::new();
    let mut tcp_names = [false; NAMED_PORTS.len()];
    let mut udp_names = [false; NAMED_PORTS.len()];
    let mut matched_tcp = Vec::new();
    let mut matched_udp = Vec::new();
    let mut masks = BTreeSet::new();
    let (mut use_tcp, mut use_udp) = (tcp, udp);
    for token in value.split(',').map(str::trim) {
        let term = if let Some((qualifier, term)) = token.split_once(':') {
            (use_tcp, use_udp) = match qualifier.trim() {
                "T" if tcp => (true, false),
                "U" if udp => (false, true),
                "T" | "U" => {
                    return Err(format!("port qualifier {qualifier}: needs its scan type"));
                }
                _ => return Err(format!("unsupported port qualifier {qualifier:?}")),
            };
            term.trim()
        } else {
            token
        };
        let named_range = term
            .strip_prefix('[')
            .map(|range| {
                let range = range
                    .strip_suffix(']')
                    .ok_or_else(|| format!("unclosed named port range {term:?}"))?;
                port_range(range)
            })
            .transpose()?;
        let wildcard = term.contains(['*', '?']);
        if named_range.is_some()
            || wildcard
            || term.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        {
            let matches_name = |name: &str| {
                if wildcard {
                    wildcard_matches(term, name)
                } else {
                    term.eq_ignore_ascii_case(name)
                }
            };
            if let ServiceNames::Upstream(catalog) = source {
                if !masks.insert((use_tcp, use_udp, term)) {
                    continue;
                }
                let (tcp, udp) = match named_range {
                    Some((first, last)) => catalog.ports_in_range(use_tcp, use_udp, first, last),
                    None => catalog.matching_ports(use_tcp, use_udp, matches_name),
                };
                if !tcp.is_empty() || !udp.is_empty() || named_range.is_some() {
                    record_named_ports(&mut matched_tcp, tcp);
                    record_named_ports(&mut matched_udp, udp);
                    continue;
                }
                if wildcard {
                    return Err(format!(
                        "unknown named port {term:?} for the selected protocols"
                    ));
                }
            }
            let mut matched = false;
            for (index, &(names, port, transport)) in NAMED_PORTS.iter().enumerate() {
                let tcp =
                    use_tcp && matches!(transport, NamedTransport::Tcp | NamedTransport::Both);
                let udp =
                    use_udp && matches!(transport, NamedTransport::Udp | NamedTransport::Both);
                if (tcp || udp)
                    && match named_range {
                        Some((first, last)) => (first..=last).contains(&port),
                        None => names.iter().any(|name| matches_name(name)),
                    }
                {
                    tcp_names[index] |= tcp;
                    udp_names[index] |= udp;
                    matched = true;
                }
            }
            if !matched && !matches!(source, ServiceNames::Preview) {
                if named_range.is_some() {
                    return Err(format!(
                        "no named ports in range {term:?} for the selected protocols"
                    ));
                }
                return Err(format!(
                    "unknown named port {term:?} for the selected protocols"
                ));
            }
            continue;
        }
        let (first, last) = port_range(term)?;
        if use_tcp {
            tcp_ports.push((first, last));
        }
        if use_udp {
            udp_ports.push((first, last));
        }
    }
    for (index, &(_, port, _)) in NAMED_PORTS.iter().enumerate() {
        tcp_ports.extend(tcp_names[index].then_some((port, port)));
        udp_ports.extend(udp_names[index].then_some((port, port)));
    }
    for (ranges, matches) in [(&mut tcp_ports, matched_tcp), (&mut udp_ports, matched_udp)] {
        ranges.extend(
            matches
                .into_iter()
                .enumerate()
                .filter_map(|(port, matched)| matched.then_some((port as u16, port as u16))),
        );
    }
    Ok((expand(tcp_ports), expand(udp_ports)))
}

fn record_named_ports(matched: &mut Vec<bool>, ports: Vec<u16>) {
    if let Some(&last) = ports.last() {
        let required = usize::from(last) + 1;
        if matched.len() < required {
            matched.resize(required, false);
        }
        for port in ports {
            matched[usize::from(port)] = true;
        }
    }
}

#[derive(Clone, Copy)]
enum NamedTransport {
    Tcp,
    Udp,
    Both,
}

const NAMED_PORTS: &[(&[&str], u16, NamedTransport)] = {
    use NamedTransport::{Both, Tcp, Udp};
    &[
        (&["ftp-data"], 20, Tcp),
        (&["ftp"], 21, Tcp),
        (&["ssh"], 22, Tcp),
        (&["telnet"], 23, Tcp),
        (&["smtp"], 25, Tcp),
        (&["domain", "dns"], 53, Both),
        (&["bootps", "dhcp"], 67, Udp),
        (&["bootpc"], 68, Udp),
        (&["tftp"], 69, Udp),
        (&["http"], 80, Tcp),
        (&["kerberos"], 88, Both),
        (&["pop3"], 110, Tcp),
        (&["sunrpc", "rpcbind"], 111, Both),
        (&["ntp"], 123, Udp),
        (&["msrpc"], 135, Tcp),
        (&["netbios-ns"], 137, Both),
        (&["netbios-ssn"], 139, Tcp),
        (&["imap"], 143, Tcp),
        (&["snmp"], 161, Udp),
        (&["snmptrap"], 162, Udp),
        (&["ldap"], 389, Both),
        (&["https"], 443, Both),
        (&["microsoft-ds", "smb"], 445, Tcp),
        (&["smtps", "submissions"], 465, Tcp),
        (&["isakmp", "ike"], 500, Udp),
        (&["syslog"], 514, Udp),
        (&["submission"], 587, Tcp),
        (&["ldaps"], 636, Tcp),
        (&["ipp"], 631, Tcp),
        (&["rsync"], 873, Tcp),
        (&["imaps"], 993, Tcp),
        (&["pop3s"], 995, Tcp),
        (&["ms-sql-s", "mssql"], 1433, Tcp),
        (&["oracle"], 1521, Tcp),
        (&["ssdp"], 1900, Udp),
        (&["nfs"], 2049, Both),
        (&["docker"], 2375, Tcp),
        (&["mysql"], 3306, Tcp),
        (&["rdp", "ms-wbt-server"], 3389, Both),
        (&["ipsec-nat-t"], 4500, Udp),
        (&["sip"], 5060, Both),
        (&["mdns"], 5353, Udp),
        (&["postgresql"], 5432, Tcp),
        (&["amqp"], 5672, Tcp),
        (&["coap"], 5683, Both),
        (&["vnc"], 5900, Tcp),
        (&["redis"], 6379, Tcp),
        (&["http-alt"], 8080, Tcp),
        (&["https-alt"], 8443, Tcp),
        (&["mongodb"], 27017, Tcp),
    ]
};

fn wildcard_matches(pattern: &str, name: &str) -> bool {
    let mut parts = pattern.as_bytes().split(|&byte| byte == b'*');
    let first = parts.next().unwrap_or_default();
    let Some((prefix, remaining)) = name.as_bytes().split_at_checked(first.len()) else {
        return false;
    };
    if !wildcard_part_matches(first, prefix) {
        return false;
    }
    let Some(last) = parts.next_back() else {
        return remaining.is_empty();
    };
    let Some(middle_len) = remaining.len().checked_sub(last.len()) else {
        return false;
    };
    let (mut middle, suffix) = remaining.split_at(middle_len);
    if !wildcard_part_matches(last, suffix) {
        return false;
    }
    for part in parts.filter(|part| !part.is_empty()) {
        let Some(start) = middle
            .windows(part.len())
            .position(|candidate| wildcard_part_matches(part, candidate))
        else {
            return false;
        };
        middle = &middle[start + part.len()..];
    }
    true
}

fn wildcard_part_matches(pattern: &[u8], name: &[u8]) -> bool {
    pattern
        .iter()
        .zip(name)
        .all(|(pattern, name)| *pattern == b'?' || pattern.eq_ignore_ascii_case(name))
}

fn expand(mut ranges: Vec<(u16, u16)>) -> Vec<u16> {
    ranges.sort_unstable();
    let mut ports = Vec::new();
    let mut next = 1;
    for (first, last) in ranges {
        ports.extend((u32::from(first).max(next)..=u32::from(last)).map(|port| port as u16));
        next = next.max(u32::from(last) + 1);
    }
    ports
}

fn port(token: &str) -> Result<u16, String> {
    token
        .parse::<u16>()
        .ok()
        .filter(|&p| p > 0 && token.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| format!("invalid numeric port {token:?}"))
}

fn port_range(term: &str) -> Result<(u16, u16), String> {
    let (first, last) = if let Some((first, last)) = term.split_once('-') {
        (
            if first.is_empty() { 1 } else { port(first)? },
            if last.is_empty() {
                u16::MAX
            } else {
                port(last)?
            },
        )
    } else {
        let port = port(term)?;
        (port, port)
    };
    if first > last {
        return Err(format!("reversed port range {term:?}"));
    }
    Ok((first, last))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_lists_normalize_and_keep_protocol_qualifiers() {
        let flags = [
            "-p",
            "T:81,80-81,U:53,123",
            "-sU",
            "-sT",
            "--exclude-ports",
            "U:123",
        ];
        let options = Options::parse(&flags.map(str::to_owned)).unwrap();
        assert_eq!((options.tcp, options.udp), (vec![80, 81], vec![53]));
    }

    #[test]
    fn service_wildcards_normalize_aliases_and_transport_selections() {
        let flags = [
            "-sT",
            "-sU",
            "-pT:HTTP*,http-alt,U:D?S,*tps",
            "--exclude-ports=T:*s-a?t",
        ];
        let wildcard = Options::parse(&flags.map(str::to_owned)).unwrap();
        let numeric = Options::parse(&[
            "-sT".into(),
            "-sU".into(),
            "-pT:80,443,8080,U:53,67,443".into(),
        ])
        .unwrap();
        assert_eq!((wildcard.tcp, wildcard.udp), (numeric.tcp, numeric.udp));
        assert_eq!(
            select("T:h*p**-a?t,U:?ns", true, true).unwrap(),
            (vec![8080, 8443], vec![53])
        );
        assert!(select("U:ssh*", true, true).is_err());
        assert!(select("http??", true, false).is_err());
    }

    #[test]
    fn named_service_ranges_follow_protocols_and_normalize_like_numbers() {
        let flags = [
            "-sT",
            "-sU",
            "-pT:[-25],22,U:[53-88],53",
            "--exclude-ports=T:[21-23]",
        ];
        let bracketed = Options::parse(&flags.map(str::to_owned)).unwrap();
        let numeric =
            Options::parse(&["-sT".into(), "-sU".into(), "-pT:20,25,U:53,67-69,88".into()])
                .unwrap();
        assert_eq!((bracketed.tcp, bracketed.udp), (numeric.tcp, numeric.udp));
        assert_eq!(
            select("T:[8080-],U:[443]", true, true).unwrap(),
            (vec![8080, 8443, 27017], vec![443])
        );
        assert_eq!(select("[-]", true, true), select("*", true, true));
        assert_eq!(select("[80-81]", true, false).unwrap().0, [80]);
        assert_eq!(select("80-81", true, false).unwrap().0, [80, 81]);
        for invalid in ["[88-53]", "[-1024", "[http]", "[0-80]", "U:[20-25]"] {
            assert!(select(invalid, true, true).is_err(), "{invalid}");
        }
    }

    #[test]
    fn full_range_includes_every_nonzero_port() {
        assert_eq!(Options::parse(&["-p-".into()]).unwrap().tcp.len(), 65535);
    }

    #[test]
    fn named_ports_and_inventory_flags_preserve_protocol_selection() {
        let flags = [
            "-sT",
            "-sU",
            "-pHTTP,domain,http-alt,sip,rsync,U:ntp,coap",
            "--exclude-ports=T:domain",
            "-A",
        ];
        let options = Options::parse(&flags.map(str::to_owned)).unwrap();
        assert_eq!(options.tcp, [80, 873, 5060, 8080]);
        assert_eq!(options.udp, [53, 123, 5060, 5683]);
        assert!(options.version && options.os && options.traceroute);
    }

    #[test]
    fn nse_flags_select_only_reviewed_inventory_scripts() {
        let defaults = Options::parse(&["-sC".into()]).unwrap();
        assert!(defaults.run_http_title && defaults.version);
        assert!(!defaults.run_http_headers);
        let explicit = Options::parse(&["--script=http-title".into()]).unwrap();
        assert_eq!(defaults, explicit);
        let flags = ["--script", "http-headers"].map(String::from);
        let headers = Options::parse(&flags).unwrap();
        assert!(headers.run_http_headers && headers.version);
        assert!(!headers.run_http_title);
        let both = Options::parse(&["-sC", "--script=http-headers"].map(String::from)).unwrap();
        assert!(both.run_http_title && both.run_http_headers);
        assert_eq!(
            Options::parse(&["-sU", "--script=http-headers"].map(String::from)).unwrap_err(),
            "http-headers requires a TCP scan"
        );
        for flag in [
            "--script=banner",
            "--script=*.nse",
            "--script=./http-title.nse",
        ] {
            assert!(
                Options::parse(&[flag.into()])
                    .unwrap_err()
                    .contains("the supported NSE scripts are http-title and http-headers")
            );
        }
        assert!(Options::parse(&["--script-args=key=value".into()]).is_err());
    }
}
