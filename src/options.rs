pub use crate::service_rules::catalog::CatalogUpdate;
use crate::service_rules::{
    HttpTransport, catalog,
    nse::{Kind, Script},
    os::{self, OsCatalog},
    ports::{Rank, Selection},
};
use std::io;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

mod port_selection;

pub(crate) use port_selection::select;
use port_selection::{
    NamedSelection, ServiceNames, default_ports, exclude_ports, select_ports, uses_service_catalog,
};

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
