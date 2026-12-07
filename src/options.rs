use crate::service_rules::ports::{Rank, Selection};
use std::io;
use std::num::NonZeroU32;
use std::time::Duration;

const TCP_COMMON: &[u16] = &[
    21, 22, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 631, 993, 995, 1433, 1521,
    2049, 2375, 3000, 3306, 3389, 5432, 5672, 5900, 6379, 8000, 8080, 8443, 8888, 9200, 27017,
];
const UDP_COMMON: &[u16] = &[53, 67, 68, 69, 123, 137, 161, 500, 514, 1900, 4500, 5353];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Options {
    pub tcp: Vec<u16>,
    pub udp: Vec<u16>,
    pub ipv6: bool,
    pub version: bool,
    pub(crate) all_service_ports: bool,
    pub os: bool,
    pub traceroute: bool,
    pub open_only: bool,
    pub tcp_timeout: Duration,
    pub udp_timeout: Duration,
    pub max_retries: u8,
    pub max_rate: Option<NonZeroU32>,
    pub(crate) service_rules: Option<std::sync::Arc<crate::service_rules::RuleSet>>,
    ranked_ports: Option<Selection>,
}

impl Options {
    pub fn parse(flags: &[String]) -> Result<Self, String> {
        let mut tcp = false;
        let mut udp = false;
        let mut ipv6 = false;
        let mut version = false;
        let mut all_service_ports = false;
        let mut os = false;
        let mut traceroute = false;
        let mut open_only = false;
        let mut ports = None;
        let mut fast = false;
        let mut rank = None;
        let mut exclude = None;
        let mut tcp_timeout = None;
        let mut udp_timeout = None;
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
                "--version-light" | "--version-all" | "--reason" => {}
                "--version-intensity" => {
                    if number::<u8>(required()?, name)? > 9 {
                        return Err("version intensity must be between 0 and 9".into());
                    }
                }
                "--allports" => all_service_ports = true,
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
                "--max-retries" => set_once(&mut max_retries, number(required()?, name)?, name)?,
                "--max-rate" => set_once(&mut max_rate, number(required()?, name)?, name)?,
                "-sC" | "--script" => {
                    return Err("NSE execution is unavailable in port. Use import-nmap to read saved script results.".into());
                }
                _ => return Err(format!("unknown scan option {flag:?}")),
            }
        }
        if !udp {
            tcp = true;
        }
        if fast && ports.is_some() {
            return Err(
                "-F cannot be combined with -p. Use --top-ports to rank an explicit range.".into(),
            );
        }
        let rank = rank.or(fast.then_some(Rank::Count(100)));
        let restricted = ports.is_some();
        let excluded = exclude
            .map(|exclude| select(exclude, tcp, udp))
            .transpose()?
            .unwrap_or_default();

        let (mut tcp_ports, mut udp_ports) = if let Some(ports) = ports {
            select(ports, tcp, udp)?
        } else if rank.is_none() {
            (
                if tcp { TCP_COMMON.to_vec() } else { Vec::new() },
                if udp { UDP_COMMON.to_vec() } else { Vec::new() },
            )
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
            tcp_ports.retain(|p| excluded.0.binary_search(p).is_err());
            udp_ports.retain(|p| excluded.1.binary_search(p).is_err());
            if tcp_ports.is_empty() && udp_ports.is_empty() {
                return Err("no ports selected for the requested protocols".into());
            }
            None
        };

        Ok(Self {
            tcp: tcp_ports,
            udp: udp_ports,
            ipv6,
            version,
            all_service_ports,
            os,
            traceroute,
            open_only,
            tcp_timeout: tcp_timeout.unwrap_or(Duration::from_millis(500)),
            udp_timeout: udp_timeout.unwrap_or(Duration::from_millis(300)),
            max_retries: max_retries.unwrap_or_default(),
            max_rate,
            service_rules: None,
            ranked_ports,
        })
    }

    pub(crate) async fn resolve_ranked_ports(&mut self) -> io::Result<()> {
        if let Some(selection) = self.ranked_ports.take() {
            let allowed = (std::mem::take(&mut self.tcp), std::mem::take(&mut self.udp));
            (self.tcp, self.udp) = tokio::task::spawn_blocking(move || selection.resolve(allowed))
                .await
                .map_err(io::Error::other)??;
        }
        Ok(())
    }
}

pub fn takes_value(flag: &str) -> bool {
    matches!(
        flag,
        "-p" | "--exclude-ports"
            | "--script"
            | "--tcp-timeout"
            | "--udp-timeout"
            | "--max-retries"
            | "--max-rate"
            | "--version-intensity"
            | "--top-ports"
            | "--port-ratio"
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

pub(crate) fn select(value: &str, tcp: bool, udp: bool) -> Result<(Vec<u16>, Vec<u16>), String> {
    let mut tcp_ports = Vec::new();
    let mut udp_ports = Vec::new();
    let mut tcp_names = [false; NAMED_PORTS.len()];
    let mut udp_names = [false; NAMED_PORTS.len()];
    let (mut use_tcp, mut use_udp) = (tcp, udp);
    for token in value.split(',') {
        let term = if let Some((qualifier, term)) = token.split_once(':') {
            (use_tcp, use_udp) = match qualifier {
                "T" if tcp => (true, false),
                "U" if udp => (false, true),
                "T" | "U" => {
                    return Err(format!("port qualifier {qualifier}: needs its scan type"));
                }
                _ => return Err(format!("unsupported port qualifier {qualifier:?}")),
            };
            term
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
            let mut matched = false;
            for (index, &(names, port, transport)) in NAMED_PORTS.iter().enumerate() {
                let tcp =
                    use_tcp && matches!(transport, NamedTransport::Tcp | NamedTransport::Both);
                let udp =
                    use_udp && matches!(transport, NamedTransport::Udp | NamedTransport::Both);
                if (tcp || udp)
                    && match named_range {
                        Some((first, last)) => (first..=last).contains(&port),
                        None => names.iter().any(|name| {
                            if wildcard {
                                wildcard_matches(term, name)
                            } else {
                                term.eq_ignore_ascii_case(name)
                            }
                        }),
                    }
                {
                    tcp_names[index] |= tcp;
                    udp_names[index] |= udp;
                    matched = true;
                }
            }
            if !matched {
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
    Ok((expand(tcp_ports), expand(udp_ports)))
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
        assert_eq!(wildcard, numeric);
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
        assert_eq!(bracketed, numeric);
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
    fn nse_flags_report_that_scripts_are_unavailable() {
        for flag in ["-sC", "--script=banner", "--script=*.nse"] {
            assert!(
                Options::parse(&[flag.into()])
                    .unwrap_err()
                    .contains("NSE execution is unavailable")
            );
        }
        assert!(Options::parse(&["--script-args=key=value".into()]).is_err());
    }
}
