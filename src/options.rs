use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::time::Duration;

const TCP_COMMON: &[u16] = &[
    21, 22, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 631, 993, 995, 1433, 1521,
    2049, 2375, 3000, 3306, 3389, 5432, 5672, 5900, 6379, 8000, 8080, 8443, 8888, 9200, 27017,
];
const UDP_COMMON: &[u16] = &[53, 67, 68, 69, 123, 137, 161, 500, 514, 1900, 4500, 5353];

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Check {
    HttpHeaders,
    SshGreeting,
    Banner,
    HttpTitle,
    SslCert,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Options {
    pub tcp: Vec<u16>,
    pub udp: Vec<u16>,
    pub ipv6: bool,
    pub version: bool,
    pub(crate) all_service_ports: bool,
    pub os: bool,
    pub traceroute: bool,
    pub checks: Vec<Check>,
    pub open_only: bool,
    pub tcp_timeout: Duration,
    pub udp_timeout: Duration,
    pub max_retries: u8,
    pub max_rate: Option<NonZeroU32>,
    pub(crate) service_rules: Option<std::sync::Arc<crate::service_rules::RuleSet>>,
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
        let mut default_checks = false;
        let mut open_only = false;
        let mut ports = None;
        let mut exclude = None;
        let mut tcp_timeout = None;
        let mut udp_timeout = None;
        let mut max_retries = None;
        let mut max_rate = None;
        let mut checks = BTreeSet::new();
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
                "--allports" => all_service_ports = true,
                "-sC" => default_checks = true,
                "-n" | "-Pn" => {}
                "--open" => open_only = true,
                "--details" => {
                    version = true;
                    default_checks = true;
                }
                "-O" => {
                    os = true;
                    version = true;
                }
                "--traceroute" => traceroute = true,
                "-A" => {
                    version = true;
                    default_checks = true;
                    os = true;
                    traceroute = true;
                }
                "-p" => set_once(&mut ports, required()?, name)?,
                "--exclude-ports" => set_once(&mut exclude, required()?, name)?,
                "--tcp-timeout" => set_once(&mut tcp_timeout, duration(required()?, name)?, name)?,
                "--udp-timeout" => set_once(&mut udp_timeout, duration(required()?, name)?, name)?,
                "--max-retries" => set_once(&mut max_retries, number(required()?, name)?, name)?,
                "--max-rate" => set_once(&mut max_rate, number(required()?, name)?, name)?,
                "--script" => {
                    for script in required()?.split(',') {
                        let check = match script {
                            "http-headers" | "http-server-header" => Check::HttpHeaders,
                            "ssh-greeting" => Check::SshGreeting,
                            "banner" => Check::Banner,
                            "http-title" => Check::HttpTitle,
                            "ssl-cert" => Check::SslCert,
                            "default" | "safe" => {
                                checks.extend(DEFAULT_CHECKS);
                                continue;
                            }
                            _ => return Err(format!("unknown inventory check {script:?}")),
                        };
                        checks.insert(check);
                    }
                }
                _ => return Err(format!("unknown scan option {flag:?}")),
            }
        }
        if default_checks && checks.is_empty() {
            checks.extend(DEFAULT_CHECKS);
        }
        if !udp {
            tcp = true;
        }

        let mut tcp_ports = if tcp { TCP_COMMON.to_vec() } else { Vec::new() };
        let mut udp_ports = if udp { UDP_COMMON.to_vec() } else { Vec::new() };
        if let Some(ports) = ports {
            (tcp_ports, udp_ports) = select(ports, tcp, udp)?;
        }
        if let Some(exclude) = exclude {
            let (exclude_tcp, exclude_udp) = select(exclude, tcp, udp)?;
            tcp_ports.retain(|p| exclude_tcp.binary_search(p).is_err());
            udp_ports.retain(|p| exclude_udp.binary_search(p).is_err());
        }
        if tcp_ports.is_empty() && udp_ports.is_empty() {
            return Err("no ports selected for the requested protocols".into());
        }

        Ok(Self {
            tcp: tcp_ports,
            udp: udp_ports,
            ipv6,
            version,
            all_service_ports,
            os,
            traceroute,
            checks: checks.into_iter().collect(),
            open_only,
            tcp_timeout: tcp_timeout.unwrap_or(Duration::from_millis(500)),
            udp_timeout: udp_timeout.unwrap_or(Duration::from_millis(300)),
            max_retries: max_retries.unwrap_or_default(),
            max_rate,
            service_rules: None,
        })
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
    )
}

const DEFAULT_CHECKS: [Check; 4] = [
    Check::HttpHeaders,
    Check::SshGreeting,
    Check::HttpTitle,
    Check::SslCert,
];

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
        if term.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
            let (tcp_port, udp_port) = named_port(term);
            let tcp_port = tcp_port.filter(|_| use_tcp);
            let udp_port = udp_port.filter(|_| use_udp);
            if tcp_port.is_none() && udp_port.is_none() {
                return Err(format!(
                    "unknown named port {term:?} for the selected protocols"
                ));
            }
            tcp_ports.extend(tcp_port.map(|port| (port, port)));
            udp_ports.extend(udp_port.map(|port| (port, port)));
            continue;
        }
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
            let p = port(term)?;
            (p, p)
        };
        if first > last {
            return Err(format!("reversed port range {term:?}"));
        }
        if use_tcp {
            tcp_ports.push((first, last));
        }
        if use_udp {
            udp_ports.push((first, last));
        }
    }
    Ok((expand(tcp_ports), expand(udp_ports)))
}

fn named_port(name: &str) -> (Option<u16>, Option<u16>) {
    let tcp = |port| (Some(port), None);
    let udp = |port| (None, Some(port));
    let both = |port| (Some(port), Some(port));
    match name.to_ascii_lowercase().as_str() {
        "ftp-data" => tcp(20),
        "ftp" => tcp(21),
        "ssh" => tcp(22),
        "telnet" => tcp(23),
        "smtp" => tcp(25),
        "domain" | "dns" => both(53),
        "bootps" | "dhcp" => udp(67),
        "bootpc" => udp(68),
        "tftp" => udp(69),
        "http" => tcp(80),
        "kerberos" => both(88),
        "pop3" => tcp(110),
        "sunrpc" | "rpcbind" => both(111),
        "ntp" => udp(123),
        "msrpc" => tcp(135),
        "netbios-ns" => both(137),
        "netbios-ssn" => tcp(139),
        "imap" => tcp(143),
        "snmp" => udp(161),
        "snmptrap" => udp(162),
        "ldap" => both(389),
        "https" => both(443),
        "microsoft-ds" | "smb" => tcp(445),
        "smtps" | "submissions" => tcp(465),
        "isakmp" | "ike" => udp(500),
        "syslog" => udp(514),
        "submission" => tcp(587),
        "ldaps" => tcp(636),
        "ipp" => tcp(631),
        "rsync" => tcp(873),
        "imaps" => tcp(993),
        "pop3s" => tcp(995),
        "ms-sql-s" | "mssql" => tcp(1433),
        "oracle" => tcp(1521),
        "ssdp" => udp(1900),
        "nfs" => both(2049),
        "docker" => tcp(2375),
        "mysql" => tcp(3306),
        "rdp" | "ms-wbt-server" => both(3389),
        "ipsec-nat-t" => udp(4500),
        "sip" => both(5060),
        "mdns" => udp(5353),
        "postgresql" => tcp(5432),
        "amqp" => tcp(5672),
        "coap" => both(5683),
        "vnc" => tcp(5900),
        "redis" => tcp(6379),
        "http-alt" => tcp(8080),
        "https-alt" => tcp(8443),
        "mongodb" => tcp(27017),
        _ => (None, None),
    }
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
            "--script=safe",
        ];
        let options = Options::parse(&flags.map(str::to_owned)).unwrap();
        assert_eq!(options.tcp, [80, 873, 5060, 8080]);
        assert_eq!(options.udp, [53, 123, 5060, 5683]);
        assert!(options.version && options.os && options.traceroute);
        assert_eq!(options.checks, DEFAULT_CHECKS);
    }

    #[test]
    fn inventory_selectors_deduplicate_aliases_and_preserve_explicit_checks() {
        let flags = [
            "--script=banner,http-headers,http-title",
            "--script",
            "ssl-cert,http-server-header,banner",
            "-sC",
        ];
        let options = Options::parse(&flags.map(str::to_owned)).unwrap();
        assert_eq!(
            options.checks,
            [
                Check::HttpHeaders,
                Check::Banner,
                Check::HttpTitle,
                Check::SslCert
            ]
        );
        assert_eq!(
            Options::parse(&["--script=default,safe,http-server-header".into()])
                .unwrap()
                .checks,
            DEFAULT_CHECKS
        );
        assert!(Options::parse(&["--script=*.nse".into()]).is_err());
        assert!(Options::parse(&["--script-args=key=value".into()]).is_err());
    }
}
