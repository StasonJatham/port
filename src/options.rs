use std::collections::BTreeSet;

const TCP_COMMON: &[u16] = &[
    21, 22, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 631, 993, 995, 1433, 1521,
    2049, 2375, 3000, 3306, 3389, 5432, 5672, 5900, 6379, 8000, 8080, 8443, 8888, 9200, 27017,
];
const UDP_COMMON: &[u16] = &[53, 67, 68, 69, 123, 137, 161, 500, 514, 1900, 4500, 5353];

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Check {
    HttpHeaders,
    SshGreeting,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Options {
    pub tcp: Vec<u16>,
    pub udp: Vec<u16>,
    pub ipv6: bool,
    pub version: bool,
    pub checks: Vec<Check>,
    pub open_only: bool,
}

impl Options {
    pub fn parse(flags: &[String]) -> Result<Self, String> {
        let mut tcp = false;
        let mut udp = false;
        let mut ipv6 = false;
        let mut version = false;
        let mut default_checks = false;
        let mut open_only = false;
        let mut ports = None;
        let mut exclude = None;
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
                "-sC" => default_checks = true,
                "-n" | "-Pn" => {}
                "--open" => open_only = true,
                "--details" => {
                    version = true;
                    default_checks = true;
                }
                "-p" => set_once(&mut ports, required()?, name)?,
                "--exclude-ports" => set_once(&mut exclude, required()?, name)?,
                "--script" => {
                    for script in required()?.split(',') {
                        let check = match script {
                            "http-headers" => Check::HttpHeaders,
                            "ssh-greeting" => Check::SshGreeting,
                            _ => return Err(format!("unknown inventory check {script:?}")),
                        };
                        checks.insert(check);
                    }
                }
                "-A" | "-O" => {
                    return Err(format!(
                        "{name} is unavailable. Use --details for service identification and inventory checks."
                    ));
                }
                _ => return Err(format!("unknown scan option {flag:?}")),
            }
        }
        if default_checks && checks.is_empty() {
            checks.extend([Check::HttpHeaders, Check::SshGreeting]);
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
            checks: checks.into_iter().collect(),
            open_only,
        })
    }
}

pub fn takes_value(flag: &str) -> bool {
    matches!(flag, "-p" | "--exclude-ports" | "--script")
}

fn set_once<'a>(slot: &mut Option<&'a str>, value: &'a str, flag: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("{flag} can only be specified once"));
    }
    *slot = Some(value);
    Ok(())
}

fn select(value: &str, tcp: bool, udp: bool) -> Result<(Vec<u16>, Vec<u16>), String> {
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
}
