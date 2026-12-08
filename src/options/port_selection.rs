use crate::service_rules::ports::{self, Catalog, Selection};
use std::{collections::BTreeSet, io, path::Path};

const TCP_COMMON: &[u16] = &[
    21, 22, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 631, 993, 995, 1433, 1521,
    2049, 2375, 3000, 3306, 3389, 5432, 5672, 5900, 6379, 8000, 8080, 8443, 8888, 9200, 27017,
];
const UDP_COMMON: &[u16] = &[53, 67, 68, 69, 123, 137, 161, 500, 514, 1900, 4500, 5353];

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct NamedSelection {
    pub(super) include: Option<String>,
    pub(super) exclude: Option<String>,
    pub(super) tcp: bool,
    pub(super) udp: bool,
}

impl NamedSelection {
    pub(super) fn resolve(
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

pub(super) fn uses_service_catalog(value: &str) -> bool {
    value.split(',').any(|token| {
        let term = token.split_once(':').map_or(token, |(_, term)| term).trim();
        term.contains(['[', '*', '?'])
            || term.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
    })
}

pub(super) fn default_ports(tcp: bool, udp: bool) -> (Vec<u16>, Vec<u16>) {
    (
        if tcp { TCP_COMMON.to_vec() } else { Vec::new() },
        if udp { UDP_COMMON.to_vec() } else { Vec::new() },
    )
}

pub(super) fn exclude_ports(ports: &mut (Vec<u16>, Vec<u16>), excluded: &(Vec<u16>, Vec<u16>)) {
    ports
        .0
        .retain(|port| excluded.0.binary_search(port).is_err());
    ports
        .1
        .retain(|port| excluded.1.binary_search(port).is_err());
}

pub(crate) fn select(value: &str, tcp: bool, udp: bool) -> Result<(Vec<u16>, Vec<u16>), String> {
    select_ports(value, tcp, udp, ServiceNames::BuiltIn)
}

pub(super) enum ServiceNames<'a> {
    BuiltIn,
    Preview,
    Upstream(&'a Catalog),
}

pub(super) fn select_ports(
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
