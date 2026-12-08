use super::{Matcher, delimited, invalid, probe_ports, validate_match_lines};
use ring::digest::{SHA256, digest};
use std::{io, ops::Range, time::Duration};
use tokio::sync::OnceCell;

const HEADER: &str = "\nProbe TCP ";
pub(super) const MAX_MATCHES: usize = 1024;
pub(super) const DEFAULT_RARITY: u8 = 5;
pub(super) const REVIEWED: [(&str, &str); 16] = [
    (
        "GenericLines",
        "dba5166ad9db9ba648c1032ebbd34dcd0d085b50023b839ef5c68ca1db93a563",
    ),
    (
        "HTTPOptions",
        "76336738f875e41be8e6c44e3126e0694d46fe3fea7f3b6807cb9795d1fd3170",
    ),
    (
        "RTSPRequest",
        "b9373ea592d67ff8b93af91f8352abc256d7044f58b14d2baa241658aaea53c3",
    ),
    (
        "DNSVersionBindReqTCP",
        "f373b5f5cafd9af5e2c2fd8ac069ea6ccfee3f133db2cbbbb9472498b81356d9",
    ),
    (
        "DNSStatusRequestTCP",
        "4e22f28763980c307f0449194c0e0a42b8d5c87d50472dd1e1e633f476574066",
    ),
    (
        "Hello",
        "e86b580fcac70a92625314db45e8bf36b21ead665ecb0cb9df19691d4999794e",
    ),
    (
        "Help",
        "fb323af48498fcb3974ce6b1881c879701d5d909c3b9cc2c90bcf74de2402dd0",
    ),
    (
        "SMBProgNeg",
        "4c8b954e7bc1bc076c8d1bd64820e67fbb3e1da322c17a78553f3d8df8a1ba7c",
    ),
    (
        "TerminalServerCookie",
        "0b433ea46fa14da59e4ac0ed3d8d3eac67fc6d0b98c0721a846c603dfe8030e2",
    ),
    (
        "TerminalServer",
        "6771a78868614c6768349c36da4591da8e91b035f54679d6f7afe51f0ea8b14a",
    ),
    (
        "SIPOptions",
        "0712a7f81d9d033f2caa8a8a90bbc4a82a76616e1b351097e92839dd42499378",
    ),
    (
        "ms-sql-s",
        "23edc99bdfe5fe902f5ff28aa98ef1300af089d0c37af1011d1e23882994d7fa",
    ),
    (
        "HELP4STOMP",
        "c56834b70933c279fdde20d5825de4014bf0a7b60e63ee12102af5676b70bc77",
    ),
    (
        "Memcache",
        "11e629574907d3a9ced402e26f4a98df4419130260a01c718b7e567892e2b129",
    ),
    (
        "mongodb",
        "bf7469d78bb1798d5188209f4494c1a32e71ef4f099cfb8088b1d0a6bf3a777c",
    ),
    (
        "docker",
        "be87ab85e329737b0b9266dd1c522920c3b7dc57bc017a66883f154f6f763901",
    ),
];

#[derive(Debug)]
pub(crate) struct Probe {
    name: &'static str,
    pub request: Vec<u8>,
    ports: Vec<u16>,
    sslports: Vec<u16>,
    rarity: u8,
    pub wait: Duration,
    pub(super) fallbacks: Vec<Fallback>,
    pub(super) source: Range<usize>,
    pub(super) matcher: OnceCell<Option<Matcher>>,
}

#[derive(Debug)]
pub(super) struct Fallback {
    pub(super) name: String,
    pub(super) matcher: OnceCell<Option<Matcher>>,
}

impl Probe {
    pub fn tls(&self, port: u16) -> bool {
        self.sslports.binary_search(&port).is_ok()
    }

    fn registered(&self, port: u16) -> bool {
        self.tls(port) || self.ports.binary_search(&port).is_ok()
    }

    pub(super) fn eligible(
        &self,
        source: &str,
        port: u16,
        intensity: u8,
        soft_service: Option<&str>,
    ) -> bool {
        eligible(
            &source[self.source.clone()],
            self.registered(port),
            self.rarity,
            intensity,
            soft_service,
        )
    }
}

pub(super) fn eligible(
    rules: &str,
    registered: bool,
    rarity: u8,
    intensity: u8,
    soft_service: Option<&str>,
) -> bool {
    if intensity == 9 {
        return true;
    }
    if let Some(name) = soft_service {
        return rules
            .lines()
            .any(|line| line.split_ascii_whitespace().nth(1) == Some(name));
    }
    registered || rarity <= intensity
}

pub(super) fn parse_rarity(value: &str) -> io::Result<u8> {
    value
        .parse::<u8>()
        .ok()
        .filter(|n| (1..=9).contains(n))
        .ok_or_else(|| invalid("invalid active probe rarity"))
}

pub(super) fn parse_fallbacks(value: &str) -> Vec<Fallback> {
    value
        .split(',')
        .map(str::trim)
        .take(REVIEWED.len())
        .map(|name| Fallback {
            name: name.into(),
            matcher: OnceCell::new(),
        })
        .collect()
}

pub(super) fn find_name(probe: &str) -> Option<usize> {
    let name = probe.split_ascii_whitespace().next()?;
    REVIEWED.iter().position(|&(reviewed, _)| reviewed == name)
}

pub(super) fn request(probe: &str, index: usize) -> Option<Vec<u8>> {
    let (_, query) = probe.split_once(' ')?;
    let (encoded, _) = delimited(query.strip_prefix('q')?)?;
    if encoded.len() > 1024 {
        return None;
    }
    let mut chars = encoded.bytes();
    let mut request = Vec::new();
    while let Some(byte) = chars.next() {
        request.push(match byte {
            b'\\' => match chars.next()? {
                b'0' => 0,
                b'r' => b'\r',
                b'n' => b'\n',
                b't' => b'\t',
                b'\\' => b'\\',
                b'x' => {
                    ((chars.next()? as char).to_digit(16)? * 16
                        + (chars.next()? as char).to_digit(16)?) as u8
                }
                _ => return None,
            },
            byte if byte.is_ascii_graphic() || byte == b' ' => byte,
            _ => return None,
        });
    }
    let verified = digest(&SHA256, &request)
        .as_ref()
        .iter()
        .zip(REVIEWED[index].1.as_bytes().as_chunks::<2>().0)
        .all(|(&byte, hex)| {
            std::str::from_utf8(hex)
                .ok()
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                == Some(byte)
        });
    verified.then_some(request)
}

pub(super) fn match_line(line: &str) -> bool {
    matches!(
        line.split_ascii_whitespace().next(),
        Some("match" | "softmatch")
    )
}

pub(super) fn parse(tcp: &str, prepare_tcp: bool) -> io::Result<(&str, Vec<Probe>)> {
    let Some(offset) = tcp
        .match_indices(HEADER)
        .find_map(|(offset, _)| find_name(&tcp[offset + HEADER.len()..]).map(|_| offset))
    else {
        return Ok((tcp, Vec::new()));
    };
    let (earlier, tail) = tcp.split_at(offset);
    let mut probes = Vec::new();
    let mut offset = offset;
    for section in tail.split(HEADER).skip(1) {
        offset += HEADER.len() + section.len();
        let (header, body) = section
            .split_once('\n')
            .ok_or_else(|| invalid("missing active probe metadata"))?;
        let index = find_name(header).ok_or_else(|| invalid("unknown reviewed active probe"))?;
        let request =
            request(header, index).ok_or_else(|| invalid("invalid active probe digest"))?;
        let name = REVIEWED[index].0;
        if probes.iter().any(|probe: &Probe| probe.name == name) {
            return Err(invalid("duplicate active probe"));
        }
        let mut probe = Probe {
            name,
            request,
            ports: Vec::new(),
            sslports: Vec::new(),
            rarity: DEFAULT_RARITY,
            wait: Duration::from_millis(180),
            fallbacks: Vec::new(),
            source: offset..offset,
            matcher: OnceCell::new(),
        };
        let mut remaining = body;
        while let Some(line) = remaining.lines().next() {
            if match_line(line) {
                validate_match_lines(remaining, MAX_MATCHES, match_line)?;
                probe.source = offset - remaining.len()..offset;
                break;
            }
            if line.starts_with("ports ") {
                probe.ports = probe_ports(line, "ports ")?;
            } else if line.starts_with("sslports ") {
                probe.sslports = probe_ports(line, "sslports ")?;
            } else if let Some(value) = line.strip_prefix("rarity ") {
                probe.rarity = parse_rarity(value)?;
            } else if let Some(value) = line.strip_prefix("totalwaitms ") {
                let millis = value
                    .parse::<u64>()
                    .map_err(|_| invalid("invalid active probe wait"))?;
                probe.wait = Duration::from_millis(millis.clamp(1, 180));
            } else if let Some(value) = line.strip_prefix("fallback ") {
                probe.fallbacks = parse_fallbacks(value);
            } else {
                return Err(invalid("invalid active probe metadata"));
            }
            remaining = remaining.split_once('\n').map_or("", |(_, tail)| tail);
        }
        probes.push(probe);
    }
    probes.sort_by_key(|probe| probe.rarity);
    if !prepare_tcp {
        probes.clear();
    }
    Ok((earlier, probes))
}

pub(super) fn select(probes: &[Probe], port: u16) -> impl Iterator<Item = &Probe> {
    probes
        .iter()
        .filter(move |probe| probe.registered(port))
        .chain(probes.iter().filter(move |probe| !probe.registered(port)))
}

pub(super) fn by_name<'a>(probes: &'a [Probe], name: &str) -> Option<&'a Probe> {
    probes.iter().find(|probe| probe.name == name)
}
