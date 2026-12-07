use super::{MAX_UDP_RULES, Matcher, active, invalid, probe_ports, validate_match_lines};
use crate::report::{Confidence, Service};
use std::io;
use std::ops::Range;
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Kind {
    Dns,
    Ntp,
    Sip,
    Coap,
    Rpcbind,
    Xdmcp,
    Afs,
}

#[derive(Debug)]
pub(super) struct Probe {
    kind: Kind,
    pub(super) name: &'static str,
    pub(super) header: &'static str,
    pub(super) ports: &'static [u16],
    request: &'static [u8],
}

pub(super) static PROBES: [Probe; 7] = [
    Probe {
        kind: Kind::Dns,
        name: "DNSVersionBindReq",
        header: r"DNSVersionBindReq q|\0\x06\x01\0\0\x01\0\0\0\0\0\0\x07version\x04bind\0\0\x10\0\x03|",
        ports: &[53, 1967, 2967, 26198],
        request: b"\0\x06\x01\0\0\x01\0\0\0\0\0\0\x07version\x04bind\0\0\x10\0\x03",
    },
    Probe {
        kind: Kind::Ntp,
        name: "NTPRequest",
        header: concat!(
            r"NTPRequest q|\xe3\x00\x04\xfa\x00\x01\x00\x00\x00\x01",
            r"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            r"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            r"\xc5\x4f\x23\x4b\x71\xb1\x52\xf3|",
        ),
        ports: &[123],
        request: b"\xe3\x00\x04\xfa\x00\x01\x00\x00\x00\x01\
                  \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
                  \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
                  \xc5\x4f\x23\x4b\x71\xb1\x52\xf3",
    },
    Probe {
        kind: Kind::Sip,
        name: "SIPOptions",
        header: concat!(
            r"SIPOptions q|OPTIONS sip:nm SIP/2.0\r\nVia: SIP/2.0/UDP nm;branch=foo;rport\r\n",
            r"From: <sip:nm@nm>;tag=root\r\nTo: <sip:nm2@nm2>\r\nCall-ID: 50000\r\nCSeq: 42 OPTIONS\r\n",
            r"Max-Forwards: 70\r\nContent-Length: 0\r\nContact: <sip:nm@nm>\r\nAccept: application/sdp\r\n\r\n|",
        ),
        ports: &[5060],
        request: b"OPTIONS sip:nm SIP/2.0\r\nVia: SIP/2.0/UDP nm;branch=foo;rport\r\n\
                  From: <sip:nm@nm>;tag=root\r\nTo: <sip:nm2@nm2>\r\nCall-ID: 50000\r\nCSeq: 42 OPTIONS\r\n\
                  Max-Forwards: 70\r\nContent-Length: 0\r\nContact: <sip:nm@nm>\r\nAccept: application/sdp\r\n\r\n",
    },
    Probe {
        kind: Kind::Coap,
        name: "coap-request",
        header: r"coap-request q|@\x01\x01\xce\xbb.well-known\x04core|",
        ports: &[5683],
        request: b"@\x01\x01\xce\xbb.well-known\x04core",
    },
    Probe {
        kind: Kind::Rpcbind,
        name: "RPCCheck",
        header: concat!(
            r"RPCCheck q|\x72\xFE\x1D\x13\0\0\0\0\0\0\0\x02\0\x01\x86\xA0\0\x01\x97\x7C",
            r"\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0|",
        ),
        ports: &[111],
        request: b"\x72\xFE\x1D\x13\0\0\0\0\0\0\0\x02\0\x01\x86\xA0\0\x01\x97\x7C\
                  \0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
    },
    Probe {
        kind: Kind::Xdmcp,
        name: "xdmcp",
        header: r"xdmcp q|\0\x01\0\x02\0\x01\0|",
        ports: &[177],
        request: b"\0\x01\0\x02\0\x01\0",
    },
    Probe {
        kind: Kind::Afs,
        name: "AFSVersionRequest",
        header: r"AFSVersionRequest q|\0\0\x03\xe7\0\0\0\0\0\0\0\x65\0\0\0\0\0\0\0\0\x0d\x05\0\0\0\0\0\0\0\0\0\0|",
        ports: &[7001],
        request: b"\0\0\x03\xe7\0\0\0\0\0\0\0\x65\0\0\0\0\0\0\0\0\x0d\x05\0\0\0\0\0\0\0\0\0\0",
    },
];

impl Probe {
    pub(super) fn allows_match(&self, line: &str) -> bool {
        let mut fields = line.split_whitespace();
        matches!(fields.next(), Some("match" | "softmatch"))
            && match self.kind {
                Kind::Dns => matches!(fields.next(), Some("domain" | "dns")),
                Kind::Ntp => fields.next() == Some("ntp"),
                Kind::Sip => matches!(fields.next(), Some("sip" | "sip-proxy")),
                Kind::Coap => fields.next() == Some("coap"),
                Kind::Rpcbind => fields.next() == Some("rpcbind"),
                Kind::Xdmcp => fields.next() == Some("xdmcp"),
                Kind::Afs => fields.next() == Some("afs"),
            }
    }

    fn correlates(&self, response: &[u8]) -> bool {
        match self.kind {
            Kind::Dns => {
                response.len() >= self.request.len()
                    && response[..2] == self.request[..2]
                    && response[2] & 0xf8 == 0x80
                    && response[4..6] == [0, 1]
                    && response[12..self.request.len()].eq_ignore_ascii_case(&self.request[12..])
            }
            Kind::Ntp => {
                response.len() >= 48
                    && response[0] & 7 == 4
                    && response[24..32] == self.request[40..48]
            }
            Kind::Sip => sip_response(response),
            Kind::Coap => {
                response.len() >= 4 && response[0] == 0x60 && response[2..4] == self.request[2..4]
            }
            Kind::Rpcbind => {
                response.len() >= 24
                    && response[..4] == self.request[..4]
                    && response[4..8] == 1u32.to_be_bytes()
            }
            Kind::Xdmcp => {
                response.len() >= 6
                    && response[..2] == self.request[..2]
                    && matches!(response[2..4], [0, 5 | 6])
                    && usize::from(u16::from_be_bytes([response[4], response[5]]))
                        == response.len() - 6
            }
            Kind::Afs => {
                response.len() > 28
                    && response[..12] == self.request[..12]
                    && response[20] == self.request[20]
                    && response[21] & 1 == 0
            }
        }
    }
}

fn sip_response(response: &[u8]) -> bool {
    if !response.starts_with(b"SIP/2.0 ")
        || !response.get(8..11).is_some_and(|code| {
            matches!(code[0], b'1'..=b'6') && code[1..].iter().all(u8::is_ascii_digit)
        })
    {
        return false;
    }
    let mut call = false;
    let mut sequence = false;
    for line in response.split(|&byte| byte == b'\n').skip(1) {
        if line.trim_ascii().is_empty() {
            break;
        }
        let Some(colon) = line.iter().position(|&byte| byte == b':') else {
            continue;
        };
        let header = line[..colon].trim_ascii();
        let value = line[colon + 1..].trim_ascii();
        if header.eq_ignore_ascii_case(b"call-id") || header.eq_ignore_ascii_case(b"i") {
            call = value == b"50000";
        } else if header.eq_ignore_ascii_case(b"cseq") {
            sequence = value.strip_prefix(b"42").is_some_and(|tail| {
                tail.first().is_some_and(u8::is_ascii_whitespace)
                    && tail.trim_ascii_start() == b"OPTIONS"
            });
        }
    }
    call && sequence
}

#[derive(Debug)]
pub(super) struct Rules {
    probe: &'static Probe,
    ports: Vec<u16>,
    rarity: u8,
    fallbacks: Vec<active::Fallback>,
    source: Range<usize>,
    matcher: OnceLock<Option<Matcher>>,
}

impl Rules {
    pub(super) fn inventory<'a>(&'a self, port: u16, source: &'a str) -> Option<Inventory<'a>> {
        self.ports.binary_search(&port).is_ok().then(|| Inventory {
            rules: self,
            source: &source[self.source.clone()],
        })
    }
}

pub(super) fn parse(source: &str) -> io::Result<(&str, Vec<Rules>)> {
    let separator = "\nProbe UDP ";
    let mut sections = source.split(separator);
    let tcp = sections.next().unwrap_or_default();
    let mut end = tcp.len();
    let mut rules = Vec::<Rules>::new();
    for section in sections {
        end += separator.len() + section.len();
        let (header, tail) = section
            .split_once('\n')
            .ok_or_else(|| invalid("missing UDP probe port list"))?;
        let probe = PROBES
            .iter()
            .find(|probe| probe.header == header)
            .filter(|probe| !rules.iter().any(|entry| entry.probe.kind == probe.kind))
            .ok_or_else(|| invalid("unknown or duplicate UDP inventory probe"))?;
        let (ports, mut matches) = tail.split_once('\n').unwrap_or((tail, ""));
        let mut ports = probe_ports(ports, "ports ")?;
        ports.retain(|port| probe.ports.contains(port));
        let mut rarity = None;
        let mut fallbacks = None;
        while let Some(line) = matches.lines().next() {
            if active::match_line(line) {
                break;
            }
            if let Some(value) = line.strip_prefix("rarity ")
                && rarity.is_none()
            {
                rarity = Some(active::parse_rarity(value)?);
            } else if let Some(value) = line.strip_prefix("fallback ")
                && fallbacks.is_none()
            {
                fallbacks = Some(active::parse_fallbacks(value));
            } else {
                return Err(invalid("invalid UDP probe metadata"));
            }
            matches = matches.split_once('\n').map_or("", |(_, tail)| tail);
        }
        validate_match_lines(matches, MAX_UDP_RULES, |line| probe.allows_match(line))?;
        rules.push(Rules {
            probe,
            ports,
            rarity: rarity.unwrap_or(active::DEFAULT_RARITY),
            fallbacks: fallbacks.unwrap_or_default(),
            source: end - matches.len()..end,
            matcher: OnceLock::new(),
        });
    }
    rules.sort_by_key(|entry| entry.rarity);
    Ok((tcp, rules))
}

#[derive(Clone, Copy)]
pub(crate) struct Inventory<'a> {
    rules: &'a Rules,
    source: &'a str,
}

pub(super) fn fallback<'a>(
    rules: &'a [Rules],
    source: &'a str,
    name: &str,
) -> Option<Inventory<'a>> {
    let rules = rules.iter().find(|rules| rules.probe.name == name)?;
    Some(Inventory {
        rules,
        source: &source[rules.source.clone()],
    })
}

impl Inventory<'_> {
    pub(crate) fn request(self) -> &'static [u8] {
        self.rules.probe.request
    }

    pub(crate) fn eligible(self, intensity: u8, soft_service: Option<&str>) -> bool {
        active::eligible(
            self.source,
            true,
            self.rules.rarity,
            intensity,
            soft_service,
        )
    }

    pub(super) fn correlates(self, response: &[u8]) -> bool {
        self.rules.probe.correlates(response)
    }

    pub(super) fn fallbacks(&self) -> &[active::Fallback] {
        &self.rules.fallbacks
    }

    pub(super) fn protocol_response(self) -> Option<Service> {
        (self.rules.probe.kind == Kind::Dns).then(|| Service {
            name: "domain".into(),
            confidence: Confidence::Observed,
            product: None,
            version: None,
            evidence: Some("DNS version query response".into()),
            fingerprint: None,
        })
    }

    pub(super) fn match_response(self, response: &[u8]) -> Option<Service> {
        self.rules
            .matcher
            .get_or_init(|| Matcher::parse(self.source).ok())
            .as_ref()?
            .identify(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service_rules::{RuleSet, import};
    use std::{fs, sync::Arc};

    #[tokio::test]
    async fn identifies_correlated_udp_responses_using_only_the_registered_probe_rules() {
        let mut source = "Exclude U:123\nmatch fixture m|^Fixture|\n".to_owned();
        let mut ntp = [0; 48];
        ntp[..2].copy_from_slice(b"$\x01");
        ntp[24..32].copy_from_slice(&PROBES[1].request[40..48]);
        let mut rpc_reply = [0; 24];
        rpc_reply[..4].copy_from_slice(&PROBES[4].request[..4]);
        rpc_reply[7] = 1;
        rpc_reply[23] = 1;
        let mut afs_reply = PROBES[6].request[..28].to_vec();
        afs_reply[21] &= !1;
        afs_reply.extend_from_slice(b"Fixture AFS 1.2.3\0");
        let cases = [
            (
                &PROBES[1],
                123,
                r"match ntp m|^\x24\x01| p/Fixture NTP/ v/v4/",
                ntp.as_slice(),
                24,
                Some("v4"),
            ),
            (
                &PROBES[2],
                5060,
                r"match sip-proxy m|^SIP/2\.0 200 | p/Fixture SIP/ v/2.0/",
                b"SIP/2.0 200 OK\r\ni: 50000\r\nCSeq: 42 OPTIONS\r\n\r\n",
                19,
                Some("2.0"),
            ),
            (
                &PROBES[3],
                5683,
                r"softmatch coap m|^`E|",
                b"`E\x01\xce",
                3,
                None,
            ),
            (
                &PROBES[4],
                111,
                r"match rpcbind m|^.{4}\0\0\0\x01|s p/Fixture RPC/",
                rpc_reply.as_slice(),
                0,
                None,
            ),
            (
                &PROBES[5],
                177,
                r"match xdmcp m|^\0\x01\0\x06| p/Fixture XDMCP/",
                b"\0\x01\0\x06\0\x06\0\x01X\0\x01Y",
                5,
                None,
            ),
            (
                &PROBES[6],
                7001,
                r"match afs m|^.{28}Fixture AFS ([\d.]+)\0|s p/Fixture AFS/ v/$1/",
                afs_reply.as_slice(),
                21,
                Some("1.2.3"),
            ),
        ];
        for (probe, port, rule, ..) in cases {
            source.push_str(&format!(
                "Probe UDP {}\nports {port},9000\n{rule}\n",
                probe.header
            ));
        }
        let rules = Arc::new(RuleSet::parse_for(source, false).unwrap());
        assert!(rules.udp_probes(123, false).next().is_none());
        assert!(rules.udp_probes(9000, true).next().is_none());
        for (_, port, _, response, mismatch, version) in cases {
            let inventory = rules.udp_probes(port, true).next().unwrap();
            assert_eq!(
                rules
                    .identify_udp_response(inventory, response)
                    .await
                    .unwrap()
                    .version
                    .as_deref(),
                version
            );
            let mut unrelated = response.to_vec();
            unrelated[mismatch] ^= 1;
            assert!(
                rules
                    .identify_udp_response(inventory, &unrelated)
                    .await
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn imported_udp_fallback_checks_correlated_replies_with_udp_rules_first() {
        let source = format!(
            "Probe TCP NULL q||\nmatch fixture m|^Fixture|\nProbe UDP {}\nports 5060,9000\nrarity 9\nfallback FixtureReply\n",
            PROBES[2].header,
        );
        let (mut rules, _) = import::compile(&source, false).unwrap();
        let archive = tempfile::NamedTempFile::new().unwrap();
        fs::write(
            archive.path(),
            "Probe TCP FixtureReply q||\nmatch sip m|^SIP/2\\.0 200 | p/Other transport/\n\
             Probe UDP FixtureReply q||\nmatch sip m|^SIP/2\\.0 200 | p/Fixture SIP/ v/2.4/ cpe:/a:example:sip:2.4/\n",
        )
        .unwrap();
        rules.catalog_source_path = Some(archive.path().into());
        let rules = Arc::new(rules);
        assert!(rules.udp_probes(9000, true).next().is_none());
        let inventory = rules.udp_probes(5060, false).next().unwrap();
        assert!(inventory.eligible(2, None));
        assert!(!inventory.eligible(2, Some("unrelated")));
        let unrelated = b"SIP/2.0 200 OK\r\nCall-ID: 10000\r\nCSeq: 42 OPTIONS\r\n\r\n";
        assert!(
            rules
                .identify_udp_response(inventory, unrelated)
                .await
                .is_none()
        );
        let response = b"SIP/2.0 200 OK\r\nCall-ID: 50000\r\nCSeq: 42 OPTIONS\r\n\r\n";
        let matched = rules
            .identify_udp_response(inventory, response)
            .await
            .unwrap();
        assert_eq!(matched.product.as_deref(), Some("Fixture SIP"));
        assert_eq!(matched.version.as_deref(), Some("2.4"));
        assert_eq!(
            matched.fingerprint.unwrap().cpes,
            ["cpe:/a:example:sip:2.4"]
        );
    }
}
