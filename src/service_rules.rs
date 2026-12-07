use crate::options::{Options, select};
use crate::report::{Confidence, Protocol, Service, ServiceFingerprint};
use regex::bytes::{Regex, RegexBuilder};
use std::borrow::Cow;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

mod template;

use template::Template;

const MAX_FILE_BYTES: usize = 32 * 1024;
const MAX_RULES: usize = 64;
const MAX_LINE_BYTES: usize = 1024;
const MAX_TEMPLATE_BYTES: usize = 128;
const MAX_GREETING_BYTES: usize = 512;
const MAX_PASSIVE_WAIT_MS: u32 = 1_000;

#[derive(Debug)]
pub(crate) struct RuleSet {
    source: String,
    rules: Vec<Rule>,
    excluded_tcp: Vec<u16>,
    excluded_udp: Vec<u16>,
    passive_wait: Option<Duration>,
    tcpwrapped_wait: Option<Duration>,
}

impl PartialEq for RuleSet {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
    }
}

impl Eq for RuleSet {}

#[derive(Debug)]
struct Rule {
    name: String,
    soft: bool,
    pattern: Regex,
    metadata: Metadata,
}

#[derive(Debug, Default)]
struct Metadata {
    product: Option<Template>,
    version: Option<Template>,
    info: Option<Template>,
    hostname: Option<Template>,
    os: Option<Template>,
    device: Option<Template>,
    cpes: Vec<Template>,
}

impl Options {
    pub(crate) fn service_allowed(&self, protocol: Protocol, port: u16) -> bool {
        self.all_service_ports
            || self
                .service_rules
                .as_ref()
                .is_none_or(|rules| !rules.excludes(protocol, port))
    }

    pub(crate) fn has_service_exclusions(&self) -> bool {
        self.service_rules.as_ref().is_some_and(|rules| {
            self.tcp
                .iter()
                .any(|&port| rules.excludes(Protocol::Tcp, port))
                || self
                    .udp
                    .iter()
                    .any(|&port| rules.excludes(Protocol::Udp, port))
        })
    }

    pub fn load_service_matches(&mut self, path: &Path) -> io::Result<()> {
        self.service_rules = Some(Arc::new(RuleSet::read(path)?));
        self.version = true;
        Ok(())
    }

    pub fn update_service_matches(source: &Path, cache: &Path) -> io::Result<()> {
        let rules = RuleSet::read(source)?;
        let parent = cache
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        file.write_all(rules.source.as_bytes())?;
        file.as_file().sync_all()?;
        file.persist(cache)?;
        Ok(())
    }
}

impl RuleSet {
    pub(crate) fn read(path: &Path) -> io::Result<Self> {
        if !path.metadata()?.is_file() {
            return Err(invalid("service match rules require a regular file"));
        }
        let mut source = String::new();
        File::open(path)?
            .take((MAX_FILE_BYTES + 1) as u64)
            .read_to_string(&mut source)?;
        if source.len() > MAX_FILE_BYTES {
            return Err(invalid("service match rules exceed 32 KiB"));
        }
        Self::parse(source)
    }

    fn parse(source: String) -> io::Result<Self> {
        let mut rules = Vec::new();
        let mut header_seen = false;
        let mut excluded = None;
        let mut passive_wait = None;
        let mut tcpwrapped_wait = None;
        for (index, line) in source.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.len() > MAX_LINE_BYTES {
                return Err(invalid(
                    "service match rules exceed the count or line length limit",
                ));
            }
            let line_error = |error| invalid(format!("service match line {}: {error}", index + 1));
            let (directive, value) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            match directive {
                "Exclude" => {
                    if excluded.is_some() || header_seen || !rules.is_empty() {
                        return Err(line_error(invalid(
                            "Exclude can only appear once before the probe header and rules",
                        )));
                    }
                    excluded = Some(
                        select(value.trim(), true, true)
                            .map_err(invalid)
                            .map_err(line_error)?,
                    );
                }
                "Probe" => {
                    if header_seen || !rules.is_empty() || !passive_header(line) {
                        return Err(line_error(invalid(
                            "only an optional initial Probe TCP NULL q|| header is supported",
                        )));
                    }
                    header_seen = true;
                }
                "totalwaitms" | "tcpwrappedms" => {
                    let wait = if directive == "totalwaitms" {
                        &mut passive_wait
                    } else {
                        &mut tcpwrapped_wait
                    };
                    let millis = value.trim().parse::<u32>().ok().filter(|&value| value > 0);
                    if !header_seen || wait.is_some() || millis.is_none() {
                        return Err(line_error(invalid(format!(
                            "{directive} needs a positive duration and can appear once after the TCP NULL header",
                        ))));
                    }
                    *wait = millis
                        .map(|value| Duration::from_millis(value.min(MAX_PASSIVE_WAIT_MS).into()));
                }
                _ => {
                    if rules.len() == MAX_RULES {
                        return Err(line_error(invalid(
                            "service match rules exceed the 64-rule limit",
                        )));
                    }
                    rules.push(Rule::parse(line).map_err(line_error)?);
                }
            }
        }
        if rules.is_empty() {
            return Err(invalid("service match file has no rules"));
        }
        rules.sort_by_key(|rule| rule.soft);
        let (excluded_tcp, excluded_udp) = excluded.unwrap_or_default();
        Ok(Self {
            source,
            rules,
            excluded_tcp,
            excluded_udp,
            passive_wait,
            tcpwrapped_wait,
        })
    }

    fn excludes(&self, protocol: Protocol, port: u16) -> bool {
        match protocol {
            Protocol::Tcp => &self.excluded_tcp,
            Protocol::Udp => &self.excluded_udp,
        }
        .binary_search(&port)
        .is_ok()
    }

    pub(crate) fn passive_wait(&self) -> Option<Duration> {
        self.passive_wait
    }

    pub(crate) fn tcpwrapped_wait(&self) -> Option<Duration> {
        self.tcpwrapped_wait
    }

    pub(crate) fn identify_tcp(&self, greeting: &[u8]) -> Option<Service> {
        let greeting = &greeting[..greeting.len().min(MAX_GREETING_BYTES)];
        self.rules.iter().find_map(|rule| rule.identify(greeting))
    }
}

impl Rule {
    fn parse(line: &str) -> io::Result<Self> {
        let (directive, rest) = line
            .split_once(char::is_whitespace)
            .ok_or_else(syntax_error)?;
        let soft = match directive {
            "match" => false,
            "softmatch" => true,
            _ => return Err(syntax_error()),
        };
        let (name, rest) = rest
            .trim_start()
            .split_once(char::is_whitespace)
            .ok_or_else(syntax_error)?;
        if name.is_empty()
            || name.len() > 32
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(invalid("invalid service name"));
        }
        let expression = rest
            .trim_start()
            .strip_prefix('m')
            .ok_or_else(syntax_error)?;
        let (expression, rest) = delimited(expression).ok_or_else(syntax_error)?;
        let flags = rest.split_whitespace().next().unwrap_or_default();
        let flags = if rest.starts_with(char::is_whitespace) {
            ""
        } else {
            flags
        };
        if !flags.bytes().all(|flag| matches!(flag, b'i' | b's')) {
            return Err(invalid("patterns accept only the i and s flags"));
        }

        let pattern = RegexBuilder::new(&nul_escapes(expression))
            .unicode(false)
            .case_insensitive(flags.contains('i'))
            .dot_matches_new_line(flags.contains('s'))
            .size_limit(128 * 1024)
            .dfa_size_limit(128 * 1024)
            .build()
            .map_err(|error| invalid(format!("invalid byte regex: {error}")))?;
        let mut metadata = Metadata::default();
        metadata.parse_fields(rest[flags.len()..].trim_start())?;
        Ok(Self {
            name: name.into(),
            soft,
            pattern,
            metadata,
        })
    }

    fn identify(&self, greeting: &[u8]) -> Option<Service> {
        let captures = self.pattern.captures(greeting)?;
        let render = |field: &Option<Template>| field.as_ref()?.render(&captures, false);
        let fingerprint = ServiceFingerprint {
            info: render(&self.metadata.info),
            hostname: render(&self.metadata.hostname),
            os: render(&self.metadata.os),
            device: render(&self.metadata.device),
            cpes: self
                .metadata
                .cpes
                .iter()
                .filter_map(|template| template.render(&captures, true))
                .filter(|value| valid_cpe(value))
                .map(|value| format!("cpe:/{value}"))
                .collect(),
            ..ServiceFingerprint::default()
        };
        let has_fingerprint = fingerprint.info.is_some()
            || fingerprint.hostname.is_some()
            || fingerprint.os.is_some()
            || fingerprint.device.is_some()
            || !fingerprint.cpes.is_empty();
        Some(Service {
            name: self.name.clone(),
            confidence: if self.soft {
                Confidence::Hint
            } else {
                Confidence::Observed
            },
            product: render(&self.metadata.product),
            version: render(&self.metadata.version),
            evidence: Some(clean(greeting)),
            fingerprint: has_fingerprint.then(|| Box::new(fingerprint)),
        })
    }
}

impl Metadata {
    fn parse_fields(&mut self, mut fields: &str) -> io::Result<()> {
        while !fields.is_empty() {
            if let Some(field) = fields.strip_prefix("cpe:") {
                let (value, tail) = delimited(field).ok_or_else(syntax_error)?;
                if !valid_cpe_part(value) || (!value.contains('$') && !valid_cpe(value)) {
                    return Err(invalid("invalid CPE URI components"));
                }
                fields = tail.strip_prefix('a').unwrap_or(tail);
                self.cpes.push(metadata_template(value)?);
            } else {
                let slot = match fields.as_bytes()[0] {
                    b'p' => &mut self.product,
                    b'v' => &mut self.version,
                    b'i' => &mut self.info,
                    b'h' => &mut self.hostname,
                    b'o' => &mut self.os,
                    b'd' => &mut self.device,
                    _ => {
                        return Err(invalid(
                            "match metadata accepts only p, v, i, h, o, d, and cpe",
                        ));
                    }
                };
                let (value, tail) = delimited(&fields[1..]).ok_or_else(syntax_error)?;
                if slot.is_some() {
                    return Err(invalid("duplicate match metadata"));
                }
                fields = tail;
                *slot = Some(metadata_template(value)?);
            }
            if !fields.is_empty() && !fields.starts_with(char::is_whitespace) {
                return Err(invalid("unexpected match metadata suffix"));
            }
            fields = fields.trim_start();
        }
        Ok(())
    }
}

fn metadata_template(value: &str) -> io::Result<Template> {
    if value.len() > MAX_TEMPLATE_BYTES {
        return Err(invalid("oversized match metadata"));
    }
    Template::parse(value)
}

fn passive_header(line: &str) -> bool {
    let mut tokens = line.split_whitespace();
    tokens.by_ref().take(3).eq(["Probe", "TCP", "NULL"])
        && tokens
            .next()
            .and_then(|token| delimited(token.strip_prefix('q')?))
            == Some(("", ""))
        && tokens.next().is_none()
}

fn valid_cpe_part(value: &str) -> bool {
    value
        .split_once(':')
        .is_some_and(|(part, _)| matches!(part, "a" | "o" | "h"))
}

fn valid_cpe(value: &str) -> bool {
    let mut components = value.split(':');
    if !matches!(components.next(), Some("a" | "o" | "h")) {
        return false;
    }
    let (Some(vendor), Some(product)) = (components.next(), components.next()) else {
        return false;
    };
    !vendor.is_empty()
        && !product.is_empty()
        && [vendor, product]
            .into_iter()
            .chain(components)
            .enumerate()
            .all(|(index, component)| index < 6 && valid_cpe_component(component.as_bytes()))
}

fn valid_cpe_component(mut component: &[u8]) -> bool {
    while let Some((byte, rest)) = component.split_first() {
        component = match byte {
            b'%' => match rest {
                [high, low, tail @ ..]
                    if high.is_ascii_hexdigit()
                        && low.is_ascii_hexdigit()
                        && (*high != b'0' || *low != b'0') =>
                {
                    tail
                }
                _ => return false,
            },
            b'.' | b'_' | b'~' | b'-' => rest,
            byte if byte.is_ascii_alphanumeric() => rest,
            _ => return false,
        };
    }
    true
}

fn delimited(text: &str) -> Option<(&str, &str)> {
    let (&delimiter, tail) = text.as_bytes().split_first()?;
    if !delimiter.is_ascii_punctuation() || delimiter == b'\\' {
        return None;
    }
    let mut escaped = false;
    for (index, &byte) in tail.iter().enumerate() {
        if !escaped && byte == delimiter {
            return Some((&text[1..index + 1], &text[index + 2..]));
        }
        escaped = !escaped && byte == b'\\';
    }
    None
}

fn nul_escapes(expression: &str) -> Cow<'_, str> {
    if !expression.contains(r"\0") {
        return Cow::Borrowed(expression);
    }
    let mut normalized = String::with_capacity(expression.len());
    let mut chars = expression.chars().peekable();
    while let Some(character) = chars.next() {
        if character != '\\' {
            normalized.push(character);
            continue;
        }
        normalized.push('\\');
        match chars.next() {
            Some('0') => {
                let mut value = 0;
                for _ in 0..2 {
                    let Some(digit) = chars.peek().and_then(|character| character.to_digit(8))
                    else {
                        break;
                    };
                    value = value * 8 + digit;
                    chars.next();
                }
                write!(normalized, "x{value:02x}").expect("writing to a string cannot fail");
            }
            Some(escaped) => normalized.push(escaped),
            None => {}
        }
    }
    Cow::Owned(normalized)
}

fn clean(bytes: &[u8]) -> String {
    bytes
        .iter()
        .copied()
        .filter(|&byte| byte.is_ascii_graphic() || byte == b' ')
        .take(256)
        .map(char::from)
        .collect()
}

fn syntax_error() -> io::Error {
    invalid("expected a passive match or softmatch rule with an m-delimited pattern")
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_tcp_match_rules_prefer_observed_captures() {
        let rules = RuleSet::parse(
            "softmatch example m|^ACME|i\nmatch echo m|^ACME-echo ([0-9.]+)|i p/Acme Echo/ v/$1/\n"
                .into(),
        )
        .unwrap();
        let service = rules.identify_tcp(b"ACME-echo 2.4\r\n").unwrap();
        assert_eq!(service.confidence, Confidence::Observed);
        assert_eq!(service.product.as_deref(), Some("Acme Echo"));
        assert_eq!(service.version.as_deref(), Some("2.4"));
        assert_eq!(
            rules.identify_tcp(b"ACME").unwrap().confidence,
            Confidence::Hint
        );
        assert!(RuleSet::parse("Probe TCP example q||".into()).is_err());
    }

    #[test]
    fn passive_directives_scope_port_exclusions_and_cap_wait() {
        let source = "Exclude T:9100-9102,U:5060\nProbe TCP NULL q||\ntotalwaitms 5000\ntcpwrappedms 2000\nmatch sample m|^Sample|\n";
        let rules = Arc::new(RuleSet::parse(source.into()).unwrap());
        let mut options = Options::parse(&["-sV".into(), "-p".into(), "9101".into()]).unwrap();
        options.service_rules = Some(Arc::clone(&rules));
        assert_eq!(rules.passive_wait(), Some(Duration::from_secs(1)));
        assert_eq!(rules.tcpwrapped_wait(), Some(Duration::from_secs(1)));
        assert!(options.has_service_exclusions());
        assert!(!options.service_allowed(Protocol::Tcp, 9101));
        assert!(options.service_allowed(Protocol::Udp, 9101));
        assert!(!options.service_allowed(Protocol::Udp, 5060));
        options.all_service_ports = true;
        assert!(options.service_allowed(Protocol::Tcp, 9101));
        assert!(options.service_allowed(Protocol::Udp, 5060));

        for invalid in [
            "Exclude T:80\nExclude U:53\nmatch sample m|^Sample|",
            "totalwaitms 200\nmatch sample m|^Sample|",
            "Probe TCP NULL q||\ntotalwaitms 0\nmatch sample m|^Sample|",
            "Probe TCP NULL q||\ntotalwaitms 200\ntotalwaitms 300\nmatch sample m|^Sample|",
            "tcpwrappedms 200\nmatch sample m|^Sample|",
            "Probe TCP NULL q||\ntcpwrappedms 0\nmatch sample m|^Sample|",
            "Probe TCP NULL q||\ntcpwrappedms 200\ntcpwrappedms 300\nmatch sample m|^Sample|",
        ] {
            assert!(RuleSet::parse(invalid.into()).is_err(), "{invalid}");
        }
    }

    #[test]
    fn passive_header_reports_version_metadata_and_cpe_uris() {
        let rules = RuleSet::parse(
            "Probe TCP NULL q||\n\
             softmatch lantern m|^LANTERN|\n\
             match lantern m|^LANTERN-([0-9.]+) at ([a-z.]+) \\[([^]]+)\\]| \
             p/Lantern Agent/ v/$1/ i/build $3/ h/$2/ o/Lantern OS/ d/gateway/ \
             cpe:/a:lantern:agent:$3/ cpe:/o:lantern:lantern_os:$1/a"
                .into(),
        )
        .unwrap();
        let service = rules
            .identify_tcp(b"LANTERN-2.7 at lamp.local [Build:R/2 #A]\r\n")
            .unwrap();
        assert_eq!(service.confidence, Confidence::Observed);
        assert_eq!(service.product.as_deref(), Some("Lantern Agent"));
        assert_eq!(service.version.as_deref(), Some("2.7"));
        let fingerprint = service.fingerprint.unwrap();
        assert_eq!(fingerprint.info.as_deref(), Some("build Build:R/2 #A"));
        assert_eq!(fingerprint.hostname.as_deref(), Some("lamp.local"));
        assert_eq!(fingerprint.os.as_deref(), Some("Lantern OS"));
        assert_eq!(fingerprint.device.as_deref(), Some("gateway"));
        assert_eq!(
            fingerprint.cpes,
            [
                "cpe:/a:lantern:agent:build%3ar%2f2_%23a",
                "cpe:/o:lantern:lantern_os:2.7"
            ]
        );
        let hint = rules.identify_tcp(b"LANTERN").unwrap();
        assert_eq!(hint.confidence, Confidence::Hint);
        assert!(hint.fingerprint.is_none());
    }

    #[test]
    fn rejects_active_headers_and_invalid_cpe_syntax() {
        let rule = "match lantern m|^LANTERN|";
        for header in [
            "Probe UDP NULL q||",
            "Probe TCP Banner q||",
            "Probe TCP NULL q| |",
            "Probe TCP NULL q|\\0|",
            "Probe TCP NULL q|| no-payload",
            "Probe TCP NULL q||\nProbe TCP NULL q||",
        ] {
            assert!(
                RuleSet::parse(format!("{header}\n{rule}")).is_err(),
                "{header}"
            );
        }
        for field in [
            "cpe:/unknown:lantern:agent/",
            "cpe:/a:lantern:/",
            "cpe:/a:lantern:agent:%00/",
            "cpe:/a:lantern:agent:%x/",
            "cpe:/a:lantern:agent:with?query/",
            "cpe:/a:lantern:agent/b",
            "i/first/ i/second/",
        ] {
            assert!(
                RuleSet::parse(format!("{rule} {field}")).is_err(),
                "{field}"
            );
        }
        let rules = RuleSet::parse(format!("{rule} cpe:/a:$1:agent/")).unwrap();
        assert!(
            rules
                .identify_tcp(b"LANTERN")
                .unwrap()
                .fingerprint
                .is_none()
        );
    }

    #[test]
    fn updating_cache_preserves_last_valid_rules() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("rules");
        let cache = dir.path().join("cache").join("service-matches");
        let first = "match fixture m|^hello| p/First/\n";
        let second = "match fixture m|^hello| p/Second/\n";
        fs::write(&source, first).unwrap();
        Options::update_service_matches(&source, &cache).unwrap();
        fs::write(&source, "invalid").unwrap();
        assert!(Options::update_service_matches(&source, &cache).is_err());
        assert_eq!(fs::read_to_string(&cache).unwrap(), first);
        fs::write(&source, second).unwrap();
        Options::update_service_matches(&source, &cache).unwrap();
        fs::remove_file(&source).unwrap();
        let rules = RuleSet::read(&cache).unwrap();
        assert_eq!(rules.source, second);
    }
}
