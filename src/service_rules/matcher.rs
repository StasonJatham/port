use super::template::{Captures, Template};
use super::{delimited, invalid, pattern};
use crate::report::{Confidence, Service, ServiceFingerprint};
use regex::bytes::{Regex, RegexBuilder};
use regex_automata::{Input, MatchKind, PatternID, PatternSet, meta, nfa::thompson, util::syntax};
use regex_syntax::hir::Hir;
use std::cell::Cell;
use std::io;

const MAX_UNINDEXED_RULES: usize = 64;
const INDEX_BATCH_RULES: usize = 256;
const MAX_REGEX_BYTES: usize = 128 * 1024;
const MAX_INDEX_BYTES: usize = 4 * 1024 * 1024;
const MAX_TEMPLATE_BYTES: usize = 128;
pub(super) const MAX_GREETING_BYTES: usize = 512;
pub(super) const MAX_COMPATIBILITY_RULES: usize = 256;
const MAX_COMPATIBILITY_SUBJECT_BYTES: usize = 4096;
const PCRE_LIMITS: &str = "(*NO_JIT)(*LIMIT_HEAP=64)(*LIMIT_DEPTH=128)(*LIMIT_MATCH=10000)";

#[derive(Debug)]
pub(super) struct Matcher {
    rules: Vec<Rule>,
    index: Vec<MatchBatch>,
}

#[derive(Debug)]
struct MatchBatch {
    linear: meta::Regex,
    compatibility: Vec<PatternID>,
}

#[derive(Debug)]
pub(super) struct Rule {
    name: String,
    pub(super) soft: bool,
    pub(super) pattern: Pattern,
    metadata: Metadata,
}

#[derive(Debug)]
pub(super) enum Pattern {
    Source(String),
    Compiled(Regex),
    Compatibility(pcre2::bytes::Regex),
}

pub(super) struct PatternValidator {
    linear: thompson::Compiler,
    compatibility: Cell<usize>,
}

impl Pattern {
    fn validator() -> thompson::Compiler {
        let mut compiler = thompson::NFA::compiler();
        compiler
            .configure(
                thompson::Config::new()
                    .nfa_size_limit(Some(MAX_REGEX_BYTES))
                    .utf8(false),
            )
            .syntax(syntax::Config::new().unicode(false).utf8(false));
        compiler
    }

    pub(super) fn prepare(&mut self, remaining: &mut usize) -> io::Result<Option<Hir>> {
        let Self::Source(source) = self else {
            return Err(invalid("service match rule is already prepared"));
        };
        let syntax = syntax::Config::new().unicode(false).utf8(false);
        let normalized = pattern::normalize(source);
        if let Ok(hir) = syntax::parse_with(&normalized, &syntax)
            && !pattern::uses_possessive_quantifier(&normalized)
        {
            return Ok(Some(hir));
        }
        if *remaining == 0 {
            return Err(invalid(
                "service match exceeds the compatibility regex limit",
            ));
        }
        if source.contains("(*") {
            return Err(invalid("service match contains unsupported regex controls"));
        }
        let regex = pcre2::bytes::RegexBuilder::new()
            .jit(false)
            .utf(false)
            .build(&format!("{PCRE_LIMITS}{source}"))
            .map_err(|error| invalid(format!("invalid byte regex: {error}")))?;
        *remaining -= 1;
        *self = Self::Compatibility(regex);
        Ok(None)
    }

    fn compile(source: &str) -> io::Result<Regex> {
        RegexBuilder::new(&pattern::normalize(source))
            .unicode(false)
            .size_limit(MAX_REGEX_BYTES)
            .dfa_size_limit(MAX_REGEX_BYTES)
            .build()
            .map_err(|error| invalid(format!("invalid byte regex: {error}")))
    }
}

impl PatternValidator {
    pub(super) fn new() -> Self {
        Self {
            linear: Pattern::validator(),
            compatibility: Cell::new(MAX_COMPATIBILITY_RULES),
        }
    }

    pub(super) fn reset(&self) {
        self.compatibility.set(MAX_COMPATIBILITY_RULES);
    }

    pub(super) fn supports(&self, mut pattern: Pattern) -> bool {
        let mut remaining = self.compatibility.get();
        match pattern.prepare(&mut remaining) {
            Ok(Some(hir)) => self.linear.build_from_hir(&hir).is_ok(),
            Ok(None) => {
                self.compatibility.set(remaining);
                true
            }
            Err(_) => false,
        }
    }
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

impl Matcher {
    pub(super) fn parse(source: &str) -> io::Result<Self> {
        let rules = source
            .lines()
            .enumerate()
            .map(|(line, rule)| Rule::parse(rule).map(|rule| (line + 1, rule)))
            .collect::<io::Result<Vec<_>>>()?;
        Self::build(rules)
    }

    pub(super) fn build(mut rules: Vec<(usize, Rule)>) -> io::Result<Self> {
        rules.sort_by_key(|(_, rule)| rule.soft);
        let mut remaining = MAX_COMPATIBILITY_RULES;
        let index = if rules.len() > MAX_UNINDEXED_RULES {
            let validator = Pattern::validator();
            let mut builder = meta::Regex::builder();
            builder.configure(
                meta::Config::new()
                    .match_kind(MatchKind::All)
                    .utf8_empty(false)
                    .which_captures(thompson::WhichCaptures::None)
                    .nfa_size_limit(Some(MAX_INDEX_BYTES))
                    .hybrid(false)
                    .dfa(false)
                    .onepass(false)
                    .backtrack(false),
            );
            rules
                .chunks_mut(INDEX_BATCH_RULES)
                .map(|batch| {
                    let mut compatibility = Vec::new();
                    let patterns = batch
                        .iter_mut()
                        .enumerate()
                        .map(|(id, (line, rule))| {
                            let expression =
                                rule.pattern.prepare(&mut remaining).map_err(|error| {
                                    invalid(format!("service match line {line}: {error}"))
                                })?;
                            if let Some(expression) = expression {
                                validator.build_from_hir(&expression).map_err(|error| {
                                    invalid(format!(
                                        "service match line {line}: invalid byte regex: {error}"
                                    ))
                                })?;
                                Ok(expression)
                            } else {
                                compatibility.push(PatternID::must(id));
                                Ok(Hir::fail())
                            }
                        })
                        .collect::<io::Result<Vec<_>>>()?;
                    let linear = builder.build_many_from_hir(&patterns).map_err(|error| {
                        invalid(format!("invalid service regex index: {error}"))
                    })?;
                    Ok(MatchBatch {
                        linear,
                        compatibility,
                    })
                })
                .collect::<io::Result<Vec<_>>>()?
        } else {
            for (line, rule) in &mut rules {
                rule.pattern
                    .prepare(&mut remaining)
                    .map_err(|error| invalid(format!("service match line {line}: {error}")))?;
                if let Pattern::Source(source) = &rule.pattern {
                    rule.pattern =
                        Pattern::Compiled(Pattern::compile(source).map_err(|error| {
                            invalid(format!("service match line {line}: {error}"))
                        })?);
                }
            }
            Vec::new()
        };
        let rules = rules.into_iter().map(|(_, rule)| rule).collect();
        Ok(Self { rules, index })
    }

    pub(super) fn identify(&self, greeting: &[u8]) -> Option<Service> {
        if self.index.is_empty() {
            return self.rules.iter().find_map(|rule| rule.identify(greeting));
        }
        let input = Input::new(greeting);
        let mut matches = PatternSet::new(INDEX_BATCH_RULES);
        self.index
            .iter()
            .zip(self.rules.chunks(INDEX_BATCH_RULES))
            .find_map(|(batch, rules)| {
                matches.clear();
                batch.linear.which_overlapping_matches(&input, &mut matches);
                for &id in &batch.compatibility {
                    matches.insert(id);
                }
                matches
                    .iter()
                    .find_map(|id| rules[id.as_usize()].identify(greeting))
            })
    }
}

impl Rule {
    pub(super) fn parse(line: &str) -> io::Result<Self> {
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
        let service = name.strip_prefix("ssl/").unwrap_or(name);
        if service.is_empty()
            || service.len() > 32
            || !service
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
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

        let prefix = match (flags.contains('i'), flags.contains('s')) {
            (true, true) => "(?is)",
            (true, false) => "(?i)",
            (false, true) => "(?s)",
            (false, false) => "",
        };
        let pattern = Pattern::Source(if prefix.is_empty() {
            expression.into()
        } else {
            format!("{prefix}{expression}")
        });
        let mut metadata = Metadata::default();
        metadata.parse_fields(rest[flags.len()..].trim_start())?;
        Ok(Self {
            name: name.into(),
            soft,
            pattern,
            metadata,
        })
    }

    pub(super) fn identify(&self, greeting: &[u8]) -> Option<Service> {
        let captures = match &self.pattern {
            Pattern::Source(source) => {
                Captures::Linear(Pattern::compile(source).ok()?.captures(greeting)?)
            }
            Pattern::Compiled(pattern) => Captures::Linear(pattern.captures(greeting)?),
            Pattern::Compatibility(pattern) => {
                if greeting.len() > MAX_COMPATIBILITY_SUBJECT_BYTES {
                    return None;
                }
                Captures::Compatibility(pattern.captures(greeting).ok()??)
            }
        };
        let render = |field: &Option<Template>| field.as_ref()?.render(&captures, false);
        let fingerprint = ServiceFingerprint {
            info: render(&self.metadata.info),
            hostname: render(&self.metadata.hostname),
            os: render(&self.metadata.os),
            device: render(&self.metadata.device),
            http_server: None,
            http_title: None,
            scripts: Default::default(),
            cpes: self
                .metadata
                .cpes
                .iter()
                .filter_map(|template| template.render(&captures, true))
                .filter(|value| valid_cpe(value))
                .map(|value| format!("cpe:/{value}"))
                .collect(),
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
            evidence: Some(clean(&greeting[..greeting.len().min(MAX_GREETING_BYTES)])),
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

fn valid_cpe_part(value: &str) -> bool {
    value
        .split_once(':')
        .is_some_and(|(part, _)| matches!(part, "a" | "o" | "h"))
}

fn valid_cpe(value: &str) -> bool {
    let mut components = value.split(':');
    let part = components.next();
    if !matches!(part, Some("a" | "o" | "h")) {
        return false;
    }
    let Some(vendor) = components.next() else {
        return false;
    };
    if vendor.is_empty() || !valid_cpe_component(vendor.as_bytes()) {
        return false;
    }
    let Some(product) = components.next() else {
        return part == Some("h");
    };
    !product.is_empty()
        && std::iter::once(product)
            .chain(components)
            .enumerate()
            .all(|(index, component)| index < 5 && valid_cpe_component(component.as_bytes()))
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

fn clean(bytes: &[u8]) -> String {
    bytes
        .iter()
        .copied()
        .filter(|&byte| byte.is_ascii_graphic() || byte == b' ')
        .take(256)
        .map(char::from)
        .collect()
}

pub(super) fn syntax_error() -> io::Error {
    invalid("expected a passive match or softmatch rule with an m-delimited pattern")
}

#[cfg(test)]
mod tests {
    use super::super::RuleSet;
    use super::*;
    use std::fmt::Write as _;

    #[test]
    fn indexed_rules_preserve_first_hard_match_and_capture_semantics() {
        let mut source = String::from(
            "softmatch hint m|^PROBE|i\n\
             match extended m|^PCRE\\xff([0-9.]+)=\\1$| p/Extended/ v/$1/ cpe:/a:example:extended:$1/\n\
             match linear m|^PCRE|\n\
             match possessive m%^LOCK a++(?:a|b)$%\n\
             match linearlock m|^LOCK aa+$|\n\
             match priority m|MARK\\0([0-9.]+)|ii p/First/ v/$1/\n",
        );
        for index in 0..INDEX_BATCH_RULES {
            writeln!(source, "match filler m|^fixture-{index}: ([0-9]+)| v/$1/").unwrap();
        }
        source.push_str("match fallback m|^PROBE.*MARK|is\n");
        let rules = RuleSet::parse(source).unwrap();
        assert_eq!(rules.passive.as_ref().unwrap().index.len(), 2);
        let priority = rules.identify_tcp(b"PROBE\nmark\x0022.4").unwrap();
        assert_eq!(priority.name, "priority");
        assert_eq!(priority.version.as_deref(), Some("22.4"));
        assert_eq!(priority.confidence, Confidence::Observed);
        let extended = rules.identify_tcp(b"PCRE\xff2.4=2.4").unwrap();
        assert_eq!(extended.version.as_deref(), Some("2.4"));
        assert_eq!(
            extended.fingerprint.unwrap().cpes,
            ["cpe:/a:example:extended:2.4"]
        );
        assert_eq!(
            rules.identify_tcp(b"PCRE\xff2.4=2.5").unwrap().name,
            "linear"
        );
        assert_eq!(rules.identify_tcp(b"LOCK aa").unwrap().name, "linearlock");
        assert_eq!(rules.identify_tcp(b"LOCK ab").unwrap().name, "possessive");
        assert_eq!(
            rules.identify_tcp(b"probe\nmarker").unwrap().name,
            "fallback"
        );
        assert_eq!(
            rules.identify_tcp(b"probe only").unwrap().confidence,
            Confidence::Hint
        );
        assert!(rules.identify_tcp(b"unrelated").is_none());
    }
}
