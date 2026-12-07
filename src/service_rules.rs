use crate::options::Options;
use crate::report::{Confidence, Service};
use regex::bytes::{Captures, Regex, RegexBuilder};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Arc;

const MAX_FILE_BYTES: usize = 32 * 1024;
const MAX_RULES: usize = 64;
const MAX_LINE_BYTES: usize = 1024;
const MAX_TEMPLATE_BYTES: usize = 128;
const MAX_GREETING_BYTES: usize = 512;

#[derive(Debug)]
pub(crate) struct RuleSet {
    source: String,
    rules: Vec<Rule>,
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
    product: Option<String>,
    version: Option<String>,
}

impl Options {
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
    fn read(path: &Path) -> io::Result<Self> {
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
        for (index, line) in source.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if rules.len() == MAX_RULES || line.len() > MAX_LINE_BYTES {
                return Err(invalid(
                    "service match rules exceed the count or line length limit",
                ));
            }
            let rule = Rule::parse(line)
                .map_err(|error| invalid(format!("service match line {}: {error}", index + 1)))?;
            rules.push(rule);
        }
        if rules.is_empty() {
            return Err(invalid("service match file has no rules"));
        }
        rules.sort_by_key(|rule| rule.soft);
        Ok(Self { source, rules })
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

        let pattern = RegexBuilder::new(expression)
            .unicode(false)
            .case_insensitive(flags.contains('i'))
            .dot_matches_new_line(flags.contains('s'))
            .size_limit(128 * 1024)
            .dfa_size_limit(128 * 1024)
            .build()
            .map_err(|error| invalid(format!("invalid byte regex: {error}")))?;
        let mut rule = Self {
            name: name.into(),
            soft,
            pattern,
            product: None,
            version: None,
        };
        let mut rest = rest[flags.len()..].trim_start();
        while !rest.is_empty() {
            let (field, tail) = if let Some(tail) = rest.strip_prefix('p') {
                (&mut rule.product, tail)
            } else if let Some(tail) = rest.strip_prefix('v') {
                (&mut rule.version, tail)
            } else {
                return Err(invalid("match metadata accepts only p and v"));
            };
            let (value, tail) = delimited(tail).ok_or_else(syntax_error)?;
            if field.is_some() || value.len() > MAX_TEMPLATE_BYTES {
                return Err(invalid("duplicate or oversized match metadata"));
            }
            if !tail.is_empty() && !tail.starts_with(char::is_whitespace) {
                return Err(syntax_error());
            }
            *field = Some(value.into());
            rest = tail.trim_start();
        }
        Ok(rule)
    }

    fn identify(&self, greeting: &[u8]) -> Option<Service> {
        let captures = self.pattern.captures(greeting)?;
        Some(Service {
            name: self.name.clone(),
            confidence: if self.soft {
                Confidence::Hint
            } else {
                Confidence::Observed
            },
            product: self
                .product
                .as_deref()
                .and_then(|value| expand(&captures, value)),
            version: self
                .version
                .as_deref()
                .and_then(|value| expand(&captures, value)),
            evidence: Some(clean(greeting)),
        })
    }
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

fn expand(captures: &Captures<'_>, value: &str) -> Option<String> {
    let mut expanded = Vec::new();
    captures.expand(value.as_bytes(), &mut expanded);
    let value = clean(&expanded);
    (!value.is_empty()).then_some(value)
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
