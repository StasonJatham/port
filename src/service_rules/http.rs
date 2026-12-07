use super::{Rule, invalid};
use crate::report::Service;
use aho_corasick::{AhoCorasick, AhoCorasickKind};
use regex_automata::util::syntax;
use regex_syntax::hir::{Hir, HirKind};
use std::collections::BTreeMap;
use std::io;

#[derive(Debug)]
pub(super) struct HttpMatcher {
    rules: Vec<(Option<usize>, Rule)>,
    literals: AhoCorasick,
    pattern_count: usize,
}

impl HttpMatcher {
    pub(super) fn parse(source: &str) -> io::Result<Self> {
        let syntax = syntax::Config::new().unicode(false).utf8(false);
        let mut positions = BTreeMap::new();
        let mut literals = Vec::new();
        let mut rules = Vec::new();
        for line in source.lines() {
            let rule = Rule::parse(line)?;
            let hir = syntax::parse_with(rule.pattern.source(), &syntax)
                .map_err(|error| invalid(error.to_string()))?;
            let position = required_literal(&hir)
                .filter(|literal| literal.len() >= 4)
                .map(|literal| {
                    if let Some(position) = positions.get(literal) {
                        *position
                    } else {
                        let position = literals.len();
                        positions.insert(literal.to_vec(), position);
                        literals.push(literal.to_vec());
                        position
                    }
                });
            rules.push((position, rule));
        }
        rules.sort_by_key(|(_, rule)| rule.soft);
        let pattern_count = literals.len();
        let literals = AhoCorasick::builder()
            .kind(Some(AhoCorasickKind::ContiguousNFA))
            .build(literals)
            .map_err(|error| invalid(error.to_string()))?;
        Ok(Self {
            rules,
            literals,
            pattern_count,
        })
    }

    pub(super) fn identify(&self, response: &[u8]) -> Option<Service> {
        let mut found = vec![false; self.pattern_count];
        for hit in self.literals.find_overlapping_iter(response) {
            found[hit.pattern().as_usize()] = true;
        }
        self.rules
            .iter()
            .filter(|(position, _)| position.is_none_or(|position| found[position]))
            .find_map(|(_, rule)| rule.identify(response))
    }
}

fn required_literal(hir: &Hir) -> Option<&[u8]> {
    match hir.kind() {
        HirKind::Literal(literal) => Some(&literal.0),
        HirKind::Concat(parts) => parts
            .iter()
            .filter_map(required_literal)
            .max_by_key(|part| part.len()),
        HirKind::Capture(capture) => required_literal(&capture.sub),
        HirKind::Repetition(repeat) if repeat.min > 0 => required_literal(&repeat.sub),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_filter_keeps_optional_branches_and_first_match() {
        let matcher = HttpMatcher::parse(
            "match http m%^HTTP/(optional)?(?:alpha|bravo)[0-9]% p/First/\n\
             match http m|bravo[0-9]| p/Second/\n\
             softmatch http m|^HTTP/| p/Hint/\n",
        )
        .unwrap();
        let version = matcher.identify(b"HTTP/bravo9").unwrap();
        assert_eq!(version.product.as_deref(), Some("First"));
        let hint = matcher.identify(b"HTTP/unknown").unwrap();
        assert_eq!(hint.product.as_deref(), Some("Hint"));
        assert!(matcher.identify(b"other").is_none());
    }
}
