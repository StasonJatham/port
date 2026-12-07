use super::invalid;
use serde::Serialize;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::io;

const MIN_GROUPS: usize = 3;
const MIN_POINTS: u32 = 200;
const MIN_COVERAGE_PERCENT: u32 = 80;
const MIN_MATCH_PERCENT: f64 = 95.0;
const MIN_FAMILY_MARGIN: f64 = 5.0;
const MAX_CANDIDATES: usize = 5;

type Field<'a> = (&'a str, &'a str);

pub(super) struct Subject<'a> {
    fields: BTreeMap<Field<'a>, Option<&'a str>>,
    pub(super) ipv6: bool,
}

#[derive(Serialize)]
pub(super) struct OsMatch {
    family: String,
    evidence: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reference: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    score: Option<Score>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    candidates: Vec<OsCandidate>,
}

impl OsMatch {
    pub(super) fn unknown(evidence: &'static str) -> Self {
        Self {
            family: "unknown".into(),
            evidence,
            reference: None,
            score: None,
            candidates: Vec::new(),
        }
    }
}

#[derive(Serialize)]
struct OsCandidate {
    family: String,
    reference: String,
    score: Score,
}

#[derive(Default, Debug, Clone, Copy, Serialize)]
struct Score {
    matched_points: u32,
    compared_points: u32,
    observed_points: u32,
    compared_groups: usize,
}

impl Score {
    fn percent(self) -> f64 {
        f64::from(self.matched_points) * 100.0 / f64::from(self.compared_points)
    }

    fn compare(self, other: Self) -> Ordering {
        self.percent()
            .total_cmp(&other.percent())
            .then(self.compared_points.cmp(&other.compared_points))
    }
}

impl<'a> Subject<'a> {
    pub(super) fn parse(text: &'a str) -> io::Result<Self> {
        let text = text.trim();
        if !text.ends_with(')') {
            return Err(invalid("expected a saved Nmap OS subject fingerprint"));
        }
        let mut subject = Self {
            fields: BTreeMap::new(),
            ipv6: false,
        };
        let mut saw_scan = false;
        for line in text.split_terminator(')') {
            let (group, fields) = line
                .trim()
                .split_once('(')
                .filter(|(group, _)| identifier(group))
                .ok_or_else(|| invalid("invalid Nmap OS subject group"))?;
            if group == "SCAN" && std::mem::replace(&mut saw_scan, true) {
                return Err(invalid("expected one Nmap OS subject fingerprint"));
            }
            for entry in fields.split_terminator('%') {
                let (key, value) = attribute(entry.trim())?;
                if group == "SCAN" {
                    subject.ipv6 |= key == "E" && value == "6";
                } else {
                    subject
                        .fields
                        .entry((group, key))
                        .and_modify(|previous| {
                            if *previous != Some(value) {
                                *previous = None;
                            }
                        })
                        .or_insert(Some(value));
                }
            }
        }
        Ok(subject)
    }

    pub(super) fn classify(&self, database: &str) -> io::Result<OsMatch> {
        let mut records = database.split("\nFingerprint ");
        let header = records
            .next()
            .ok_or_else(|| invalid("missing Nmap OS MatchPoints"))?;
        let mut observations = BTreeMap::new();
        let mut groups = BTreeSet::new();
        let mut observed_points = 0;

        let weights = header
            .lines()
            .map(str::trim)
            .skip_while(|&line| line != "MatchPoints")
            .skip(1)
            .filter(|line| !line.is_empty() && !line.starts_with('#'));
        let mut weight_fields = BTreeSet::new();
        for line in weights {
            let (group, fields) = group_fields(line)?;
            for field in fields.split_terminator('%') {
                let (key, points) = attribute(field)?;
                let weight = points
                    .parse::<u16>()
                    .map_err(|_| invalid("invalid Nmap OS MatchPoints weight"))?;
                if !weight_fields.insert((group, key)) || weight_fields.len() > 256 {
                    return Err(invalid("invalid or duplicate Nmap OS MatchPoints field"));
                }
                if weight > 0
                    && let Some(Some(value)) = self.fields.get(&(group, key))
                {
                    observations.insert((group, key), (*value, u32::from(weight)));
                    observed_points += u32::from(weight);
                    if key != "R" {
                        groups.insert(group);
                    }
                }
            }
        }
        if weight_fields.is_empty() {
            return Err(invalid("missing Nmap OS MatchPoints"));
        }
        if observed_points < MIN_POINTS || groups.len() < MIN_GROUPS {
            return Ok(OsMatch::unknown("Insufficient weighted IPv4 observations"));
        }

        let mut families = BTreeMap::new();
        for record in records {
            let mut lines = record.lines();
            let name = lines.next().unwrap_or_default().trim();
            let mut score = Score {
                observed_points,
                ..Score::default()
            };
            let mut classes = BTreeSet::new();
            let mut compared = BTreeSet::new();
            let mut compared_groups = BTreeSet::new();
            for line in lines.map(str::trim) {
                if let Some(class) = line.strip_prefix("Class ") {
                    let family = class
                        .split('|')
                        .nth(1)
                        .map(str::trim)
                        .filter(|family| !family.is_empty())
                        .ok_or_else(|| invalid("invalid Nmap OS class"))?;
                    classes.insert(family);
                } else if !line.is_empty() && !line.starts_with('#') && !line.starts_with("CPE ") {
                    let (group, fields) = group_fields(line)?;
                    for field in fields.split_terminator('%') {
                        let (key, expression) = attribute(field)?;
                        if let Some(&(value, weight)) = observations.get(&(group, key)) {
                            if !compared.insert((group, key)) {
                                return Err(invalid("duplicate Nmap OS reference field"));
                            }
                            score.compared_points += weight;
                            if key != "R" {
                                compared_groups.insert(group);
                            }
                            if expression_matches(value, expression, group == "OPS" || key == "O") {
                                score.matched_points += weight;
                            }
                        }
                    }
                }
            }
            score.compared_groups = compared_groups.len();
            if score.compared_groups < MIN_GROUPS
                || score.compared_points < MIN_POINTS
                || score.compared_points * 100 < observed_points * MIN_COVERAGE_PERCENT
            {
                continue;
            }
            for family in classes {
                let entry = families
                    .entry(family.to_ascii_lowercase())
                    .or_insert((family, name, score));
                if score.compare(entry.2).is_gt() {
                    *entry = (family, name, score);
                }
            }
        }

        let mut ranked: Vec<_> = families.into_values().collect();
        ranked.sort_by(|a, b| b.2.compare(a.2));
        let Some(&(family, name, strongest)) = ranked.first() else {
            return Ok(OsMatch::unknown(
                "No reference fingerprint covers sufficient observations",
            ));
        };
        let mut result = if strongest.percent() < MIN_MATCH_PERCENT {
            OsMatch::unknown("No sufficiently close IPv4 OS reference match")
        } else if ranked
            .get(1)
            .is_some_and(|other| strongest.percent() - other.2.percent() < MIN_FAMILY_MARGIN)
        {
            OsMatch::unknown("Ambiguous IPv4 OS family match")
        } else {
            OsMatch {
                family: family.into(),
                evidence: "Saved IPv4 subject compared against upstream Nmap MatchPoints",
                reference: Some(name.into()),
                score: Some(strongest),
                candidates: Vec::new(),
            }
        };
        result.candidates = ranked
            .into_iter()
            .take(MAX_CANDIDATES)
            .map(|(family, reference, score)| OsCandidate {
                family: family.into(),
                reference: reference.into(),
                score,
            })
            .collect();
        Ok(result)
    }
}

fn identifier(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 16
        && text
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
}

fn group_fields(line: &str) -> io::Result<(&str, &str)> {
    line.strip_suffix(')')
        .and_then(|line| line.split_once('('))
        .filter(|(group, _)| identifier(group))
        .ok_or_else(|| invalid("invalid Nmap OS reference group"))
}

fn attribute(pair: &str) -> io::Result<(&str, &str)> {
    pair.split_once('=')
        .filter(|(key, value)| {
            identifier(key) && value.len() <= 1024 && value.bytes().all(|b| b.is_ascii_graphic())
        })
        .ok_or_else(|| invalid("invalid Nmap OS fingerprint attribute"))
}

fn expression_matches(value: &str, mut expression: &str, nested: bool) -> bool {
    loop {
        let mut bracketed = false;
        let split = expression.bytes().position(|byte| {
            if nested {
                match byte {
                    b'[' => bracketed = true,
                    b']' => bracketed = false,
                    _ => {}
                }
            }
            byte == b'|' && !bracketed
        });
        let alternative = &expression[..split.unwrap_or(expression.len())];
        if alternative_matches(value, alternative, nested) {
            return true;
        }
        let Some(split) = split else {
            return false;
        };
        expression = &expression[split + 1..];
    }
}

fn alternative_matches(mut value: &str, mut expression: &str, nested: bool) -> bool {
    if nested && expression.contains('[') {
        while let Some((prefix, remaining)) = expression.split_once('[') {
            let Some((range, suffix)) = remaining.split_once(']') else {
                return false;
            };
            let Some(rest) = value.strip_prefix(prefix) else {
                return false;
            };
            let hex_len = rest.bytes().take_while(u8::is_ascii_hexdigit).count();
            if hex_len == 0 || !expression_matches(&rest[..hex_len], range, false) {
                return false;
            }
            value = &rest[hex_len..];
            expression = suffix;
        }
        return value == expression;
    }
    if let Some(bound) = expression.strip_prefix('>') {
        hex_order(value, bound).is_some_and(Ordering::is_gt)
    } else if let Some(bound) = expression.strip_prefix('<') {
        hex_order(value, bound).is_some_and(Ordering::is_lt)
    } else if let Some((lower, upper)) = expression.split_once('-') {
        hex_order(value, lower).is_some_and(Ordering::is_ge)
            && hex_order(value, upper).is_some_and(Ordering::is_le)
    } else {
        value == expression || hex_order(value, expression).is_some_and(Ordering::is_eq)
    }
}

fn hex_order(left: &str, right: &str) -> Option<Ordering> {
    if left.is_empty()
        || right.is_empty()
        || !left
            .bytes()
            .chain(right.bytes())
            .all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let left = left.trim_start_matches('0');
    let right = right.trim_start_matches('0');
    Some(left.len().cmp(&right.len()).then_with(|| {
        left.bytes()
            .map(|b| b.to_ascii_uppercase())
            .cmp(right.bytes().map(|b| b.to_ascii_uppercase()))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATABASE: &str = "MatchPoints\nSEQ(SP=100%GCD=100)\nOPS(O1=80)\nWIN(W1=80)\nT5(R=100)\n\nFingerprint Alpha fixture\nClass Vendor | Linux | 1 | server\nSEQ(SP=10-20%GCD=1|2)\nOPS(O1=M[100-200]NW[3|4]ST11)\nWIN(W1=>FFFF)\nT5(R=N)\n\nFingerprint Beta fixture\nClass Other | Windows | 2 | server\nSEQ(SP=21-30%GCD=3)\nOPS(O1=M100ST11)\nWIN(W1=FFFF)\nT5(R=Y)\n";

    #[test]
    fn matches_weighted_subjects_and_rejects_sparse_or_ambiguous_evidence() {
        let linux =
            Subject::parse("SCAN(E=4)SEQ(SP=15%GCD=02)OPS(O1=M180NW4ST11)WIN(W1=10000)").unwrap();
        let matched = linux.classify(DATABASE).unwrap();
        assert_eq!(matched.family, "Linux");
        let score = matched.score.unwrap();
        assert_eq!(score.matched_points, 360);
        assert_eq!(score.compared_points, 360);
        assert_eq!(matched.candidates[0].family, "Linux");
        assert_eq!(matched.candidates[0].reference, "Alpha fixture");
        assert_eq!(matched.candidates[0].score.matched_points, 360);
        assert_eq!(matched.candidates[1].family, "Windows");
        let xml = r#"<nmaprun><host><os><osfingerprint fingerprint="SCAN(E=4)SEQ(SP=15%GCD=02)OPS(O1=M180NW4ST11)WIN(W1=10000)"/></os></host></nmaprun>"#;
        let input = super::super::xml_subject(xml).unwrap();
        let from_xml = Subject::parse(&input).unwrap().classify(DATABASE).unwrap();
        assert_eq!(from_xml.family, "Linux");
        assert_eq!(from_xml.score.unwrap().matched_points, score.matched_points);
        assert_eq!(
            Subject::parse("SEQ(SP=21%GCD=3)OPS(O1=M100ST11)WIN(W1=FFFF)")
                .unwrap()
                .classify(DATABASE)
                .unwrap()
                .family,
            "Windows"
        );
        assert_eq!(
            Subject::parse("SEQ(SP=15%GCD=2)T5(R=N)")
                .unwrap()
                .classify(DATABASE)
                .unwrap()
                .family,
            "unknown"
        );
        let ambiguous = DATABASE.replace(
            "Class Vendor | Linux | 1 | server",
            "Class Vendor | Linux | 1 | server\nClass Vendor | Other | 1 | server\nClass Vendor | B | 1 | server\nClass Vendor | C | 1 | server\nClass Vendor | D | 1 | server\nClass Vendor | E | 1 | server",
        );
        let ambiguous = linux.classify(&ambiguous).unwrap();
        assert_eq!(ambiguous.family, "unknown");
        assert_eq!(ambiguous.evidence, "Ambiguous IPv4 OS family match");
        assert!(ambiguous.score.is_none());
        assert_eq!(
            ambiguous
                .candidates
                .iter()
                .map(|candidate| (candidate.family.as_str(), candidate.score.matched_points))
                .collect::<Vec<_>>(),
            [
                ("B", 360),
                ("C", 360),
                ("D", 360),
                ("E", 360),
                ("Linux", 360)
            ]
        );
        let distant = Subject::parse("SEQ(SP=99%GCD=99)OPS(O1=M900ST11)WIN(W1=1)")
            .unwrap()
            .classify(DATABASE)
            .unwrap();
        assert_eq!(distant.family, "unknown");
        assert_eq!(
            distant.evidence,
            "No sufficiently close IPv4 OS reference match"
        );
        assert_eq!(distant.candidates.len(), 2);
        assert_eq!(distant.candidates[0].score.matched_points, 0);
        assert!(Subject::parse("SCAN(E=6)S1(P=...)").unwrap().ipv6);
        let repeated = Subject::parse("T1(R=Y%S=A)T1(R=N%S=A)T1(R=Y)").unwrap();
        assert_eq!(repeated.fields[&("T1", "R")], None);
        assert_eq!(repeated.fields[&("T1", "S")], Some("A"));
        assert!(Subject::parse("SCAN(E=4)T1(R=Y)SCAN(E=4)T2(R=N)").is_err());
    }
}
