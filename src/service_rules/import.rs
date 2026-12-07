use super::{MAX_FILE_BYTES, MAX_LINE_BYTES, MAX_RULES, Pattern, Rule, invalid, passive_header};
use crate::options::select;
use std::io;

enum Section {
    Global,
    OtherProbe,
    Passive,
}

pub(super) fn passive_rules(source: &str) -> io::Result<(String, usize, usize)> {
    let mut output = String::new();
    let mut section = Section::Global;
    let mut seen_passive = false;
    let mut seen_exclude = false;
    let mut seen_total_wait = false;
    let mut seen_wrap_wait = false;
    let mut imported = 0;
    let mut unsupported = 0;
    let validator = Pattern::validator();

    for (index, line) in source.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let number = index + 1;
        let (directive, value) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        match directive {
            "Probe" if passive_header(line) => {
                if seen_passive {
                    return Err(invalid(format!(
                        "duplicate TCP NULL section at line {number}"
                    )));
                }
                seen_passive = true;
                section = Section::Passive;
                append_line(&mut output, "Probe TCP NULL q||", number)?;
            }
            "Probe" => section = Section::OtherProbe,
            "Exclude" => {
                if seen_exclude
                    || !matches!(section, Section::Global)
                    || line.len() > MAX_LINE_BYTES
                    || select(value.trim(), true, true).is_err()
                {
                    return Err(invalid(format!("invalid global Exclude at line {number}")));
                }
                seen_exclude = true;
                append_line(&mut output, line, number)?;
            }
            _ if !matches!(section, Section::Passive) => {}
            "totalwaitms" | "tcpwrappedms" => {
                let seen = if directive == "totalwaitms" {
                    &mut seen_total_wait
                } else {
                    &mut seen_wrap_wait
                };
                if *seen || !value.trim().parse::<u32>().is_ok_and(|value| value > 0) {
                    return Err(invalid(format!("invalid TCP NULL timing at line {number}")));
                }
                *seen = true;
                append_line(&mut output, line, number)?;
            }
            "match" | "softmatch"
                if line.len() <= MAX_LINE_BYTES
                    && Rule::parse(line)
                        .is_ok_and(|rule| validator.build(rule.pattern.source()).is_ok()) =>
            {
                if imported == MAX_RULES {
                    return Err(invalid(format!("passive import exceeds {MAX_RULES} rules")));
                }
                append_line(&mut output, line, number)?;
                imported += 1;
            }
            _ => unsupported += 1,
        }
    }
    if !seen_passive {
        return Err(invalid("no empty TCP NULL section found"));
    }
    if imported == 0 {
        return Err(invalid("TCP NULL section has no supported service rules"));
    }
    Ok((output, imported, unsupported))
}

fn append_line(output: &mut String, line: &str, number: usize) -> io::Result<()> {
    if line.len() > MAX_LINE_BYTES {
        return Err(invalid(format!(
            "passive import line {number} exceeds 4 KiB"
        )));
    }
    if output.len() + line.len() + 1 > MAX_FILE_BYTES {
        return Err(invalid("passive import exceeds 1 MiB"));
    }
    output.push_str(line);
    output.push('\n');
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service_rules::RuleSet;

    #[test]
    fn extracts_only_passive_rules_in_original_order() {
        let source = "# synthetic fixtures\n\
                      Exclude T:9161,U:9162\n\
                      Probe UDP Example q|active fixture|\n\
                      match outside m|^Active response|\n\
                      Probe TCP NULL q!!\n\
                      totalwaitms 35\n\
                      softmatch lantern m|^Lantern|\n\
                      match fixture m|^Lantern (?=alpha)|\n\
                      match fixture m|^Lantern-hw| cpe:/bad:local:device/\n\
                      fallback Fixture\n\
                      match lantern m|^Lantern ([0-9.]+)|i p/Lantern Agent/ v/$1/\n\
                      tcpwrappedms 12\n\
                      Probe TCP Example q|Read fixture|\n\
                      match outside m|^Another active response|\n";
        let (output, imported, unsupported) = passive_rules(source).unwrap();
        assert_eq!((imported, unsupported), (2, 3));
        assert_eq!(
            output,
            "Exclude T:9161,U:9162\n\
             Probe TCP NULL q||\n\
             totalwaitms 35\n\
             softmatch lantern m|^Lantern|\n\
             match lantern m|^Lantern ([0-9.]+)|i p/Lantern Agent/ v/$1/\n\
             tcpwrappedms 12\n"
        );
        let rules = RuleSet::parse(output).unwrap();
        let matched = rules.identify_tcp(b"Lantern 1.2").unwrap();
        assert_eq!(matched.version.as_deref(), Some("1.2"));
        assert!(rules.identify_tcp(b"Active response").is_none());
    }

    #[test]
    fn rejects_missing_or_empty_sections_and_invalid_metadata() {
        for source in [
            "Probe TCP NULL q|fixture|\nmatch sample m|^Sample|\n",
            "Probe TCP NULL q||\nmatch novel m|a(?=b)|\n",
            "Probe TCP NULL q||\nProbe TCP NULL q!!\nmatch sample m|^Sample|\n",
            "Exclude invalid\nProbe TCP NULL q||\nmatch sample m|^Sample|\n",
            "Exclude T:91\nExclude U:92\nProbe TCP NULL q||\nmatch sample m|^Sample|\n",
            "Probe TCP NULL q||\nExclude T:91\nmatch sample m|^Sample|\n",
            "Probe TCP NULL q||\ntotalwaitms 5\ntotalwaitms 6\nmatch sample m|^Sample|\n",
            "Probe TCP NULL q||\ntcpwrappedms 0\nmatch sample m|^Sample|\n",
        ] {
            assert!(passive_rules(source).is_err());
        }
    }

    #[test]
    fn applies_limits_to_extracted_rules() {
        let overlong = "x".repeat(MAX_LINE_BYTES);
        let source = format!(
            "Probe TCP Outside q|fixture|\n{overlong}\n\
             Probe TCP NULL q||\nmatch overlong m|{overlong}|\nmatch sample m|^Sample|\n"
        );
        let (_, imported, unsupported) = passive_rules(&source).unwrap();
        assert_eq!((imported, unsupported), (1, 1));

        let mut existing = "x".repeat(MAX_FILE_BYTES - 1);
        assert!(append_line(&mut existing, "x", 1).is_err());
        let excess_rules = format!(
            "Probe TCP NULL q||\n{}",
            "match x m|^x|\n".repeat(MAX_RULES + 1)
        );
        assert!(passive_rules(&excess_rules).is_err());
    }
}
