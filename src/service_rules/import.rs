use super::{
    HTTP_PROBE_HEADER, MAX_FILE_BYTES, MAX_HTTP_RULES, MAX_LINE_BYTES, MAX_PROBE_FILE_BYTES,
    MAX_REDIS_RULES, MAX_RULES, MAX_UDP_RULES, REDIS_PROBE_HEADER, Rule, RuleSet, active,
    http_match_line, invalid, passive_header, persist_rules, redis_match_line, udp::PROBES,
};
use crate::options::select;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use ureq::tls::TlsConfig;

const SERVICE_PROBES_URL: &str =
    "https://raw.githubusercontent.com/nmap/nmap/master/nmap-service-probes";

pub(super) fn update(
    cache: &Path,
    timeout: Duration,
    prepare_tcp: bool,
) -> io::Result<(RuleSet, (usize, usize))> {
    let source = download(SERVICE_PROBES_URL, MAX_PROBE_FILE_BYTES, timeout)?;
    install(&source, cache, prepare_tcp)
}

pub(super) fn download(url: &str, limit: usize, timeout: Duration) -> io::Result<String> {
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let tls = TlsConfig::builder()
        .unversioned_rustls_crypto_provider(Arc::new(provider))
        .build();
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .max_redirects(0)
        .tls_config(tls)
        .build()
        .new_agent();
    let mut response = agent.get(url).call().map_err(download_error)?;
    if response.status() != 200 {
        return Err(download_error(response.status()));
    }
    response
        .body_mut()
        .with_config()
        .limit(limit as u64)
        .read_to_string()
        .map_err(download_error)
}

fn download_error(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("could not download Nmap data: {error}"))
}

pub(super) fn install(
    source: &str,
    cache: &Path,
    prepare_tcp: bool,
) -> io::Result<(RuleSet, (usize, usize))> {
    let (rules, counts) = compile(source, prepare_tcp)?;
    persist_rules(cache, &rules.source)?;
    Ok((rules, counts))
}

pub(super) fn compile(source: &str, prepare_tcp: bool) -> io::Result<(RuleSet, (usize, usize))> {
    let (source, imported, unsupported) = passive_rules(source)?;
    Ok((
        RuleSet::parse_for(source, prepare_tcp)?,
        (imported, unsupported),
    ))
}

enum Section {
    Global,
    OtherProbe,
    Passive,
    Http,
    Redis,
    Reviewed(usize),
    Udp(usize),
}

#[derive(Default)]
struct ProbeSection<'a> {
    header: Option<&'a str>,
    ports: Option<(usize, &'a str)>,
    metadata: Vec<(usize, &'a str)>,
    matches: Vec<(usize, &'a str)>,
}

fn passive_rules(source: &str) -> io::Result<(String, usize, usize)> {
    let mut output = String::new();
    let mut section = Section::Global;
    let mut seen_passive = false;
    let mut seen_exclude = false;
    let mut seen_total_wait = false;
    let mut seen_wrap_wait = false;
    let mut http_ports = None;
    let mut https_ports = None;
    let mut http_matches = Vec::new();
    let mut redis = ProbeSection::default();
    let mut reviewed: [_; active::REVIEWED.len()] =
        std::array::from_fn(|_| ProbeSection::default());
    let mut udp_sections: [_; PROBES.len()] = std::array::from_fn(|_| ProbeSection::default());
    let mut imported = 0;
    let mut unsupported = 0;
    let validator = super::PatternValidator::new();

    for (index, line) in source.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let number = index + 1;
        let (directive, value) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        if directive == "Probe" {
            validator.reset();
        }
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
            "Probe" if value.starts_with("TCP GetRequest ") => {
                if line != HTTP_PROBE_HEADER.trim() {
                    return Err(invalid(format!("unsupported GetRequest at line {number}")));
                }
                section = Section::Http;
            }
            "Probe" if value.starts_with("TCP redis-server ") => {
                if line != REDIS_PROBE_HEADER.trim() || redis.header.replace(line).is_some() {
                    return Err(invalid(format!(
                        "unsupported or duplicate Redis probe at line {number}"
                    )));
                }
                section = Section::Redis;
            }
            "Probe" if let Some(tcp) = value.strip_prefix("TCP ") => {
                section = Section::OtherProbe;
                if let Some(index) = active::find_name(tcp)
                    && reviewed[index].header.is_none()
                    && active::request(tcp, index).is_some()
                {
                    reviewed[index].header = Some(line);
                    section = Section::Reviewed(index);
                }
            }
            "Probe" if let Some(value) = value.strip_prefix("UDP ") => {
                let name = value.split_whitespace().next();
                section = Section::OtherProbe;
                if let Some(index) = PROBES.iter().position(|probe| name == Some(probe.name)) {
                    if value != PROBES[index].header
                        || udp_sections[index].header.replace(line).is_some()
                    {
                        return Err(invalid(format!(
                            "unsupported or duplicate UDP inventory probe at line {number}"
                        )));
                    }
                    section = Section::Udp(index);
                }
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
            "ports" | "sslports" if matches!(section, Section::Http) => {
                let entry = if directive == "ports" {
                    &mut http_ports
                } else {
                    &mut https_ports
                };
                if entry.replace((number, line)).is_some() {
                    return Err(invalid(format!(
                        "duplicate GetRequest port list at line {number}"
                    )));
                }
            }
            "match" | "softmatch"
                if matches!(section, Section::Http)
                    && http_match_line(line)
                    && supported(line, &validator) =>
            {
                if http_matches.len() == MAX_HTTP_RULES {
                    return Err(invalid(format!(
                        "GetRequest import exceeds {MAX_HTTP_RULES} rules"
                    )));
                }
                http_matches.push((number, line));
            }
            "ports" if matches!(section, Section::Redis) => {
                if redis.ports.replace((number, line)).is_some() {
                    return Err(invalid(format!(
                        "duplicate Redis port list at line {number}"
                    )));
                }
            }
            "match" | "softmatch"
                if matches!(section, Section::Redis)
                    && redis_match_line(line)
                    && supported(line, &validator) =>
            {
                if redis.matches.len() == MAX_REDIS_RULES {
                    return Err(invalid(format!(
                        "Redis probe import exceeds {MAX_REDIS_RULES} rules"
                    )));
                }
                redis.matches.push((number, line));
            }
            "ports" if let Section::Reviewed(index) = section => {
                if reviewed[index].ports.replace((number, line)).is_some() {
                    return Err(invalid(format!(
                        "duplicate active probe ports at line {number}"
                    )));
                }
            }
            "sslports" | "rarity" | "totalwaitms" | "fallback"
                if let Section::Reviewed(index) = section =>
            {
                let metadata = &mut reviewed[index].metadata;
                if metadata.len() == 4 {
                    return Err(invalid(format!(
                        "too many active probe directives at line {number}"
                    )));
                }
                metadata.push((number, line));
            }
            "match" | "softmatch"
                if let Section::Reviewed(index) = section
                    && active::match_line(line)
                    && supported(line, &validator) =>
            {
                let matches = &mut reviewed[index].matches;
                if matches.len() == active::MAX_MATCHES {
                    return Err(invalid(format!(
                        "active probe import exceeds match limit at line {number}"
                    )));
                }
                matches.push((number, line));
            }
            "ports" if let Section::Udp(index) = section => {
                if udp_sections[index].ports.replace((number, line)).is_some() {
                    return Err(invalid(format!(
                        "duplicate UDP inventory port list at line {number}"
                    )));
                }
            }
            "rarity" | "fallback" if let Section::Udp(index) = section => {
                udp_sections[index].metadata.push((number, line));
            }
            "match" | "softmatch"
                if let Section::Udp(index) = section
                    && PROBES[index].allows_match(line)
                    && supported(line, &validator) =>
            {
                let matches = &mut udp_sections[index].matches;
                if matches.len() == MAX_UDP_RULES {
                    return Err(invalid(format!(
                        "UDP inventory probe import exceeds {MAX_UDP_RULES} rules"
                    )));
                }
                matches.push((number, line));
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
            "match" | "softmatch" if supported(line, &validator) => {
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
    if let Some((number, ports)) = http_ports {
        append_line(&mut output, HTTP_PROBE_HEADER.trim(), number)?;
        append_line(&mut output, ports, number)?;
        if let Some((number, ports)) = https_ports {
            append_line(&mut output, ports, number)?;
        }
        for (number, rule) in http_matches {
            append_line(&mut output, rule, number)?;
        }
    }
    for section in std::iter::once(redis).chain(reviewed).chain(udp_sections) {
        if let (Some(header), Some((number, ports))) = (section.header, section.ports) {
            append_line(&mut output, header, number)?;
            append_line(&mut output, ports, number)?;
            for (number, directive) in section.metadata {
                append_line(&mut output, directive, number)?;
            }
            for (number, rule) in section.matches {
                append_line(&mut output, rule, number)?;
            }
        }
    }
    Ok((output, imported, unsupported))
}

fn supported(line: &str, validator: &super::PatternValidator) -> bool {
    line.len() <= MAX_LINE_BYTES
        && Rule::parse(line).is_ok_and(|rule| validator.supports(rule.pattern))
}

fn append_line(output: &mut String, line: &str, number: usize) -> io::Result<()> {
    if line.len() > MAX_LINE_BYTES {
        return Err(invalid(format!(
            "service import line {number} exceeds 4 KiB"
        )));
    }
    if output.len() + line.len() + 1 > MAX_FILE_BYTES {
        return Err(invalid("service import exceeds 2 MiB"));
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
        assert_eq!((imported, unsupported), (3, 2));
        assert_eq!(
            output,
            "Exclude T:9161,U:9162\n\
             Probe TCP NULL q||\n\
             totalwaitms 35\n\
             softmatch lantern m|^Lantern|\n\
             match fixture m|^Lantern (?=alpha)|\n\
             match lantern m|^Lantern ([0-9.]+)|i p/Lantern Agent/ v/$1/\n\
             tcpwrappedms 12\n"
        );
        let rules = RuleSet::parse(output).unwrap();
        let matched = rules.identify_tcp(b"Lantern 1.2").unwrap();
        assert_eq!(matched.version.as_deref(), Some("1.2"));
        assert_eq!(
            rules.identify_tcp(b"Lantern alpha").unwrap().name,
            "fixture"
        );
        assert!(rules.identify_tcp(b"Active response").is_none());
    }

    #[test]
    fn imports_the_read_only_http_probe_and_its_upstream_ports() {
        let source = "Probe TCP NULL q||\nmatch fixture m|^hello|\n\
                      Probe TCP GetRequest q|GET / HTTP/1.0\\r\\n\\r\\n|\n\
                      sslports 443\nports 80,8080-8081\n\
                      Probe TCP Other q|test|\nports 99\n";
        let (output, _, _) = passive_rules(source).unwrap();
        let rules = RuleSet::parse(output).unwrap();
        use crate::service_rules::HttpTransport::{Plain, Tls};

        assert_eq!(rules.http_probe(80), Some(Plain));
        assert_eq!(rules.http_probe(8081), Some(Plain));
        assert_eq!(rules.http_probe(443), Some(Tls));
        assert_eq!(rules.http_probe(99), None);
        assert!(passive_rules(&source.replace("GET /", "ANY /")).is_err());
    }

    #[test]
    fn imports_the_exact_redis_probe_only_on_a_registered_inventory_port() {
        let source = r"Probe TCP NULL q||
match fixture m|^hello|
Probe TCP redis-server q|*1\r\n$4\r\ninfo\r\n|
ports 6379,6380,16379
sslports 6380,16379
match redis m|^Fixture|
match outside m|^Fixture outside|
";
        let (output, _, _) = passive_rules(source).unwrap();
        assert!(!output.contains("match outside"));
        let rules = RuleSet::parse(output).unwrap();
        assert!(rules.redis_probe(6379));
        assert!(!rules.redis_probe(16379));
        let (without_registered_port, _, _) =
            passive_rules(&source.replace("6379,6380,16379", "6380,16379")).unwrap();
        assert!(
            !RuleSet::parse(without_registered_port)
                .unwrap()
                .redis_probe(6379)
        );
        assert!(passive_rules(&source.replace("info", "ping")).is_err());
    }

    #[test]
    fn rejects_missing_or_empty_sections_and_invalid_metadata() {
        for source in [
            "Probe TCP NULL q|fixture|\nmatch sample m|^Sample|\n",
            "Probe TCP NULL q||\nmatch novel m|a(?=b|\n",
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
