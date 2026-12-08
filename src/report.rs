use crate::metrics::Outcomes;
use crate::request::ScanRequest;
pub use crate::service_rules::nse::Output as NseHttpTitle;
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PortState {
    Open,
    Closed,
    Filtered,
    #[serde(rename = "open|filtered")]
    OpenFiltered,
    Inconclusive,
}

impl PortState {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
            Self::Filtered => "filtered",
            Self::OpenFiltered => "open|filtered",
            Self::Inconclusive => "inconclusive",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Hint,
    Observed,
}

#[derive(Clone, Debug, Serialize)]
pub struct Service {
    pub name: String,
    pub confidence: Confidence,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<Box<ServiceFingerprint>>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ServiceFingerprint {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub info: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_title: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub scripts: BTreeMap<String, NseHttpTitle>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cpes: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    pub address: IpAddr,
    pub protocol: Protocol,
    pub port: u16,
    pub state: PortState,
    pub reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<Service>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Running,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Coverage {
    pub total: usize,
    pub attempted: usize,
    pub completed: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct ReportError {
    pub message: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct HostDiagnostic {
    pub address: IpAddr,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<OsHint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nmap_os_reference: Option<NmapOsReference>,
    #[serde(skip_serializing)]
    pub tcp_fingerprint: Option<TcpFingerprint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<TraceRoute>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NmapOsReference {
    pub family: String,
    pub vendors: Vec<String>,
    pub device_types: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct OsHint {
    pub family: String,
    pub evidence: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct TcpFingerprint {
    pub port: u16,
    pub send_mss: u32,
    pub timestamps: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sack: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_scale: Option<u8>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TraceRoute {
    pub hops: Vec<TraceHop>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TraceHop {
    pub number: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScanReport {
    pub schema_version: u8,
    pub target: String,
    pub addresses: Vec<IpAddr>,
    pub status: Status,
    pub elapsed_ms: u64,
    pub coverage: Coverage,
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub host_diagnostics: Vec<HostDiagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ReportError>,
}

pub struct ScanPerformance {
    pub(crate) outcomes: Outcomes,
    pub(crate) elapsed_us: Option<u64>,
    pub(crate) discovery_us: Option<u64>,
    pub(crate) cpu_us: Option<u64>,
    pub(crate) peak_rss_bytes: Option<u64>,
}

#[derive(Clone, Copy)]
pub struct TextOutput {
    pub show_reasons: bool,
    pub verbose: bool,
}

#[derive(Serialize)]
struct CliStats {
    outcomes: Outcomes,
    discovery_us: Option<u64>,
    discovery_ports_per_second: Option<f64>,
    process_cpu_us: Option<u64>,
    process_peak_rss_bytes: Option<u64>,
}

#[derive(Serialize)]
struct CliReport<'a> {
    #[serde(flatten)]
    report: &'a ScanReport,
    stats: CliStats,
}

impl ScanReport {
    pub fn new(request: &ScanRequest) -> Self {
        Self {
            schema_version: 1,
            target: request.target.clone(),
            addresses: request.addresses.clone(),
            status: Status::Running,
            elapsed_ms: 0,
            coverage: Coverage {
                total: request.addresses.len()
                    * (request.options.tcp.len() + request.options.udp.len()),
                ..Coverage::default()
            },
            findings: Vec::new(),
            host_diagnostics: Vec::new(),
            error: None,
        }
    }

    pub fn finish(&mut self, result: Result<(), String>, cancelled: bool, elapsed: Duration) {
        self.elapsed_ms = elapsed.as_millis() as u64;
        self.sort();
        self.status = match result {
            Err(message) => {
                self.error = Some(ReportError { message });
                Status::Failed
            }
            Ok(()) if cancelled => Status::Cancelled,
            Ok(()) => Status::Completed,
        };
    }

    pub fn sort(&mut self) {
        self.findings
            .sort_unstable_by_key(|row| (row.address, row.protocol, row.port));
    }

    pub fn write(&self, out: impl Write, json: bool) -> io::Result<()> {
        self.write_with_reasons(out, json, false)
    }

    pub fn write_with_reasons(
        &self,
        out: impl Write,
        json: bool,
        show_reasons: bool,
    ) -> io::Result<()> {
        self.write_with_performance(out, json, show_reasons, None)
    }

    pub fn write_with_performance(
        &self,
        out: impl Write,
        json: bool,
        show_reasons: bool,
        performance: Option<&ScanPerformance>,
    ) -> io::Result<()> {
        self.write_with_options(
            out,
            json,
            TextOutput {
                show_reasons,
                verbose: true,
            },
            performance,
        )
    }

    pub fn write_with_options(
        &self,
        mut out: impl Write,
        json: bool,
        text: TextOutput,
        performance: Option<&ScanPerformance>,
    ) -> io::Result<()> {
        if json {
            if let Some(performance) = performance {
                serde_json::to_writer(
                    &mut out,
                    &CliReport {
                        report: self,
                        stats: CliStats {
                            outcomes: performance.outcomes,
                            discovery_us: performance.discovery_us,
                            discovery_ports_per_second: self.discovery_rate(performance),
                            process_cpu_us: performance.cpu_us,
                            process_peak_rss_bytes: performance.peak_rss_bytes,
                        },
                    },
                )?;
            } else {
                serde_json::to_writer(&mut out, self)?;
            }
            return writeln!(out);
        }

        self.write_text(&mut out, text, performance, true)
    }

    pub(crate) fn visible_findings(
        &self,
        text: TextOutput,
    ) -> impl Iterator<Item = &Finding> + Clone {
        self.findings.iter().filter(move |row| {
            text.show_reasons || matches!(row.state, PortState::Open | PortState::Closed)
        })
    }

    pub(crate) fn write_text(
        &self,
        out: &mut impl Write,
        text: TextOutput,
        performance: Option<&ScanPerformance>,
        include_error: bool,
    ) -> io::Result<()> {
        writeln!(out, "Scan for {}", display_safe(&self.target))?;
        let visible = self.visible_findings(text);
        let reason_width = text.show_reasons.then(|| {
            visible
                .clone()
                .map(|row| row.reason.len())
                .max()
                .unwrap_or_default()
                .max("REASON".len())
        });
        let width = visible
            .clone()
            .map(|row| row.address.to_string().len())
            .max();
        if let Some(width) = width {
            let width = width.max("ADDRESS".len());
            write!(out, "{:<width$} {:<10} {:<14} ", "ADDRESS", "PORT", "STATE")?;
            if let Some(width) = reason_width {
                write!(out, "{:<width$} ", "REASON")?;
            }
            writeln!(out, "SERVICE")?;
        }
        let width = width.unwrap_or_default().max("ADDRESS".len());
        for row in visible {
            let port = format!("{}/{}", row.port, row.protocol.label());
            let service = service_text(row);
            write!(
                out,
                "{:<width$} {port:<10} {:<14} ",
                row.address.to_string(),
                row.state.label()
            )?;
            if let Some(width) = reason_width {
                write!(out, "{:<width$} ", row.reason)?;
            }
            writeln!(out, "{service}")?;
            finding_details(row, |label, value| {
                if label.is_empty() {
                    writeln!(out, "    {}", display_safe(value))
                } else {
                    writeln!(out, "  {}  {}", display_safe(label), display_safe(value))
                }
            })?;
        }
        let (summary, stats) = self.summary(performance);
        writeln!(out, "\n{summary}")?;
        if let Some(stats) = stats {
            writeln!(out, "{stats}")?;
        }
        if include_error && let Some(error) = &self.error {
            writeln!(out, "  {}", display_safe(&error.message))?;
        }
        self.write_host_diagnostics(out, text)
    }

    pub(crate) fn summary(
        &self,
        performance: Option<&ScanPerformance>,
    ) -> (String, Option<String>) {
        use std::fmt::Write as _;

        let open = performance.map_or_else(
            || {
                self.findings
                    .iter()
                    .filter(|row| row.state == PortState::Open)
                    .count()
            },
            |stats| stats.outcomes.open,
        );
        let elapsed = performance
            .and_then(|stats| stats.elapsed_us)
            .map(Duration::from_micros)
            .unwrap_or_else(|| Duration::from_millis(self.elapsed_ms));
        let mut summary = format!(
            "{:?} · {} · {}/{} ports checked · {open} open",
            self.status,
            compact_duration(elapsed),
            self.coverage.completed,
            self.coverage.total,
        );
        let performance = performance.and_then(|stats| {
            let _ = write!(summary, " · {} closed", stats.outcomes.closed);
            if stats.outcomes.uncertain > 0 {
                let _ = write!(summary, " · {} uncertain", stats.outcomes.uncertain);
            }
            let mut measures = Vec::new();
            if let Some(rate) = self.discovery_rate(stats) {
                measures.push(format!("{rate:.1} ports/s discovery"));
            }
            if let Some(cpu_us) = stats.cpu_us {
                measures.push(format!(
                    "CPU {}",
                    compact_duration(Duration::from_micros(cpu_us))
                ));
            }
            if let Some(bytes) = stats.peak_rss_bytes {
                measures.push(format!(
                    "Peak RSS {:.1} MiB",
                    bytes as f64 / (1024.0 * 1024.0)
                ));
            }
            (!measures.is_empty()).then(|| format!("Performance · {}", measures.join(" · ")))
        });
        (summary, performance)
    }

    pub(crate) fn write_host_diagnostics(
        &self,
        out: &mut impl Write,
        text: TextOutput,
    ) -> io::Result<()> {
        if !text.verbose {
            return Ok(());
        }

        for diagnostic in &self.host_diagnostics {
            if diagnostic.os.is_none()
                && diagnostic.nmap_os_reference.is_none()
                && diagnostic.tcp_fingerprint.is_none()
                && diagnostic.route.is_none()
            {
                continue;
            }
            writeln!(out, "\nHost {}", diagnostic.address)?;
            if let Some(os) = &diagnostic.os {
                let mut evidence = os.evidence.split(". ");
                writeln!(
                    out,
                    "  OS hint          {} · {}",
                    display_safe(&os.family),
                    display_safe(evidence.next().unwrap_or_default()),
                )?;
                if text.show_reasons {
                    for observation in evidence {
                        writeln!(out, "    {}", display_safe(observation))?;
                    }
                }
            }
            if let Some(reference) = &diagnostic.nmap_os_reference {
                writeln!(
                    out,
                    "  Nmap reference   {}",
                    display_safe(&reference.family)
                )?;
            }
            if let Some(tcp) = &diagnostic.tcp_fingerprint {
                write!(
                    out,
                    "  TCP fingerprint  {}/tcp · send MSS {} · timestamps {}",
                    tcp.port,
                    tcp.send_mss,
                    on_off(tcp.timestamps)
                )?;
                if let Some(sack) = tcp.sack {
                    write!(out, " · SACK {}", on_off(sack))?;
                }
                if let Some(scale) = tcp.window_scale {
                    write!(out, " · scale {scale}")?;
                }
                writeln!(out)?;
            }
            if let Some(route) = &diagnostic.route {
                writeln!(out, "  Route")?;
                for hop in &route.hops {
                    if let Some(address) = hop.address {
                        write!(out, "    {:>2}  {address}", hop.number)?;
                        if let Some(rtt) = hop.rtt_ms {
                            write!(out, "  {rtt:.3} ms")?;
                        }
                        writeln!(out)?;
                    } else {
                        writeln!(out, "    {:>2}  *", hop.number)?;
                    }
                }
                if let Some(notice) = &route.notice {
                    writeln!(out, "    {}", display_safe(notice))?;
                }
            }
        }
        Ok(())
    }

    fn discovery_rate(&self, performance: &ScanPerformance) -> Option<f64> {
        performance
            .discovery_us
            .map(|elapsed| self.coverage.completed as f64 * 1_000_000.0 / elapsed.max(1) as f64)
    }

    pub fn write_file(&self, path: &Path, json: bool) -> io::Result<()> {
        self.write_file_with_reasons(path, json, false)
    }

    pub fn write_file_with_reasons(
        &self,
        path: &Path,
        json: bool,
        show_reasons: bool,
    ) -> io::Result<()> {
        self.write_file_with_performance(path, json, show_reasons, None)
    }

    pub fn write_file_with_performance(
        &self,
        path: &Path,
        json: bool,
        show_reasons: bool,
        performance: Option<&ScanPerformance>,
    ) -> io::Result<()> {
        self.write_file_with_options(
            path,
            json,
            TextOutput {
                show_reasons,
                verbose: true,
            },
            performance,
        )
    }

    pub fn write_file_with_options(
        &self,
        path: &Path,
        json: bool,
        text: TextOutput,
        performance: Option<&ScanPerformance>,
    ) -> io::Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        let mut out = io::BufWriter::new(temp.as_file_mut());
        self.write_with_options(&mut out, json, text, performance)?;
        out.flush()?;
        drop(out);
        temp.persist(path)?;
        Ok(())
    }
}

pub(crate) fn service_text(row: &Finding) -> String {
    let mut service = String::new();
    if let Some(detail) = &row.service {
        service.push_str(&display_safe(&detail.name));
        if detail.confidence == Confidence::Hint {
            service.push_str(" (hint)");
        }
        for value in [
            detail.product.as_ref(),
            detail.version.as_ref(),
            detail.evidence.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            service.push(' ');
            service.push_str(&display_safe(value));
        }
    }
    service
}

pub(crate) fn finding_details(
    row: &Finding,
    mut visit: impl FnMut(&str, &str) -> io::Result<()>,
) -> io::Result<()> {
    if let Some(fingerprint) = row
        .service
        .as_ref()
        .and_then(|service| service.fingerprint.as_deref())
    {
        for (label, value) in [
            ("Info", fingerprint.info.as_deref()),
            ("Hostname", fingerprint.hostname.as_deref()),
            ("Service OS", fingerprint.os.as_deref()),
            ("Device", fingerprint.device.as_deref()),
            (
                "HTTP server",
                fingerprint.http_server.as_deref().filter(|header| {
                    row.service
                        .as_ref()
                        .and_then(|service| service.product.as_deref())
                        != Some(*header)
                }),
            ),
            ("HTTP title", fingerprint.http_title.as_deref()),
        ] {
            if let Some(value) = value {
                visit(label, value)?;
            }
        }
        for cpe in &fingerprint.cpes {
            visit("CPE", cpe)?;
        }
        for (id, script) in &fingerprint.scripts {
            let mut lines = script.error.as_deref().unwrap_or(&script.text).split('\n');
            visit(id, lines.next().unwrap_or_default())?;
            for line in lines {
                visit("", line)?;
            }
        }
    }
    Ok(())
}

fn compact_duration(duration: Duration) -> String {
    if duration.as_secs() > 0 {
        format!("{}.{:03} s", duration.as_secs(), duration.subsec_millis())
    } else if duration.as_millis() > 0 {
        format!("{} ms", duration.as_millis())
    } else {
        format!("{} µs", duration.as_micros())
    }
}

fn on_off(enabled: bool) -> &'static str {
    if enabled { "on" } else { "off" }
}

pub(crate) fn display_safe(value: &str) -> String {
    value
        .chars()
        .filter(|ch| {
            !ch.is_control() && !matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_footer_groups_performance_and_host_evidence() {
        let address = IpAddr::from([127, 0, 0, 1]);
        let mut report = ScanReport::new(&ScanRequest {
            target: address.to_string(),
            addresses: vec![address],
            options: crate::options::Options::parse(&[]).unwrap(),
        });
        report.finish(Ok(()), false, Duration::from_millis(4824));
        report.coverage = Coverage {
            total: 34,
            attempted: 34,
            completed: 34,
        };
        let evidence = "OS metadata from Nmap service fingerprints. 22/tcp reported Linux";
        report.host_diagnostics.push(HostDiagnostic {
            address,
            os: Some(OsHint {
                family: "Linux".into(),
                evidence: evidence.into(),
            }),
            nmap_os_reference: None,
            tcp_fingerprint: Some(TcpFingerprint {
                port: 22,
                send_mss: 1440,
                timestamps: true,
                sack: Some(true),
                window_scale: Some(9),
            }),
            route: Some(TraceRoute {
                hops: vec![TraceHop {
                    number: 1,
                    address: Some(address),
                    rtt_ms: Some(0.5),
                }],
                notice: None,
            }),
        });
        let performance = ScanPerformance {
            outcomes: Outcomes {
                open: 2,
                closed: 32,
                uncertain: 0,
            },
            elapsed_us: Some(4_824_000),
            discovery_us: Some(4_000_000),
            cpu_us: Some(127_000),
            peak_rss_bytes: Some(6 * 1024 * 1024),
        };
        let render = |json, show_reasons, verbose| {
            let mut output = Vec::new();
            report
                .write_with_options(
                    &mut output,
                    json,
                    TextOutput {
                        show_reasons,
                        verbose,
                    },
                    Some(&performance),
                )
                .unwrap();
            String::from_utf8(output).unwrap()
        };
        let footer = concat!(
            "\nCompleted · 4.824 s · 34/34 ports checked · 2 open · 32 closed\n",
            "Performance · 8.5 ports/s discovery · CPU 127 ms · Peak RSS 6.0 MiB\n"
        );
        assert!(render(false, false, false).ends_with(footer));
        let verbose = render(false, false, true);
        assert!(verbose.contains(footer));
        assert!(verbose.contains(concat!(
            "\nHost 127.0.0.1\n",
            "  OS hint          Linux · OS metadata from Nmap service fingerprints\n",
            "  TCP fingerprint  22/tcp · send MSS 1440 · timestamps on · SACK on · scale 9\n",
            "  Route\n",
            "     1  127.0.0.1  0.500 ms\n"
        )));
        assert!(render(false, true, true).contains("\n    22/tcp reported Linux\n"));
        let json: serde_json::Value = serde_json::from_str(&render(true, false, false)).unwrap();
        assert_eq!(
            json["host_diagnostics"][0]["route"]["hops"][0]["address"],
            "127.0.0.1"
        );
        assert_eq!(json["host_diagnostics"][0]["os"]["evidence"], evidence);
        assert!(json["host_diagnostics"][0].get("tcp_fingerprint").is_none());
        assert_eq!(json["stats"]["outcomes"]["closed"], 32);
        assert_eq!(json["stats"]["discovery_ports_per_second"], 8.5);
        assert_eq!(json["stats"]["process_cpu_us"], 127_000);
        let fast = ScanPerformance {
            elapsed_us: Some(419),
            discovery_us: Some(376),
            ..performance
        };
        let mut output = Vec::new();
        report
            .write_with_performance(&mut output, false, false, Some(&fast))
            .unwrap();
        assert!(
            String::from_utf8(output)
                .unwrap()
                .contains("\nCompleted · 419 µs")
        );
    }
}
