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
    #[serde(skip_serializing_if = "Option::is_none")]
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
        mut out: impl Write,
        json: bool,
        show_reasons: bool,
    ) -> io::Result<()> {
        if json {
            serde_json::to_writer(&mut out, self)?;
            return writeln!(out);
        }

        writeln!(out, "Scan for {}", self.target)?;
        let visible = self
            .findings
            .iter()
            .filter(|row| show_reasons || matches!(row.state, PortState::Open | PortState::Closed));
        let reason_width = show_reasons.then(|| {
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
                        writeln!(out, "  {label}  {}", display_safe(value))?;
                    }
                }
                for cpe in &fingerprint.cpes {
                    writeln!(out, "  CPE  {}", display_safe(cpe))?;
                }
                for (id, script) in &fingerprint.scripts {
                    let mut lines = script.error.as_deref().unwrap_or(&script.text).split('\n');
                    writeln!(
                        out,
                        "  {}  {}",
                        display_safe(id),
                        display_safe(lines.next().unwrap_or_default())
                    )?;
                    for line in lines {
                        writeln!(out, "    {}", display_safe(line))?;
                    }
                }
            }
        }
        for diagnostic in &self.host_diagnostics {
            if let Some(tcp) = &diagnostic.tcp_fingerprint {
                write!(
                    out,
                    "TCP fingerprint for {}  {}/tcp, send MSS {}, timestamps {}",
                    diagnostic.address, tcp.port, tcp.send_mss, tcp.timestamps
                )?;
                if let Some(sack) = tcp.sack {
                    write!(out, ", SACK {sack}")?;
                }
                if let Some(scale) = tcp.window_scale {
                    write!(out, ", window scale {scale}")?;
                }
                writeln!(out)?;
            }
            if let Some(os) = &diagnostic.os {
                writeln!(
                    out,
                    "OS for {}  {} ({})",
                    diagnostic.address,
                    display_safe(&os.family),
                    display_safe(&os.evidence),
                )?;
            }
            if let Some(reference) = &diagnostic.nmap_os_reference {
                writeln!(
                    out,
                    "Nmap OS reference  {}",
                    display_safe(&reference.family)
                )?;
            }
            if let Some(route) = &diagnostic.route {
                writeln!(out, "Trace to {}", diagnostic.address)?;
                for hop in &route.hops {
                    if let Some(address) = hop.address {
                        write!(out, "  {:>2}  {address}", hop.number)?;
                        if let Some(rtt) = hop.rtt_ms {
                            write!(out, "  {rtt:.3} ms")?;
                        }
                        writeln!(out)?;
                    } else {
                        writeln!(out, "  {:>2}  *", hop.number)?;
                    }
                }
                if let Some(notice) = &route.notice {
                    writeln!(out, "  {}", display_safe(notice))?;
                }
            }
        }
        writeln!(
            out,
            "{:?} in {} ms. {}/{} ports completed, {} open.",
            self.status,
            self.elapsed_ms,
            self.coverage.completed,
            self.coverage.total,
            self.findings
                .iter()
                .filter(|row| row.state == PortState::Open)
                .count(),
        )?;
        if let Some(error) = &self.error {
            writeln!(out, "{}", display_safe(&error.message))?;
        }
        Ok(())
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
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        let mut out = io::BufWriter::new(temp.as_file_mut());
        self.write_with_reasons(&mut out, json, show_reasons)?;
        out.flush()?;
        drop(out);
        temp.persist(path)?;
        Ok(())
    }
}

pub(crate) fn display_safe(value: &str) -> String {
    value
        .chars()
        .filter(|ch| {
            !ch.is_control() && !matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .collect()
}
