use crate::request::ScanRequest;
use serde::Serialize;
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

impl Service {
    pub(crate) fn fingerprint_mut(&mut self) -> &mut ServiceFingerprint {
        self.fingerprint.get_or_insert_with(Default::default)
    }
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cpes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_certificate: Option<TlsCertificate>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TlsCertificate {
    pub sha256: String,
    pub verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sans: Vec<String>,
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
    pub tcp_fingerprint: Option<TcpFingerprint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<TraceRoute>,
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

    pub fn write(&self, mut out: impl Write, json: bool) -> io::Result<()> {
        if json {
            serde_json::to_writer(&mut out, self)?;
            return writeln!(out);
        }

        writeln!(out, "Scan for {}", self.target)?;
        let visible = self
            .findings
            .iter()
            .filter(|row| row.state != PortState::Closed);
        let width = visible
            .clone()
            .map(|row| row.address.to_string().len())
            .max();
        if let Some(width) = width {
            let width = width.max("ADDRESS".len());
            writeln!(
                out,
                "{:<width$} {:<10} {:<14} SERVICE",
                "ADDRESS", "PORT", "STATE"
            )?;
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
            writeln!(
                out,
                "{:<width$} {port:<10} {:<14} {service}",
                row.address.to_string(),
                row.state.label()
            )?;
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
                    ("Banner", fingerprint.banner.as_deref()),
                    ("HTTP title", fingerprint.http_title.as_deref()),
                ] {
                    if let Some(value) = value {
                        writeln!(out, "  {label}  {}", display_safe(value))?;
                    }
                }
                for cpe in &fingerprint.cpes {
                    writeln!(out, "  CPE  {}", display_safe(cpe))?;
                }
                if let Some(certificate) = &fingerprint.tls_certificate {
                    for (label, value) in [
                        ("Certificate subject", certificate.subject.as_deref()),
                        ("Certificate issuer", certificate.issuer.as_deref()),
                        ("Certificate not before", certificate.not_before.as_deref()),
                        ("Certificate not after", certificate.not_after.as_deref()),
                    ] {
                        if let Some(value) = value {
                            writeln!(out, "  {label}  {}", display_safe(value))?;
                        }
                    }
                    for san in &certificate.sans {
                        writeln!(out, "  Certificate alternative name  {}", display_safe(san))?;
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
                    "OS hint for {}  {} ({})",
                    diagnostic.address,
                    display_safe(&os.family),
                    display_safe(&os.evidence),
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
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        let mut out = io::BufWriter::new(temp.as_file_mut());
        self.write(&mut out, json)?;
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

pub(crate) fn hint(protocol: Protocol, port: u16) -> Option<Service> {
    let name = match (protocol, port) {
        (Protocol::Tcp, 21) => "ftp",
        (Protocol::Tcp, 22) => "ssh",
        (Protocol::Tcp, 25 | 587) => "smtp",
        (_, 53) => "dns",
        (Protocol::Tcp, 80 | 8000 | 8080) => "http",
        (Protocol::Tcp, 443 | 8443) => "https",
        (Protocol::Tcp, 445) => "smb",
        (Protocol::Tcp, 873) => "rsync",
        (Protocol::Tcp, 3306) => "mysql",
        (_, 5060) => "sip",
        (Protocol::Tcp, 5432) => "postgresql",
        (Protocol::Tcp, 5672) => "amqp",
        (_, 5683) => "coap",
        (Protocol::Tcp, 5900) => "vnc",
        (Protocol::Tcp, 6379) => "redis",
        (Protocol::Udp, 123) => "ntp",
        _ => return None,
    };
    Some(Service {
        name: name.into(),
        confidence: Confidence::Hint,
        product: None,
        version: None,
        evidence: None,
        fingerprint: None,
    })
}
