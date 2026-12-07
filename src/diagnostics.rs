use crate::report::{
    Confidence, Finding, HostDiagnostic, OsHint, PortState, ScanReport, TcpFingerprint,
};
use crate::request::ScanRequest;
use crate::service_rules::os::OsCatalog;
use futures_util::future::join_all;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use tokio_util::sync::CancellationToken;

mod route;
pub(crate) mod tcp_fingerprint;

pub(crate) type TcpFingerprints = BTreeMap<IpAddr, Option<TcpFingerprint>>;

pub(crate) async fn collect(
    request: &ScanRequest,
    report: &Mutex<ScanReport>,
    mut fingerprints: Option<TcpFingerprints>,
    cancel: &CancellationToken,
) {
    let mut hosts = {
        let report = report.lock().unwrap_or_else(PoisonError::into_inner);
        request
            .addresses
            .iter()
            .map(|&address| {
                let catalog = request.options.os_catalog.as_deref();
                let os = request.options.os.then(|| {
                    loopback_os(address)
                        .unwrap_or_else(|| infer_os(&report.findings, address, catalog))
                });
                let nmap_os_reference = os
                    .as_ref()
                    .and_then(|hint| catalog?.reference(&hint.family).cloned());
                HostDiagnostic {
                    address,
                    os,
                    nmap_os_reference,
                    tcp_fingerprint: fingerprints
                        .as_mut()
                        .and_then(|samples| samples.remove(&address))
                        .flatten(),
                    route: None,
                }
            })
            .collect::<Vec<_>>()
    };
    if request.options.traceroute {
        join_all(hosts.iter_mut().map(|host| async move {
            host.route = Some(route::trace(host.address, cancel).await);
        }))
        .await;
    }
    report
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .host_diagnostics = hosts;
}

fn loopback_os(address: IpAddr) -> Option<OsHint> {
    if !address.to_canonical().is_loopback() {
        return None;
    }
    let family = match std::env::consts::OS {
        "macos" => "macOS",
        "linux" => "Linux",
        "windows" => "Windows",
        family => family,
    };
    Some(OsHint {
        family: family.into(),
        evidence: "Local operating system reported by the Port runtime on loopback".into(),
    })
}

fn infer_os(findings: &[Finding], address: IpAddr, catalog: Option<&OsCatalog>) -> OsHint {
    const MAX_OBSERVATIONS: usize = 8;
    let mut observations = Vec::new();
    let mut family: Option<&str> = None;
    let mut conflicting = false;
    for finding in findings
        .iter()
        .filter(|row| row.address == address && row.state == PortState::Open)
    {
        let Some(fingerprint) = finding
            .service
            .as_ref()
            .filter(|details| details.confidence == Confidence::Observed)
            .and_then(|details| details.fingerprint.as_deref())
        else {
            continue;
        };
        let os_cpes = fingerprint
            .cpes
            .iter()
            .map(String::as_str)
            .filter(|cpe| cpe.starts_with("cpe:/o:"));
        let mut cpe_families = os_cpes
            .clone()
            .filter_map(|cpe| catalog?.reference_for_cpe(cpe))
            .map(|reference| reference.family.as_str())
            .peekable();
        let label = fingerprint.os.as_deref().filter(|label| !label.is_empty());
        let named_family = label.and_then(|name| {
            if let Some(reference) = catalog.and_then(|catalog| catalog.reference(name)) {
                Some(reference.family.as_str())
            } else if cpe_families.peek().is_none() {
                Some(name)
            } else {
                None
            }
        });
        for observed_family in named_family.into_iter().chain(cpe_families) {
            let first = family.get_or_insert(observed_family);
            conflicting |= !first.eq_ignore_ascii_case(observed_family);
        }
        for value in os_cpes.chain(label) {
            if observations.len() == MAX_OBSERVATIONS {
                break;
            }
            if !observations.iter().any(|&(existing, _)| existing == value) {
                observations.push((value, finding));
            }
        }
    }
    let (family, summary) = match (family, conflicting, observations.is_empty()) {
        (_, true, _) => (
            "unknown",
            "Conflicting OS metadata from Nmap service fingerprints",
        ),
        (Some(family), false, _) => (family, "OS metadata from Nmap service fingerprints"),
        (None, false, false) => (
            "unknown",
            "Unclassified OS metadata from Nmap service fingerprints",
        ),
        (None, false, true) => (
            "unknown",
            "Live service fingerprints supplied insufficient OS evidence",
        ),
    };
    let mut evidence = summary.to_owned();
    for (value, finding) in observations {
        use std::fmt::Write as _;
        let _ = write!(
            evidence,
            ". {}/{} reported {value}",
            finding.port,
            finding.protocol.label()
        );
    }
    OsHint {
        family: family.into(),
        evidence,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{Protocol, Service};

    #[test]
    fn uses_only_consistent_os_metadata_from_observed_rules() {
        let address = "192.0.2.1".parse().unwrap();
        assert!(loopback_os(address).is_none());
        assert!(loopback_os("::1".parse().unwrap()).is_some());
        let finding = |address, platform: &str| Finding {
            address,
            protocol: Protocol::Tcp,
            port: 22,
            state: PortState::Open,
            reason: "TCP connect",
            service: Some(Service {
                name: "ssh".into(),
                confidence: Confidence::Observed,
                product: Some("OpenSSH".into()),
                version: None,
                evidence: Some(format!("SSH-2.0-OpenSSH_9.6 {platform}")),
                fingerprint: Some(Box::new(crate::report::ServiceFingerprint {
                    os: Some(platform.into()),
                    ..Default::default()
                })),
            }),
        };
        let mut no_metadata = finding(address, "Ubuntu");
        no_metadata.service.as_mut().unwrap().fingerprint = None;
        assert_eq!(infer_os(&[no_metadata], address, None).family, "unknown");
        let mut unobserved = finding(address, "Ubuntu");
        unobserved.service.as_mut().unwrap().confidence = Confidence::Hint;
        assert_eq!(infer_os(&[unobserved], address, None).family, "unknown");
        assert_eq!(
            infer_os(&[finding(address, "Ubuntu")], address, None).family,
            "Ubuntu"
        );
        assert_eq!(
            infer_os(
                &[finding(address, "Ubuntu"), finding(address, "FreeBSD")],
                address,
                None,
            )
            .family,
            "unknown"
        );
        assert_eq!(
            infer_os(
                &[finding("192.0.2.2".parse().unwrap(), "FreeBSD")],
                address,
                None
            )
            .family,
            "unknown"
        );
    }

    #[test]
    fn reconciles_service_label_and_cpe_using_upstream_families() {
        let catalog = crate::service_rules::os::parse(concat!(
            "MatchPoints\nFingerprint Windows fixture\n",
            "Class Microsoft | Windows | XP | general purpose\n",
            "CPE cpe:/o:microsoft:windows_xp\n",
            "Fingerprint Linux fixture\nClass Linux | Linux | 6.X | general purpose\n",
            "CPE cpe:/o:linux:linux_kernel\n",
        ))
        .unwrap();
        let address = "192.0.2.1".parse().unwrap();
        let finding = |port, label: &str, cpe: &str| Finding {
            address,
            protocol: Protocol::Tcp,
            port,
            state: PortState::Open,
            reason: "TCP connect",
            service: Some(Service {
                name: "fixture".into(),
                confidence: Confidence::Observed,
                product: None,
                version: None,
                evidence: None,
                fingerprint: Some(Box::new(crate::report::ServiceFingerprint {
                    os: Some(label.into()),
                    cpes: vec![cpe.into()],
                    ..Default::default()
                })),
            }),
        };
        let xp = finding(3389, "Windows XP", "cpe:/o:microsoft:windows_xp");
        let windows = finding(445, "Windows", "cpe:/o:microsoft:windows_xp");
        let evidence = infer_os(&[xp, windows], address, Some(&catalog));
        assert_eq!(evidence.family, "Windows");
        assert!(evidence.evidence.contains("cpe:/o:microsoft:windows_xp"));
        assert!(evidence.evidence.contains("3389/tcp reported Windows XP"));
        let conflict = finding(22, "Windows", "cpe:/o:linux:linux_kernel");
        let conflict = infer_os(&[conflict], address, Some(&catalog));
        assert_eq!(conflict.family, "unknown");
        assert!(conflict.evidence.contains("22/tcp reported Windows"));
        assert!(
            conflict
                .evidence
                .contains("22/tcp reported cpe:/o:linux:linux_kernel")
        );
        let mut unmapped = finding(8080, "", "cpe:/o:fixture:fixture_os:1.2");
        unmapped.protocol = Protocol::Udp;
        let unmapped = infer_os(&[unmapped], address, Some(&catalog));
        assert_eq!(unmapped.family, "unknown");
        assert!(
            unmapped
                .evidence
                .contains("8080/udp reported cpe:/o:fixture:fixture_os:1.2")
        );
    }
}
