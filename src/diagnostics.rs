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
    let mut hint: Option<OsHint> = None;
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
        let mut cpe_families = fingerprint
            .cpes
            .iter()
            .filter_map(|cpe| {
                let reference = catalog?.reference_for_cpe(cpe)?;
                Some((reference.family.as_str(), Some(cpe.as_str())))
            })
            .peekable();
        let named_family = fingerprint.os.as_deref().and_then(|family| {
            if let Some(reference) = catalog.and_then(|catalog| catalog.reference(family)) {
                Some((reference.family.as_str(), None))
            } else if cpe_families.peek().is_none() {
                Some((family, None))
            } else {
                None
            }
        });
        for (family, cpe) in named_family.into_iter().chain(cpe_families) {
            if let Some(previous) = &hint {
                if !previous.family.eq_ignore_ascii_case(family) {
                    return unknown_os("Conflicting OS metadata from service fingerprints");
                }
                continue;
            }
            let port = finding.port;
            let protocol = finding.protocol.label();
            let evidence = match cpe {
                Some(cpe) => format!(
                    "Service fingerprint on {port}/{protocol} reported {cpe}, classified as {family} in the Nmap OS catalog"
                ),
                None => format!("Service fingerprint on {port}/{protocol} reported {family}"),
            };
            hint = Some(OsHint {
                family: family.into(),
                evidence,
            });
        }
    }
    hint.unwrap_or_else(|| {
        unknown_os("Live service fingerprints supplied insufficient OS evidence")
    })
}

fn unknown_os(evidence: &str) -> OsHint {
    OsHint {
        family: "unknown".into(),
        evidence: evidence.into(),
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
        let conflict = finding(22, "Windows", "cpe:/o:linux:linux_kernel");
        assert_eq!(
            infer_os(&[conflict], address, Some(&catalog)).family,
            "unknown"
        );
    }
}
