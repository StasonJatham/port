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
        let families = fingerprint
            .os
            .iter()
            .map(|family| (family.as_str(), None))
            .chain(
                fingerprint
                    .cpes
                    .iter()
                    .filter(|_| fingerprint.os.is_none())
                    .filter_map(|cpe| {
                        let reference = catalog?.reference_for_cpe(cpe)?;
                        Some((reference.family.as_str(), Some(cpe.as_str())))
                    }),
            );
        for (family, cpe) in families {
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
    hint.unwrap_or_else(|| unknown_os("No conclusive OS metadata in matched service fingerprints"))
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
}
