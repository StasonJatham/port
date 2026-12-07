use crate::report::{
    Confidence, Finding, HostDiagnostic, OsHint, PortState, ScanReport, TcpFingerprint,
};
use crate::request::ScanRequest;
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
                let os = request
                    .options
                    .os
                    .then(|| infer_os(&report.findings, address));
                let nmap_os_reference = os.as_ref().and_then(|hint| {
                    request
                        .options
                        .os_catalog
                        .as_ref()?
                        .reference(&hint.family)
                        .cloned()
                });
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

fn infer_os(findings: &[Finding], address: IpAddr) -> OsHint {
    let mut hint: Option<OsHint> = None;
    for finding in findings
        .iter()
        .filter(|row| row.address == address && row.state == PortState::Open)
    {
        let Some(service) = finding
            .service
            .as_ref()
            .filter(|details| details.confidence == Confidence::Observed)
        else {
            continue;
        };
        let Some(family) = service
            .fingerprint
            .as_ref()
            .and_then(|details| details.os.as_deref())
        else {
            continue;
        };
        match &hint {
            Some(previous) if previous.family != family => {
                return unknown_os("Conflicting OS metadata from service fingerprints");
            }
            Some(_) => {}
            None => {
                hint = Some(OsHint {
                    family: family.into(),
                    evidence: format!(
                        "Service fingerprint on {}/{} reported {family}",
                        finding.port,
                        finding.protocol.label()
                    ),
                });
            }
        }
    }
    hint.unwrap_or_else(|| unknown_os("No OS metadata in matched service fingerprints"))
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
        let address = "127.0.0.1".parse().unwrap();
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
        assert_eq!(infer_os(&[no_metadata], address).family, "unknown");
        let mut unobserved = finding(address, "Ubuntu");
        unobserved.service.as_mut().unwrap().confidence = Confidence::Hint;
        assert_eq!(infer_os(&[unobserved], address).family, "unknown");
        assert_eq!(
            infer_os(&[finding(address, "Ubuntu")], address).family,
            "Ubuntu"
        );
        assert_eq!(
            infer_os(
                &[finding(address, "Ubuntu"), finding(address, "FreeBSD")],
                address
            )
            .family,
            "unknown"
        );
        assert_eq!(
            infer_os(&[finding("127.0.0.2".parse().unwrap(), "FreeBSD")], address).family,
            "unknown"
        );
    }
}
