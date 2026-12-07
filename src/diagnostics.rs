use crate::report::{
    Confidence, Finding, HostDiagnostic, OsHint, PortState, ScanReport, TcpFingerprint, TraceHop,
    TraceRoute,
};
use crate::request::ScanRequest;
use futures_util::future::join_all;
use std::collections::BTreeMap;
use std::env;
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

pub(crate) mod tcp_fingerprint;

pub(crate) type TcpFingerprints = BTreeMap<IpAddr, Option<TcpFingerprint>>;

const MAX_HOPS: u8 = 16;
const MAX_OUTPUT: usize = 8192;
const TRACE_DEADLINE: Duration = Duration::from_secs(18);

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
            .map(|&address| HostDiagnostic {
                address,
                os: request
                    .options
                    .os
                    .then(|| infer_os(&report.findings, address)),
                tcp_fingerprint: fingerprints
                    .as_mut()
                    .and_then(|samples| samples.remove(&address))
                    .flatten(),
                route: None,
            })
            .collect::<Vec<_>>()
    };
    if request.options.traceroute {
        join_all(hosts.iter_mut().map(|host| async move {
            host.route = Some(trace(host.address, cancel).await);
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
        let likely_iis = matches!(service.name.as_str(), "http" | "https");
        for field in [
            service.product.as_deref(),
            service.version.as_deref(),
            service.evidence.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            for token in field.split(|character: char| !character.is_ascii_alphanumeric()) {
                let marker = token.to_ascii_lowercase();
                let family = match marker.as_str() {
                    "linux" | "ubuntu" | "debian" | "raspbian" | "fedora" | "centos"
                    | "almalinux" | "rockylinux" | "alpine" | "opensuse" => "Linux",
                    "windows" | "win32" | "win64" => "Windows",
                    "iis" if likely_iis => "Windows",
                    "darwin" | "macos" | "osx" => "Darwin",
                    "freebsd" => "FreeBSD",
                    "openbsd" => "OpenBSD",
                    "netbsd" => "NetBSD",
                    "dragonflybsd" => "DragonFly BSD",
                    "solaris" | "sunos" | "illumos" => "Solaris/illumos",
                    _ => continue,
                };
                match &hint {
                    Some(previous) if previous.family != family => {
                        return unknown_os("Conflicting service banners");
                    }
                    Some(_) => {}
                    None => {
                        hint = Some(OsHint {
                            family: family.into(),
                            evidence: format!(
                                "Observed service on {}/{} advertised {marker}",
                                finding.port,
                                finding.protocol.label()
                            ),
                        });
                    }
                }
            }
        }
    }
    hint.unwrap_or_else(|| unknown_os("No platform marker in observed service evidence"))
}

fn unknown_os(evidence: &str) -> OsHint {
    OsHint {
        family: "unknown".into(),
        evidence: evidence.into(),
    }
}

async fn trace(address: IpAddr, cancel: &CancellationToken) -> TraceRoute {
    if cancel.is_cancelled() {
        return trace_failure("Route trace cancelled");
    }
    let Some(mut command) = trace_command(address) else {
        return trace_failure("System traceroute utility unavailable");
    };
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            return trace_failure("Permission denied starting the traceroute utility");
        }
        Err(_) => return trace_failure("Could not start the traceroute utility"),
    };
    let Some(stdout) = child.stdout.take() else {
        return trace_failure("Could not capture traceroute output");
    };
    let mut output = Vec::new();
    let mut notice = tokio::select! {
        biased;
        _ = cancel.cancelled() => Some("Route trace cancelled"),
        result = timeout(TRACE_DEADLINE, async {
            stdout.take((MAX_OUTPUT + 1) as u64).read_to_end(&mut output).await?;
            if output.len() > MAX_OUTPUT {
                return Err(io::Error::from(io::ErrorKind::InvalidData));
            }
            child.wait().await
        }) => match result {
            Ok(Ok(status)) if status.success() => None,
            Ok(Ok(_)) => Some("System traceroute utility exited unsuccessfully"),
            Ok(Err(error)) if error.kind() == io::ErrorKind::InvalidData => Some("Traceroute output exceeded the limit"),
            Ok(Err(_)) => Some("Could not collect traceroute output"),
            Err(_) => Some("Route trace deadline reached"),
        },
    };
    if notice.is_some() {
        let _ = child.kill().await;
        output.truncate(
            output
                .iter()
                .rposition(|&byte| byte == b'\n')
                .map_or(0, |index| index + 1),
        );
    }
    let hops = parse_hops(&String::from_utf8_lossy(&output));
    if notice.is_none() && !hops.iter().any(|hop| hop.address == Some(address)) {
        notice = Some("Destination did not reply within the hop limit");
    }
    TraceRoute {
        hops,
        notice: notice.map(str::to_owned),
    }
}

fn trace_failure(notice: &str) -> TraceRoute {
    TraceRoute {
        hops: Vec::new(),
        notice: Some(notice.into()),
    }
}

fn trace_command(address: IpAddr) -> Option<Command> {
    let binary = if cfg!(target_os = "windows") {
        "tracert.exe"
    } else if cfg!(target_os = "macos") && address.is_ipv6() {
        "traceroute6"
    } else {
        "traceroute"
    };
    let mut command = Command::new(find_binary(binary)?);
    if cfg!(target_os = "windows") {
        command
            .args(["/d", "/w", "300", "/h"])
            .arg(MAX_HOPS.to_string())
            .arg(if address.is_ipv4() { "/4" } else { "/6" });
    } else {
        command
            .args(["-n", "-q", "1", "-w", "1", "-m"])
            .arg(MAX_HOPS.to_string());
    }
    command
        .arg(address.to_string())
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    Some(command)
}

fn find_binary(name: &str) -> Option<PathBuf> {
    if cfg!(target_os = "windows") {
        return env::var_os("SystemRoot")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .map(|path| path.join("System32").join(name))
            .filter(|path| path.is_file());
    }
    let path = env::var_os("PATH")?;
    env::split_paths(&path)
        .filter(|directory| directory.is_absolute())
        .map(|directory| directory.join(name))
        .find(|path| path.is_file())
}

fn parse_hops(output: &str) -> Vec<TraceHop> {
    let mut hops: Vec<TraceHop> = Vec::new();
    for line in output.lines() {
        let mut words = line.split_whitespace();
        let Some(number) = words.next().and_then(|word| word.parse::<u8>().ok()) else {
            continue;
        };
        if !(1..=MAX_HOPS).contains(&number) || hops.last().is_some_and(|hop| number <= hop.number)
        {
            continue;
        }
        let mut address = None;
        let mut rtt_ms = None;
        let mut previous = "";
        for word in words {
            let literal = word.trim_matches(['[', ']', '(', ')']);
            if address.is_none() {
                address = literal
                    .split('%')
                    .next()
                    .and_then(|part| part.parse::<IpAddr>().ok());
            }
            if word == "ms" && rtt_ms.is_none() {
                rtt_ms = previous
                    .parse::<f64>()
                    .ok()
                    .filter(|value| value.is_finite() && *value >= 0.0);
            }
            previous = word;
        }
        hops.push(TraceHop {
            number,
            address,
            rtt_ms,
        });
    }
    hops
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{Protocol, Service};

    #[test]
    fn parses_numeric_hops_and_leaves_timeout_and_approximate_timings_empty() {
        let hops = parse_hops(
            "traceroute to destination\n 1  127.0.0.1  0.47 ms\n 2 *\n 3  <1 ms * *  fe80::1%12\n 17 10.1.1.1 1 ms\n",
        );
        assert_eq!(hops.len(), 3);
        assert_eq!(hops[0].address, Some("127.0.0.1".parse().unwrap()));
        assert_eq!(hops[0].rtt_ms, Some(0.47));
        assert_eq!((hops[1].address, hops[1].rtt_ms), (None, None));
        assert_eq!(hops[2].address, Some("fe80::1".parse().unwrap()));
        assert_eq!(hops[2].rtt_ms, None);
    }

    #[test]
    fn infers_only_from_observed_nonconflicting_evidence() {
        let address = "127.0.0.1".parse().unwrap();
        let finding = |address, platform| Finding {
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
                fingerprint: None,
            }),
        };
        let mut unobserved = finding(address, "Ubuntu");
        unobserved.service.as_mut().unwrap().confidence = Confidence::Hint;
        assert_eq!(infer_os(&[unobserved], address).family, "unknown");
        assert_eq!(
            infer_os(&[finding(address, "Ubuntu")], address).family,
            "Linux"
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
