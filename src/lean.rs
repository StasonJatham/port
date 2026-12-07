use crate::cli::{ScanCommand, invalid};
use port::options::Options;
use port::report::ScanReport;
use port::request::{ScanRequest, socket_budget};
use std::io::{self, IsTerminal};
use std::net::{IpAddr, Ipv4Addr};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub(crate) fn command(args: &[String]) -> io::Result<ExitCode> {
    if args.is_empty()
        || args
            .iter()
            .any(|arg| matches!(arg.as_str(), "-h" | "--help"))
    {
        println!(
            "port — macOS TCP discovery\n\nUsage: port [-sT] [-p <ports>] [--exclude-ports <ports>] [--json] [-oN <file>] [-oJ <file>] <IPv4 address>\n\nReports confirmed open TCP ports. Use the full build for UDP, IPv6, scripts, service detection, or the API."
        );
        return Ok(ExitCode::SUCCESS);
    }
    if matches!(args.first().map(String::as_str), Some("-V" | "--version")) {
        println!("port {} (discovery-only)", env!("CARGO_PKG_VERSION"));
        return Ok(ExitCode::SUCCESS);
    }

    let command = ScanCommand::parse(args)?;
    let mut options = Options::parse(&command.flags).map_err(invalid)?;
    if options.ipv6 || !options.udp.is_empty() || options.version || !options.checks.is_empty() {
        return Err(invalid(
            "use the full build for UDP, IPv6, or service checks",
        ));
    }
    options.open_only = true;
    let ip = command
        .target
        .parse::<Ipv4Addr>()
        .map_err(|_| invalid("provide a single IPv4 address"))?;
    if ip.is_unspecified() || ip.is_multicast() || ip == Ipv4Addr::BROADCAST {
        return Err(invalid("provide a unicast IPv4 address"));
    }

    if !command.plain
        && !command.stdout_is_json()
        && io::stderr().is_terminal()
        && io::stdout().is_terminal()
    {
        eprintln!("{}port\n", include_str!("../assets/port-banner.txt"));
    }
    let request = ScanRequest {
        target: ip.to_string(),
        addresses: vec![IpAddr::V4(ip)],
        options,
    };
    let report = Mutex::new(ScanReport::new(&request));
    let cancelled = Arc::new(AtomicBool::new(false));
    let budget = socket_budget()?;
    let handler = signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&cancelled))?;
    let start = Instant::now();
    let result = port::macos_tcp::discover(
        ip,
        &request.options.tcp,
        budget,
        || cancelled.load(Ordering::Relaxed),
        &report,
    );
    let was_cancelled = cancelled.load(Ordering::Relaxed);
    signal_hook::low_level::unregister(handler);
    let mut report = report.into_inner().unwrap_or_else(|err| err.into_inner());
    report.finish(
        result.map_err(|err| err.to_string()),
        was_cancelled,
        start.elapsed(),
    );
    command.write(&report)
}
