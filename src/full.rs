use crate::cli::{ScanCommand, invalid};
use port::{api, options, report::ScanReport, scan, tui};
use std::io::{self, IsTerminal};
use std::net::{IpAddr, SocketAddr};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

const HELP: &str = "port — TCP and UDP service inventory

Usage:
  port [options] <host>
  port serve --allow <ip> [--allow <ip> ...] [--bind <loopback:port>]

Scan options:
  -p <ports>, -p-             Numeric ports, ranges, or all ports
  --exclude-ports <ports>     Omit these ports
  -sT / -sU                   TCP connect / UDP discovery (TCP by default)
  -6                          Use IPv6
  -sV                         Identify services and versions
  -sC                         Run default read-only inventory checks
  --script <names>            Select http-headers or ssh-greeting
  --details                   Identify services and run default checks
  --open                      Include only confirmed open ports
  --plain                     Disable the live terminal view
  --json                      Print a JSON report to stdout
  -oN <file> / -oJ <file>      Write native text / JSON to a file
  -h, --help                  Show help
  -V, --version               Show version";

const LOGO: &str = include_str!("../assets/port-banner.txt");

pub(crate) async fn command(args: &[String]) -> io::Result<ExitCode> {
    match args.first().map(String::as_str) {
        None | Some("-h" | "--help") => println!("{HELP}"),
        Some("-V" | "--version") => println!("port {}", env!("CARGO_PKG_VERSION")),
        Some("serve") => {
            if matches!(args.get(1).map(String::as_str), Some("-h" | "--help")) {
                println!(
                    "Usage: port serve --allow <ip> [--allow <ip> ...] [--bind <loopback:port>]"
                );
            } else {
                let (bind, allow) = server_options(&args[1..])?;
                api::serve(bind, allow).await?;
            }
        }
        Some(_)
            if args
                .iter()
                .any(|arg| matches!(arg.as_str(), "-h" | "--help")) =>
        {
            println!("{HELP}")
        }
        Some(_) => return scan_command(args).await,
    }
    Ok(ExitCode::SUCCESS)
}

fn server_options(args: &[String]) -> io::Result<(SocketAddr, Vec<IpAddr>)> {
    let mut args = args.iter();
    let mut bind = SocketAddr::from(([127, 0, 0, 1], 8080));
    let mut allow = Vec::new();
    while let Some(flag) = args.next() {
        let value = args
            .next()
            .ok_or_else(|| invalid(format!("{flag:?} needs an address")))?;
        match flag.as_str() {
            "--bind" => {
                bind = value
                    .parse()
                    .map_err(|_| invalid("expected a loopback socket address"))?
            }
            "--allow" => allow.push(
                value
                    .parse()
                    .map_err(|_| invalid("expected an IP address for --allow"))?,
            ),
            _ => return Err(invalid(format!("unknown server option {flag:?}"))),
        }
    }
    if !bind.ip().is_loopback() {
        return Err(invalid("the API must bind to a loopback address"));
    }
    if allow.is_empty() {
        return Err(invalid("provide an explicit --allow IP address"));
    }
    Ok((bind, allow))
}

async fn scan_command(args: &[String]) -> io::Result<ExitCode> {
    let command = ScanCommand::parse(args)?;
    let stdout_is_json = command.stdout_is_json();
    let request = scan::resolve(
        &command.target,
        options::Options::parse(&command.flags).map_err(invalid)?,
    )
    .await
    .map_err(invalid)?;
    let state = Arc::new(Mutex::new(ScanReport::new(&request)));
    let cancel = CancellationToken::new();
    let sigint = tokio::spawn({
        let cancel = cancel.clone();
        async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                cancel.cancel();
            }
        }
    });
    let interactive = !stdout_is_json && io::stderr().is_terminal() && io::stdout().is_terminal();
    let live = interactive
        && !command.plain
        && std::env::var_os("TERM").is_some_and(|term| term != "dumb");
    if interactive && !command.plain {
        if crossterm::terminal::size().is_ok_and(|(width, _)| width >= 16) {
            eprintln!("{LOGO}port\n");
        } else {
            eprintln!("port");
        }
    }
    let display = live.then(|| {
        let state = state.clone();
        let monochrome = std::env::var_os("NO_COLOR").is_some();
        tokio::spawn(async move {
            let _ = tui::watch(state, monochrome).await;
        })
    });
    scan::run(request, state.clone(), cancel.clone()).await;
    if let Some(task) = display {
        let _ = task.await;
    }
    sigint.abort();

    let report = state.lock().unwrap_or_else(|e| e.into_inner());
    command.write(&report)
}
