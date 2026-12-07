use port::{api, nmap_report, options, report::ScanReport, report::Status, scan, tui};
use std::ffi::{OsStr, OsString};
use std::io::{self, IsTerminal, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

const HELP: &str = "port — TCP and UDP service inventory

Usage:
  port [options] <host>
  port serve [--bind <loopback:port>] [--allow <ip> ...]
  port update
  port match-os <fingerprint|-> [fingerprint|-> ...]
  port import-nmap [--json] <report.xml|->

Scan options:
  -p <ports>, -p-             Port numbers, ranges, cached service names, or all ports
  -F                          Scan the 100 most common ports per protocol
  --top-ports <count>          Scan the most common ports per protocol
  --port-ratio <ratio>         Scan ports at or above a frequency between 0 and 1
  -r                          Scan in ascending port order, the default
  --exclude-ports <ports>     Omit these ports
  -sT / -sU                   TCP connect / UDP discovery (TCP by default)
  -6                          Use IPv6
  -sV                         Use cached TCP, web, and UDP service probes
  --version-intensity <0-9>   Reviewed TCP probe intensity (default 9)
  --version-light / --version-all   Set version intensity to 2 / 9
  --allports                  Override service match port exclusions
  --http-ports <ports>         Probe HTTP on these selected TCP ports
  --https-ports <ports>        Probe HTTPS on these selected TCP ports
  -O                          Report OS evidence with Nmap family references
  -sC / --script http-title   Run the reviewed upstream HTTP title inventory script
  --script http-headers      Show the headers from the captured HTTP or HTTPS response
  --traceroute                Trace the route to the resolved target using native ICMP
  -A                          Combine version detection, reviewed scripts, and diagnostics
  --details                   Enable service detection
  --tcp-timeout <duration>    TCP deadline per attempt
  --udp-timeout <duration>    UDP deadline per attempt
  --host-timeout <time>       Stop target work at this deadline and keep partial results
  --scan-delay <time>         Minimum spacing between discovery attempts
  --max-retries <count>       Retry timed-out discovery probes
  --max-rate <probes/s>       Limit discovery starts per second
  --open                      Include only confirmed open ports
  --reason                    Include uncertain port states and reasons in text output
  --plain                     Disable the live terminal view
  --json                      Print a JSON report to stdout
  -oN <file> / -oJ <file>      Write native text / JSON to a file
  -h, --help                  Show help
  -V, --version               Show version";

fn main() -> ExitCode {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    match command(&args) {
        Ok(code) => code,
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("port: {err}");
            ExitCode::FAILURE
        }
    }
}

fn command(args: &[OsString]) -> io::Result<ExitCode> {
    match args.first().map(|arg| arg_text(arg)).transpose()? {
        None | Some("-h" | "--help") => println!("{HELP}"),
        Some("-V" | "--version") => println!("port {}", env!("CARGO_PKG_VERSION")),
        Some("-update" | "update") => update_cache(&args[1..])?,
        Some("match-os") => match_os(&args[1..])?,
        Some("import-nmap") => import_nmap(&args[1..])?,
        Some("serve") => {
            if matches!(
                args.get(1).and_then(|arg| arg.to_str()),
                Some("-h" | "--help")
            ) {
                println!("Usage: port serve [--bind <loopback:port>] [--allow <ip> ...]");
            } else {
                let server = server_options(&args[1..])?;
                runtime()?.block_on(api::serve(server.bind, server.allow))?;
            }
        }
        Some(_)
            if args
                .iter()
                .any(|arg| matches!(arg.to_str(), Some("-h" | "--help"))) =>
        {
            println!("{HELP}")
        }
        Some(_) => return runtime()?.block_on(scan_command(args)),
    }
    Ok(ExitCode::SUCCESS)
}

fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

fn match_os(args: &[OsString]) -> io::Result<()> {
    const USAGE: &str = "Usage: port match-os <fingerprint|-> [fingerprint|-> ...]";
    if matches!(args, [help] if matches!(help.to_str(), Some("-h" | "--help"))) {
        println!("{USAGE}");
        return Ok(());
    }
    if args.is_empty() {
        return Err(invalid(USAGE));
    }
    if args.len() > options::Options::MAX_OS_MATCH_SUBJECTS {
        return Err(invalid(format!(
            "match-os accepts up to {} fingerprints",
            options::Options::MAX_OS_MATCH_SUBJECTS
        )));
    }
    if args.iter().filter(|path| *path == "-").count() > 1 {
        return Err(invalid("match-os accepts stdin once"));
    }
    let subjects = args
        .iter()
        .map(|path| read_os_subject(path))
        .collect::<io::Result<Vec<_>>>()?;
    if let [subject] = subjects.as_slice() {
        write_json(&options::Options::match_os_fingerprint(subject)?)
    } else {
        write_json(&options::Options::match_os_fingerprints(&subjects)?)
    }
}

fn read_os_subject(path: &OsStr) -> io::Result<String> {
    const MAX_SUBJECT_BYTES: usize = options::Options::MAX_OS_SUBJECT_BYTES;
    let input: Box<dyn Read> = if path == "-" {
        Box::new(io::stdin().lock())
    } else {
        Box::new(std::fs::File::open(path)?)
    };
    let mut subject = String::new();
    input
        .take(MAX_SUBJECT_BYTES as u64 + 1)
        .read_to_string(&mut subject)?;
    if subject.len() > MAX_SUBJECT_BYTES {
        return Err(invalid("OS fingerprint exceeds 64 KiB"));
    }
    Ok(subject)
}

fn write_json(value: &impl serde::Serialize) -> io::Result<()> {
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, value)?;
    writeln!(output)
}

fn import_nmap(args: &[OsString]) -> io::Result<()> {
    const USAGE: &str = "Usage: port import-nmap [--json] <report.xml|->";
    let (path, json) = match args {
        [help] if matches!(help.to_str(), Some("-h" | "--help")) => {
            println!("{USAGE}");
            return Ok(());
        }
        [path] if path != "--json" => (path, false),
        [flag, path] if flag == "--json" && path != "--json" => (path, true),
        [path, flag] if flag == "--json" && path != "--json" => (path, true),
        _ => return Err(invalid(USAGE)),
    };
    let mut out = io::BufWriter::new(io::stdout().lock());
    if path == "-" {
        nmap_report::write(io::stdin().lock(), &mut out, json)?;
    } else {
        nmap_report::write(std::fs::File::open(path)?, &mut out, json)?;
    }
    out.flush()
}

fn update_cache(args: &[OsString]) -> io::Result<()> {
    const USAGE: &str = "Usage: port update";
    match args {
        [help] if matches!(help.to_str(), Some("-h" | "--help")) => {
            println!("{USAGE}");
            return Ok(());
        }
        [] => {}
        _ => return Err(invalid(USAGE)),
    }
    let (imported, unsupported, report) = options::Options::update_catalogs_with_report()?;
    println!(
        "Updated service probes, port frequencies, OS reference data, and the reviewed NSE scripts. Imported {imported} passive fingerprints ({unsupported} unsupported)."
    );
    println!("Catalog coverage report saved to {}", report.display());
    Ok(())
}

struct ServerOptions {
    bind: SocketAddr,
    allow: Vec<IpAddr>,
}

fn server_options(args: &[OsString]) -> io::Result<ServerOptions> {
    let mut args = args.iter();
    let mut bind = SocketAddr::from(([127, 0, 0, 1], 8080));
    let mut allow = Vec::new();
    while let Some(flag) = args.next() {
        let value = args
            .next()
            .ok_or_else(|| invalid(format!("{flag:?} needs a value")))?;
        match arg_text(flag)? {
            "--bind" => {
                bind = arg_text(value)?
                    .parse()
                    .map_err(|_| invalid("expected a loopback socket address"))?
            }
            "--allow" => allow.push(
                arg_text(value)?
                    .parse()
                    .map_err(|_| invalid("expected an IP address for --allow"))?,
            ),
            _ => return Err(invalid(format!("unknown server option {flag:?}"))),
        }
    }
    if !bind.ip().is_loopback() {
        return Err(invalid("the API must bind to a loopback address"));
    }
    Ok(ServerOptions { bind, allow })
}

async fn scan_command(args: &[OsString]) -> io::Result<ExitCode> {
    let command = ScanCommand::parse(args)?;
    let stdout_is_json = command.json
        || command
            .json_file
            .as_ref()
            .is_some_and(|p| p.as_os_str() == "-");
    let options = options::Options::parse(&command.flags).map_err(invalid)?;
    let request = scan::resolve(&command.target, options)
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
    let live =
        interactive && !command.plain && std::env::var_os("TERM").is_none_or(|term| term != "dumb");
    if interactive && !command.plain {
        tui::banner(live);
    }
    let display = live.then(|| {
        let state = state.clone();
        let monochrome = std::env::var_os("NO_COLOR").is_some();
        let done = CancellationToken::new();
        let task = tokio::spawn(tui::watch_scan(
            state,
            monochrome,
            done.clone(),
            tui::Scope::from(&request.options),
        ));
        (done.drop_guard(), task)
    });
    scan::run(request, state.clone(), cancel.clone()).await;
    if let Some((done, task)) = display {
        drop(done);
        let _ = task.await;
    }
    sigint.abort();

    let report = state.lock().unwrap_or_else(|e| e.into_inner());
    for (path, json) in [(command.text_file, false), (command.json_file, true)] {
        if let Some(path) = path.filter(|p| p.as_os_str() != "-") {
            report.write_file_with_reasons(&path, json, command.show_reasons)?;
        }
    }
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    report.write_with_reasons(&mut stdout, stdout_is_json, command.show_reasons)?;
    std::io::Write::flush(&mut stdout)?;
    Ok(match report.status {
        Status::Completed => ExitCode::SUCCESS,
        Status::Cancelled => ExitCode::from(130),
        _ => ExitCode::FAILURE,
    })
}

struct ScanCommand {
    target: String,
    flags: Vec<String>,
    plain: bool,
    json: bool,
    show_reasons: bool,
    text_file: Option<PathBuf>,
    json_file: Option<PathBuf>,
}

impl ScanCommand {
    fn parse(args: &[OsString]) -> io::Result<Self> {
        let mut command = Self {
            target: String::new(),
            flags: Vec::new(),
            plain: false,
            json: false,
            show_reasons: false,
            text_file: None,
            json_file: None,
        };
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            let arg = arg_text(arg)?;
            match arg {
                "--json" => command.json = true,
                "--reason" => command.show_reasons = true,
                "--plain" => command.plain = true,
                "-oN" | "-oJ" => {
                    let path = args
                        .next()
                        .ok_or_else(|| invalid(format!("{arg} needs a path")))?;
                    let slot = match arg {
                        "-oJ" => &mut command.json_file,
                        _ => &mut command.text_file,
                    };
                    if slot.is_some() {
                        return Err(invalid(format!("{arg} can only be specified once")));
                    }
                    *slot = Some(PathBuf::from(path));
                }
                flag if flag.starts_with('-') => {
                    command.flags.push(flag.to_owned());
                    if options::takes_value(flag) {
                        command.flags.push(
                            arg_text(
                                args.next()
                                    .ok_or_else(|| invalid(format!("{flag} needs a value")))?,
                            )?
                            .to_owned(),
                        );
                    }
                }
                target if command.target.is_empty() => command.target = target.to_owned(),
                _ => return Err(invalid("provide exactly one scan target")),
            }
        }
        if command.target.is_empty() {
            return Err(invalid("provide exactly one scan target"));
        }
        if command.text_file.is_some() && command.text_file == command.json_file {
            return Err(invalid("text and JSON require different output paths"));
        }
        if command.json
            && command
                .text_file
                .as_ref()
                .is_some_and(|p| p.as_os_str() == "-")
        {
            return Err(invalid("choose one output format for stdout"));
        }
        Ok(command)
    }
}

fn arg_text(arg: &OsStr) -> io::Result<&str> {
    arg.to_str()
        .ok_or_else(|| invalid("flags and targets must be valid UTF-8"))
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}
