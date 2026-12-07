use port::{api, nmap_report, options, report::ScanReport, report::Status, scan, tui};
use std::ffi::{OsStr, OsString};
use std::io::{self, IsTerminal};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

const HELP: &str = "port — TCP and UDP service inventory

Usage:
  port [options] <host>
  port serve --allow <ip> [--allow <ip> ...] [--bind <loopback:port>] [--service-matches <file>]
  port update <service-matches-file>
  port import-nmap [--json] <report.xml|->

Scan options:
  -p <ports>, -p-             Port numbers, ranges, names, name wildcards, or all ports
  --exclude-ports <ports>     Omit these ports
  -sT / -sU                   TCP connect / UDP discovery (TCP by default)
  -6                          Use IPv6
  -sV                         Identify services and versions
  --allports                  Override service match port exclusions
  --service-matches <file>    Use this passive TCP rule file instead of the cache
  -sC                         Run default read-only inventory checks
  --script <names>            Select built-in read-only inventory checks
                              Includes banner, http-title, http-server-header, ssl-cert
  -O                          Collect TCP fingerprints and service-derived OS hints
  --traceroute                Trace the route to the resolved target
  -A                          Combine service checks, OS diagnostics, and traceroute
  --details                   Identify services and run default checks
  --tcp-timeout <duration>    TCP deadline per attempt
  --udp-timeout <duration>    UDP deadline per attempt
  --max-retries <count>       Retry timed-out discovery probes
  --max-rate <probes/s>       Limit discovery starts per second
  --open                      Include only confirmed open ports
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
        Some("update") => update_cache(&args[1..])?,
        Some("import-nmap") => import_nmap(&args[1..])?,
        Some("serve") => {
            if matches!(
                args.get(1).and_then(|arg| arg.to_str()),
                Some("-h" | "--help")
            ) {
                println!(
                    "Usage: port serve --allow <ip> [--allow <ip> ...] [--bind <loopback:port>] [--service-matches <file>]"
                );
            } else {
                let server = server_options(&args[1..])?;
                runtime()?.block_on(api::serve_with_service_matches(
                    server.bind,
                    server.allow,
                    server.service_matches.as_deref(),
                ))?;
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
    let out = io::stdout().lock();
    if path == "-" {
        nmap_report::write(io::stdin().lock(), out, json)
    } else {
        nmap_report::write(std::fs::File::open(path)?, out, json)
    }
}

fn service_match_cache() -> Option<PathBuf> {
    let variable = |name| {
        std::env::var_os(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    let folder = if let Some(folder) = variable("PORT_CACHE_DIR") {
        folder
    } else {
        let folder = if cfg!(target_os = "macos") {
            std::env::home_dir()?.join("Library").join("Caches")
        } else if cfg!(windows) {
            variable("LOCALAPPDATA")?
        } else {
            variable("XDG_CACHE_HOME")
                .filter(|path| path.is_absolute())
                .or_else(|| std::env::home_dir().map(|home| home.join(".cache")))?
        };
        folder.join("port")
    };
    Some(folder.join("service-matches"))
}

fn update_cache(args: &[OsString]) -> io::Result<()> {
    let [path] = args else {
        return Err(invalid("expected port update <service-matches-file>"));
    };
    if matches!(path.to_str(), Some("-h" | "--help")) {
        println!("Usage: port update <service-matches-file>");
        return Ok(());
    }
    let cache =
        service_match_cache().ok_or_else(|| invalid("set PORT_CACHE_DIR to a cache directory"))?;
    options::Options::update_service_matches(&PathBuf::from(path), &cache)?;
    println!("Updated service match cache at {}", cache.display());
    Ok(())
}

struct ServerOptions {
    bind: SocketAddr,
    allow: Vec<IpAddr>,
    service_matches: Option<PathBuf>,
}

fn server_options(args: &[OsString]) -> io::Result<ServerOptions> {
    let mut args = args.iter();
    let mut bind = SocketAddr::from(([127, 0, 0, 1], 8080));
    let mut allow = Vec::new();
    let mut service_matches = None;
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
            "--service-matches" => {
                if service_matches.replace(PathBuf::from(value)).is_some() {
                    return Err(invalid("--service-matches can only be specified once"));
                }
            }
            _ => return Err(invalid(format!("unknown server option {flag:?}"))),
        }
    }
    if !bind.ip().is_loopback() {
        return Err(invalid("the API must bind to a loopback address"));
    }
    if allow.is_empty() {
        return Err(invalid("provide an explicit --allow IP address"));
    }
    Ok(ServerOptions {
        bind,
        allow,
        service_matches,
    })
}

async fn scan_command(args: &[OsString]) -> io::Result<ExitCode> {
    let command = ScanCommand::parse(args)?;
    let stdout_is_json = command.json
        || command
            .json_file
            .as_ref()
            .is_some_and(|p| p.as_os_str() == "-");
    let mut options = options::Options::parse(&command.flags).map_err(invalid)?;
    if let Some(path) = command.service_matches.as_deref() {
        options.load_service_matches(path)?;
    } else if options.version
        && let Some(cache) = service_match_cache()
    {
        match options.load_service_matches(&cache) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            result => result?,
        }
    }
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
    let keep_closed = stdout_is_json || command.json_file.is_some();
    scan::run_with_closed(request, state.clone(), cancel.clone(), keep_closed).await;
    if let Some((done, task)) = display {
        drop(done);
        let _ = task.await;
    }
    sigint.abort();

    let report = state.lock().unwrap_or_else(|e| e.into_inner());
    for (path, json) in [(command.text_file, false), (command.json_file, true)] {
        if let Some(path) = path.filter(|p| p.as_os_str() != "-") {
            report.write_file(&path, json)?;
        }
    }
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    report.write(&mut stdout, stdout_is_json)?;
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
    text_file: Option<PathBuf>,
    json_file: Option<PathBuf>,
    service_matches: Option<PathBuf>,
}

impl ScanCommand {
    fn parse(args: &[OsString]) -> io::Result<Self> {
        let mut command = Self {
            target: String::new(),
            flags: Vec::new(),
            plain: false,
            json: false,
            text_file: None,
            json_file: None,
            service_matches: None,
        };
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            let arg = arg_text(arg)?;
            match arg {
                "--json" => command.json = true,
                "--plain" => command.plain = true,
                "-oN" | "-oJ" | "--service-matches" => {
                    let path = args
                        .next()
                        .ok_or_else(|| invalid(format!("{arg} needs a path")))?;
                    let slot = match arg {
                        "-oJ" => &mut command.json_file,
                        "--service-matches" => &mut command.service_matches,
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
