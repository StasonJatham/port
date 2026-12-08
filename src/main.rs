use port::{
    api, options,
    report::{ScanReport, Status, TextOutput},
    scan, tui,
};
use std::ffi::{OsStr, OsString};
use std::io::{self, IsTerminal, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

mod update;

fn main() -> ExitCode {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    match command(&args) {
        Ok(code) => code,
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(err) => {
            let plain = args.iter().any(|arg| arg == "--plain" || arg == "--json")
                || args
                    .windows(2)
                    .any(|pair| pair[0] == "-oJ" && pair[1] == "-");
            let _ = tui::diagnostic_plain(&err.to_string(), plain);
            ExitCode::FAILURE
        }
    }
}

fn command(args: &[OsString]) -> io::Result<ExitCode> {
    match args.first().map(|arg| arg_text(arg)).transpose()? {
        None | Some("-h" | "--help") => tui::show_help(tui::Help::Scan)?,
        Some("-V" | "--version") => tui::version()?,
        Some("-update" | "update") => return update_command(&args[1..]),
        Some("serve") => {
            if matches!(
                args.get(1).and_then(|arg| arg.to_str()),
                Some("-h" | "--help")
            ) {
                tui::show_help(tui::Help::Serve)?;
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
            tui::show_help_plain(tui::Help::Scan, args.iter().any(|arg| arg == "--plain"))?;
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

fn update_command(args: &[OsString]) -> io::Result<ExitCode> {
    let mut verbose = false;
    let mut progress = true;
    for arg in args {
        match arg_text(arg)? {
            "-h" | "--help" => {
                tui::show_help(tui::Help::Update)?;
                return Ok(ExitCode::SUCCESS);
            }
            "--verbose" => verbose = true,
            "--no-progress" => progress = false,
            _ => return Err(invalid(format!("Usage: {}", tui::Help::Update.usage()))),
        }
    }
    let interrupt = tui::UpdateInterrupt::new()?;
    let (binary, catalog) = tui::with_update_progress(progress, &interrupt, |stage| {
        stage(tui::UpdateStage::Catalogs);
        let catalog = options::Options::update_catalogs_with_summary();
        if interrupt.code().is_some() {
            return (Ok(None), catalog);
        }
        stage(tui::UpdateStage::Executable);
        (update::executable(|| interrupt.code().is_some()), catalog)
    });
    if let Some(code) = interrupt.code() {
        tui::diagnostic("update cancelled")?;
        return Ok(ExitCode::from(code));
    }
    let binary = binary
        .map_err(|error| io::Error::other(format!("executable update failed: {error}")))
        .and_then(|version| match version {
            Some(version) => tui::update_complete(format_args!("Port updated to v{version}")),
            None => tui::update_complete(format_args!(
                "Port up to date · v{}",
                env!("CARGO_PKG_VERSION")
            )),
        });
    let catalog = catalog
        .map_err(|error| io::Error::other(format!("catalog update failed: {error}")))
        .and_then(|update| show_catalog_update(update, verbose));
    match (binary, catalog) {
        (Err(binary), Err(catalog)) => Err(io::Error::other(format!("{binary}. {catalog}"))),
        (binary, catalog) => binary.and(catalog),
    }?;
    Ok(ExitCode::SUCCESS)
}

fn show_catalog_update(update: options::CatalogUpdate, verbose: bool) -> io::Result<()> {
    let status = if update.files_changed == 0 {
        "Catalog up to date"
    } else {
        "Catalog updated"
    };
    let unsupported = if update.unsupported > 0 {
        format!(" ({} unsupported)", update.unsupported)
    } else {
        String::new()
    };
    tui::update_complete(format_args!(
        "{status} · {} fingerprints{unsupported} · {}/{} files changed",
        update.imported, update.files_changed, update.files_total
    ))?;
    if verbose {
        writeln!(
            io::stdout().lock(),
            "Coverage report saved to {}",
            update.report_path().display()
        )?;
    }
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
    let cancel = CancellationToken::new();
    let exit_signal = Arc::new(AtomicU8::new(130));
    let sigint = tokio::spawn({
        let cancel = cancel.clone();
        let exit_signal = exit_signal.clone();
        async move {
            exit_signal.store(tui::interrupt_signal().await, Ordering::Relaxed);
            cancel.cancel();
        }
    });
    let interactive = !stdout_is_json && io::stderr().is_terminal() && io::stdout().is_terminal();
    let live = interactive && !command.plain && command.progress;
    let display = live.then(|| {
        let progress = Arc::new(tui::ScanProgress::default());
        let monochrome = std::env::var_os("NO_COLOR").is_some();
        let done = CancellationToken::new();
        let task = tokio::spawn(tui::watch_scan_setup(
            command.target.clone(),
            progress.clone(),
            monochrome,
            done.clone(),
        ));
        (progress, done.drop_guard(), task)
    });
    let resolved = tokio::select! {
        biased;
        _ = cancel.cancelled() => None,
        result = scan::resolve(&command.target, options) => Some(result),
    };
    let request = match resolved {
        Some(Ok(request)) => request,
        result => {
            if let Some((_, done, task)) = display {
                drop(done);
                let _ = task.await;
            }
            sigint.abort();
            return match result {
                Some(Err(error)) => Err(invalid(error)),
                _ => Ok(ExitCode::from(exit_signal.load(Ordering::Relaxed))),
            };
        }
    };
    let state = Arc::new(Mutex::new(ScanReport::new(&request)));
    if let Some((progress, _, _)) = &display {
        progress.discover(state.clone(), tui::Scope::from(&request.options));
    }
    let performance = scan::run_with_performance(request, state.clone(), cancel).await;
    if let Some((_, done, task)) = display {
        drop(done);
        let _ = task.await;
    }
    sigint.abort();

    let report = state.lock().unwrap_or_else(|e| e.into_inner());
    for (path, json) in [(command.text_file, false), (command.json_file, true)] {
        if let Some(path) = path.filter(|p| p.as_os_str() != "-") {
            report.write_file_with_options(&path, json, command.text, Some(&performance))?;
        }
    }
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    if stdout_is_json {
        report.write_with_options(&mut stdout, true, command.text, Some(&performance))?;
    } else {
        tui::write_scan(
            &mut stdout,
            &report,
            command.text,
            &performance,
            command.plain,
        )?;
    }
    std::io::Write::flush(&mut stdout)?;
    if !stdout_is_json && let Some(error) = &report.error {
        tui::diagnostic_plain(&error.message, command.plain)?;
    }
    Ok(match report.status {
        Status::Completed => ExitCode::SUCCESS,
        Status::Cancelled => ExitCode::from(exit_signal.load(Ordering::Relaxed)),
        _ => ExitCode::FAILURE,
    })
}

struct ScanCommand {
    target: String,
    flags: Vec<String>,
    plain: bool,
    progress: bool,
    json: bool,
    text: TextOutput,
    text_file: Option<PathBuf>,
    json_file: Option<PathBuf>,
}

impl ScanCommand {
    fn parse(args: &[OsString]) -> io::Result<Self> {
        let mut command = Self {
            target: String::new(),
            flags: Vec::new(),
            plain: false,
            progress: true,
            json: false,
            text: TextOutput {
                show_reasons: false,
                verbose: false,
            },
            text_file: None,
            json_file: None,
        };
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            let arg = arg_text(arg)?;
            match arg {
                "--json" => command.json = true,
                "--reason" => command.text.show_reasons = true,
                "--verbose" => command.text.verbose = true,
                "--plain" => command.plain = true,
                "--no-progress" => command.progress = false,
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
