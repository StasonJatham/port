use port::{
    options,
    report::{ScanReport, Status},
};
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

pub(crate) struct ScanCommand {
    pub(crate) target: String,
    pub(crate) flags: Vec<String>,
    pub(crate) plain: bool,
    json: bool,
    text_file: Option<PathBuf>,
    json_file: Option<PathBuf>,
}

impl ScanCommand {
    pub(crate) fn stdout_is_json(&self) -> bool {
        self.json
            || self
                .json_file
                .as_ref()
                .is_some_and(|p| p.as_os_str() == "-")
    }

    pub(crate) fn write(self, report: &ScanReport) -> io::Result<ExitCode> {
        let stdout_is_json = self.stdout_is_json();
        for (path, json) in [(self.text_file, false), (self.json_file, true)] {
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

    pub(crate) fn parse(args: &[String]) -> io::Result<Self> {
        let mut command = Self {
            target: String::new(),
            flags: Vec::new(),
            plain: false,
            json: false,
            text_file: None,
            json_file: None,
        };
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--json" => command.json = true,
                "--plain" => command.plain = true,
                "-oN" | "-oJ" => {
                    let path = args
                        .next()
                        .ok_or_else(|| invalid(format!("{arg} needs a path")))?;
                    let slot = if arg == "-oJ" {
                        &mut command.json_file
                    } else {
                        &mut command.text_file
                    };
                    if slot.is_some() {
                        return Err(invalid(format!("{arg} can only be specified once")));
                    }
                    *slot = Some(PathBuf::from(path));
                }
                flag if flag.starts_with('-') => {
                    command.flags.push(arg.clone());
                    if options::takes_value(flag) {
                        command.flags.push(
                            args.next()
                                .ok_or_else(|| invalid(format!("{flag} needs a value")))?
                                .clone(),
                        );
                    }
                }
                _ if command.target.is_empty() => command.target.clone_from(arg),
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

pub(crate) fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}
