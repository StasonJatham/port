use crate::options::Options;
use crate::report::display_safe;
use ratatui::text::{Line, Span};
use std::fmt;
use std::io::{self, BufWriter, Write};
use std::net::SocketAddr;
use unicode_width::UnicodeWidthStr;

mod help;
mod inline;
mod progress;
mod results;
mod theme;

pub use help::{Help, show_help, show_help_plain};
pub use progress::{
    ScanProgress, UpdateInterrupt, UpdateStage, interrupt_signal, watch_scan, watch_scan_setup,
    with_update_progress,
};
pub use results::write_scan;
use theme::{Theme, Tone, width, wrap, write_line};

#[derive(Clone, Copy, Default)]
pub struct Scope {
    protocols: &'static str,
}

impl From<&Options> for Scope {
    fn from(options: &Options) -> Self {
        let protocols = match (options.tcp.is_empty(), options.udp.is_empty()) {
            (false, false) => "TCP + UDP",
            (false, true) => "TCP",
            (true, false) => "UDP",
            (true, true) => "",
        };
        Self { protocols }
    }
}

pub fn banner(live: bool) {
    let stderr = io::stderr();
    let _ = status_line(
        &mut stderr.lock(),
        &stderr,
        Tone::Heading,
        "",
        if live {
            "Port · service inventory"
        } else {
            "port"
        },
    );
}

pub fn with_update_spinner<T>(update: impl FnOnce() -> T) -> T {
    match UpdateInterrupt::new() {
        Ok(interrupt) => with_update_progress(true, &interrupt, |_| update()),
        Err(_) => update(),
    }
}

pub fn update_complete(message: fmt::Arguments<'_>) -> io::Result<()> {
    let stdout = io::stdout();
    let marker = if theme::capable(&stdout) {
        Theme::detect(&stdout).symbol("✓ ", "+ ")
    } else {
        ""
    };
    status_line(
        &mut stdout.lock(),
        &stdout,
        Tone::Success,
        marker,
        &message.to_string(),
    )
}

pub fn diagnostic(message: &str) -> io::Result<()> {
    diagnostic_plain(message, false)
}

pub fn diagnostic_plain(message: &str, plain: bool) -> io::Result<()> {
    let stderr = io::stderr();
    if plain || !theme::capable(&io::stdout()) {
        return writeln!(stderr.lock(), "port: {}", display_safe(message));
    }
    status_line(&mut stderr.lock(), &stderr, Tone::Error, "port: ", message)
}

pub(crate) fn serve_ready(address: SocketAddr) -> io::Result<()> {
    let stderr = io::stderr();
    let mut output = BufWriter::new(stderr.lock());
    let theme = Theme::detect(&stderr);
    write_line(
        &mut output,
        Line::from(vec![
            Span::styled("port API listening on ", theme.style(Tone::Heading)),
            Span::raw(format!("http://{address}")),
        ]),
    )?;
    output.flush()
}

pub fn version() -> io::Result<()> {
    let stdout = io::stdout();
    let theme = Theme::detect(&stdout);
    write_line(
        &mut stdout.lock(),
        Line::from(vec![
            Span::styled("port ", theme.style(Tone::Heading)),
            Span::raw(env!("CARGO_PKG_VERSION")),
        ]),
    )
}

fn status_line(
    out: &mut impl Write,
    stream: &impl io::IsTerminal,
    tone: Tone,
    marker: &str,
    message: &str,
) -> io::Result<()> {
    let theme = Theme::detect(stream);
    let status_width = width(stream, u16::MAX);
    let message = display_safe(message);
    let body_width = status_width.saturating_sub(marker.width() as u16);
    if body_width < 8 {
        for line in wrap(&format!("{marker}{message}"), status_width) {
            write_line(out, Line::from(line).style(theme.style(tone)))?;
        }
        return Ok(());
    }
    let indent = " ".repeat(marker.width());
    for (index, line) in wrap(&message, body_width).into_iter().enumerate() {
        let prefix = if index == 0 { marker } else { &indent };
        write_line(
            out,
            Line::from(vec![
                Span::styled(prefix, theme.style(tone)),
                Span::raw(line),
            ]),
        )?;
    }
    Ok(())
}
