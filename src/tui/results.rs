use super::theme::{
    Theme, Tone, capable, text as wrapped_text, width, wrap, write_buffer, write_line,
};
use crate::report::{
    Finding, PortState, ScanPerformance, ScanReport, Status, TextOutput, display_safe,
    finding_details, service_text,
};
use ratatui::buffer::Buffer;
use ratatui::layout::{Constraint, Rect};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Cell, Row, Table, Widget};
use std::io::{self, Write};

const BATCH_ROWS: usize = 32;
const COLUMN_SPACING: u16 = 2;
const PORT_WIDTH: u16 = 10;

pub fn write_scan(
    mut out: impl Write,
    report: &ScanReport,
    text: TextOutput,
    performance: &ScanPerformance,
    plain: bool,
) -> io::Result<()> {
    let stdout = io::stdout();
    if plain || !capable(&stdout) {
        return report.write_text(&mut out, text, Some(performance), false);
    }
    write_report(
        &mut out,
        report,
        text,
        Some(performance),
        width(&stdout, 80).min(160),
        Theme::detect(&stdout),
    )
}

fn write_report(
    out: &mut impl Write,
    report: &ScanReport,
    text: TextOutput,
    performance: Option<&ScanPerformance>,
    width: u16,
    theme: Theme,
) -> io::Result<()> {
    let prefix = "Scan for ";
    let target = display_safe(&report.target);
    let subject = Span::styled(target.as_str(), theme.style(Tone::Heading));
    if prefix.len() + subject.width() <= usize::from(width) {
        write_line(out, Line::from(vec![Span::raw(prefix), subject]))?;
    } else {
        for line in wrap(prefix.trim_end(), width) {
            writeln!(out, "{line}")?;
        }
        styled_lines(out, &target, width, theme, Tone::Heading)?;
    }
    let mut findings = report.visible_findings(text).peekable();
    if findings.peek().is_none() {
        styled_lines(out, "No findings to display", width, theme, Tone::Muted)?;
    } else {
        let address_width = report
            .addresses
            .iter()
            .map(|address| address.to_string().len() as u16)
            .fold(7, u16::max);
        let state_width = if text.show_reasons { 13 } else { 6 };
        let fixed = address_width + PORT_WIDTH + state_width + COLUMN_SPACING * 3;
        if width >= fixed + 12 {
            let columns = Columns {
                address: address_width,
                state: state_width,
                service: width - fixed,
            };
            write_table(out, findings, text, width, columns, theme)?;
        } else {
            for finding in findings {
                let port = format!("{}/{}", finding.port, finding.protocol.label());
                let state = finding.state.label();
                styled_lines(out, &finding.address.to_string(), width, theme, Tone::Muted)?;
                styled_lines(
                    out,
                    &format!("  {port}  {state}"),
                    width,
                    theme,
                    state_tone(finding.state),
                )?;
                let service = service_text(finding);
                if !service.is_empty() {
                    styled_lines(out, &format!("  {service}"), width, theme, Tone::Heading)?;
                }
                write_notes(out, finding, text, width, theme)?;
            }
        }
    }

    writeln!(out)?;
    let (summary, stats) = report.summary(performance);
    let status = match report.status {
        Status::Completed => Tone::Success,
        Status::Cancelled => Tone::Warning,
        Status::Failed => Tone::Error,
        Status::Running => Tone::Active,
    };
    write_summary(out, &summary, width, theme, status)?;
    if let Some(stats) = stats {
        write_summary(out, &stats, width, theme, Tone::Muted)?;
    }
    if text.verbose {
        let mut lines = WrappedLines {
            out,
            width,
            line: Vec::new(),
        };
        report.write_host_diagnostics(&mut lines, text)?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Columns {
    address: u16,
    state: u16,
    service: u16,
}

fn write_table<'a>(
    out: &mut impl Write,
    findings: impl Iterator<Item = &'a Finding>,
    text: TextOutput,
    width: u16,
    columns: Columns,
    theme: Theme,
) -> io::Result<()> {
    let constraints = [
        Constraint::Length(columns.address),
        Constraint::Length(PORT_WIDTH),
        Constraint::Length(columns.state),
        Constraint::Length(columns.service),
    ];
    let header = Row::new([
        Line::from("ADDRESS"),
        Line::from("PORT").right_aligned(),
        Line::from("STATE"),
        Line::from("SERVICE"),
    ])
    .style(theme.style(Tone::Heading));
    let mut buffer = Buffer::empty(Rect::new(0, 0, width, 0));
    let mut rows = vec![header];
    let mut height = 1;
    let mut flush = |out: &mut _, rows: &mut Vec<Row<'_>>, height: &mut u16| {
        if rows.is_empty() {
            return Ok(());
        }
        let area = Rect::new(0, 0, width, *height);
        buffer.resize(area);
        buffer.reset();
        Table::new(rows.drain(..), constraints)
            .column_spacing(COLUMN_SPACING)
            .render(area, &mut buffer);
        *height = 0;
        write_buffer(out, &buffer, "")
    };

    for finding in findings {
        let port = format!("{}/{}", finding.port, finding.protocol.label());
        if finding.service.is_none() {
            flush(out, &mut rows, &mut height)?;
            let address_width = usize::from(columns.address);
            let port_width = usize::from(PORT_WIDTH);
            write!(
                out,
                "{:<address_width$}  {port:>port_width$}  ",
                finding.address.to_string(),
            )?;
            if finding.state == PortState::Closed {
                writeln!(out, "{}", finding.state.label())?;
            } else {
                write_line(
                    out,
                    Line::styled(
                        finding.state.label(),
                        theme.style(state_tone(finding.state)),
                    ),
                )?;
            }
            if text.show_reasons {
                write_notes(out, finding, text, width, theme)?;
            }
            continue;
        }
        let service = service_text(finding);
        let detail = Text::from(
            wrapped_text(&service, columns.service)
                .lines
                .into_iter()
                .map(|line| Line::from(line.to_string()))
                .collect::<Vec<_>>(),
        );
        let row_height = detail.height() as u16;
        height += row_height;
        rows.push(
            Row::new([
                Cell::from(finding.address.to_string()),
                Cell::from(Line::from(port).right_aligned()),
                Cell::from(finding.state.label()).style(theme.style(state_tone(finding.state))),
                Cell::from(detail),
            ])
            .height(row_height),
        );
        let notes = text.show_reasons
            || finding
                .service
                .as_ref()
                .is_some_and(|service| service.fingerprint.is_some());
        if rows.len() == BATCH_ROWS || notes {
            flush(out, &mut rows, &mut height)?;
        }
        if notes {
            write_notes(out, finding, text, width, theme)?;
        }
    }
    flush(out, &mut rows, &mut height)
}

fn write_notes(
    out: &mut impl Write,
    finding: &Finding,
    text: TextOutput,
    width: u16,
    theme: Theme,
) -> io::Result<()> {
    if text.show_reasons {
        styled_lines(
            out,
            &format!("  Reason  {}", display_safe(finding.reason)),
            width,
            theme,
            Tone::Muted,
        )?;
    }
    finding_details(finding, |label, value| {
        let note = if label.is_empty() {
            format!("    {}", display_safe(value))
        } else {
            format!("  {}  {}", display_safe(label), display_safe(value))
        };
        styled_lines(out, &note, width, theme, Tone::Muted)
    })
}

fn write_summary(
    out: &mut impl Write,
    content: &str,
    width: u16,
    theme: Theme,
    tone: Tone,
) -> io::Result<()> {
    let ascii;
    let content = if theme.unicode {
        content
    } else {
        ascii = content.replace(" · ", " | ").replace(" µs", " us");
        &ascii
    };
    for (index, line) in wrap(content, width).into_iter().enumerate() {
        if let (0, Some((label, rest))) = (index, line.split_once(' ')) {
            write_line(
                out,
                Line::from(vec![
                    Span::styled(label, theme.style(tone)),
                    Span::raw(" "),
                    Span::raw(rest),
                ]),
            )?;
        } else {
            writeln!(out, "{line}")?;
        }
    }
    Ok(())
}

fn styled_lines(
    out: &mut impl Write,
    content: &str,
    width: u16,
    theme: Theme,
    tone: Tone,
) -> io::Result<()> {
    for line in wrap(content, width) {
        write_line(out, Line::styled(line, theme.style(tone)))?;
    }
    Ok(())
}

fn state_tone(state: PortState) -> Tone {
    match state {
        PortState::Open => Tone::Success,
        PortState::Closed => Tone::Muted,
        _ => Tone::Warning,
    }
}

struct WrappedLines<'a, W> {
    out: &'a mut W,
    width: u16,
    line: Vec<u8>,
}

impl<W: Write> Write for WrappedLines<'_, W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        for part in data.split_inclusive(|&byte| byte == b'\n') {
            if let Some(text) = part.strip_suffix(b"\n") {
                self.line.extend_from_slice(text);
                for line in wrap(&String::from_utf8_lossy(&self.line), self.width) {
                    writeln!(self.out, "{line}")?;
                }
                self.line.clear();
            } else {
                self.line.extend_from_slice(part);
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        options::Options,
        report::{Confidence, Protocol, Service},
        request::ScanRequest,
    };
    use unicode_width::UnicodeWidthStr;

    #[test]
    fn tables_keep_all_rows_and_wrap_wide_text() {
        let address = "2001:db8:abcd:ef01:2345:6789:abcd:ef01".parse().unwrap();
        let mut report = ScanReport::new(&ScanRequest {
            target: "fixture".into(),
            addresses: vec![address],
            options: Options::parse(&[]).unwrap(),
        });
        for port in 1..=90 {
            report.findings.push(Finding {
                address,
                protocol: Protocol::Tcp,
                port,
                state: PortState::Open,
                reason: "connected",
                service: Some(Service {
                    name: "サービス-é".into(),
                    confidence: Confidence::Observed,
                    product: None,
                    version: None,
                    evidence: None,
                    fingerprint: None,
                }),
            });
        }
        for width in [12, 38, 72, 100] {
            let mut out = Vec::new();
            let theme = Theme {
                color: false,
                unicode: true,
            };
            let options = TextOutput {
                show_reasons: false,
                verbose: false,
            };
            write_report(&mut out, &report, options, None, width, theme).unwrap();
            let out = String::from_utf8(out).unwrap();
            assert_eq!(out.matches("/tcp").count(), 90);
            assert_eq!(out.matches("サービス-é").count(), 90);
            assert!(out.lines().all(|line| line.width() <= usize::from(width)));
            assert!(!out.contains('\x1b'));
        }
    }
}
