use super::theme::{Theme, Tone, width, wrap, write_buffer, write_line};
use ratatui::buffer::Buffer;
use ratatui::layout::{Constraint, Rect};
use ratatui::text::{Line, Text};
use ratatui::widgets::{Row, Table, Widget};
use std::io::{self, BufWriter, Write};

type Section = (&'static str, &'static [(&'static str, &'static str)]);

const SCAN_SECTIONS: &[Section] = &[
    (
        "Usage",
        &[
            (
                "port [options] <target>",
                "Scan a hostname, IP address, or IPv4 range such as 127.0.0.1-14",
            ),
            ("port serve", "Start the local REST API"),
            ("port update", "Update Port and its catalogs"),
        ],
    ),
    (
        "Port options",
        &[
            ("-h, --help", "Show help"),
            ("-V, --version", "Show version"),
            ("--json, -oJ <file>", "Write JSON to stdout or a file"),
            ("--plain", "Use plain output and disable live progress"),
            ("--no-progress", "Disable live progress"),
            (
                "--verbose",
                "Show collected host diagnostics in text output",
            ),
            ("--http-ports <ports>", "Probe HTTP on selected TCP ports"),
            ("--https-ports <ports>", "Probe HTTPS on selected TCP ports"),
            ("--tcp-timeout <time>", "TCP deadline per attempt"),
            ("--udp-timeout <time>", "UDP deadline per attempt"),
        ],
    ),
    (
        "Nmap flags · Discovery",
        &[
            ("-sT, -sU", "TCP connect or UDP discovery (default TCP)"),
            ("-6", "Use IPv6"),
            (
                "-p <ports>, -p-",
                "Select ports, ranges, service names, or all ports",
            ),
            ("-F", "Scan the 100 most common ports per protocol"),
            (
                "--top-ports <count>",
                "Scan the most common ports per protocol",
            ),
            (
                "--port-ratio <ratio>",
                "Select ports by minimum frequency (between 0 and 1)",
            ),
            ("--exclude-ports <ports>", "Skip selected ports"),
            (
                "-n, -Pn, -r",
                "Accepted defaults for DNS, host discovery, and scan order",
            ),
        ],
    ),
    (
        "Nmap flags · Services and diagnostics",
        &[
            ("-sV", "Identify services and versions"),
            (
                "--version-intensity <0-9>",
                "Set TCP probe intensity (default 9)",
            ),
            (
                "--version-light, --version-all",
                "Set probe intensity to 2 or 9",
            ),
            ("--allports", "Override service-probe port exclusions"),
            ("-O", "Collect OS evidence and Nmap family references"),
            ("--traceroute", "Collect an ICMP route trace"),
            (
                "-sC, --script http-title",
                "Show titles from captured HTTP responses",
            ),
            (
                "--script http-headers",
                "Show captured HTTP response headers",
            ),
            ("-A", "Combine service detection, scripts, and diagnostics"),
        ],
    ),
    (
        "Nmap flags · Timing and output",
        &[
            (
                "--host-timeout <time>",
                "Stop at the deadline and retain partial results",
            ),
            ("--scan-delay <time>", "Space out discovery attempts"),
            ("--max-retries <count>", "Retry timed-out discovery probes"),
            ("--max-rate <probes/s>", "Limit discovery starts per second"),
            ("--open", "Show confirmed open ports only"),
            (
                "--reason",
                "Show uncertain states and reasons in text output",
            ),
            ("-oN <file>", "Save a text report"),
        ],
    ),
];

#[derive(Clone, Copy)]
pub enum Help {
    Scan,
    Serve,
    Update,
}

impl Help {
    pub fn usage(self) -> &'static str {
        match self {
            Self::Scan => "port [options] <target>",
            Self::Serve => "port serve [--bind <loopback:port>] [--allow <ip> ...]",
            Self::Update => "port update [--verbose] [--no-progress]",
        }
    }

    fn sections(self) -> &'static [Section] {
        match self {
            Self::Scan => SCAN_SECTIONS,
            Self::Serve => &[(
                "Options",
                &[
                    (
                        "--bind <loopback:port>",
                        "Listen on loopback (default 127.0.0.1:8080)",
                    ),
                    ("--allow <ip>", "Allow this target IP (repeatable)"),
                ],
            )],
            Self::Update => &[(
                "Options",
                &[
                    ("--verbose", "Show the coverage report path"),
                    ("--no-progress", "Disable live progress"),
                ],
            )],
        }
    }
}

pub fn show_help(help: Help) -> io::Result<()> {
    show_help_plain(help, false)
}

pub fn show_help_plain(help: Help, plain: bool) -> io::Result<()> {
    let stdout = io::stdout();
    let width = width(&stdout, 88).min(104);
    let mut theme = Theme::detect(&stdout);
    theme.color &= !plain;
    let mut output = BufWriter::new(stdout.lock());
    write_help(&mut output, help, width, theme)?;
    output.flush()
}

fn write_help(out: &mut impl Write, help: Help, width: u16, theme: Theme) -> io::Result<()> {
    let title = match help {
        Help::Scan => "port  |  TCP and UDP service inventory",
        _ => help.usage(),
    };
    heading(out, title, width, theme)?;

    let sections = help.sections();
    let indent = if width >= 8 { "  " } else { "" };
    let content_width = width - indent.len() as u16;
    let offset = if content_width >= 6 { 2 } else { 0 };
    let label_width = sections
        .iter()
        .flat_map(|(_, entries)| entries.iter())
        .map(|(label, _)| label.len() as u16)
        .max()
        .unwrap_or_default();
    let columns = content_width >= label_width + 25;

    for (name, entries) in sections {
        writeln!(out)?;
        heading(out, name, width, theme)?;
        let mut height = 0;
        let rows =
            entries
                .iter()
                .map(|(label, description)| {
                    let cells = if columns {
                        vec![
                            wrap(label, label_width)
                                .into_iter()
                                .map(str::to_owned)
                                .collect(),
                            wrap(description, content_width - label_width - 3)
                                .into_iter()
                                .map(str::to_owned)
                                .collect(),
                        ]
                    } else {
                        let mut lines: Vec<String> = wrap(label, content_width)
                            .into_iter()
                            .map(str::to_owned)
                            .collect();
                        lines.extend(wrap(description, content_width - offset).into_iter().map(
                            |line| format!("{:indent$}{line}", "", indent = usize::from(offset)),
                        ));
                        vec![lines]
                    };
                    let row_height = cells.iter().map(Vec::len).max().unwrap_or_default() as u16;
                    height += row_height;
                    Row::new(cells.into_iter().map(|lines| {
                        Text::from(lines.into_iter().map(Line::from).collect::<Vec<_>>())
                    }))
                    .height(row_height)
                })
                .collect::<Vec<_>>();
        let widths = if columns {
            vec![Constraint::Length(label_width), Constraint::Fill(1)]
        } else {
            vec![Constraint::Fill(1)]
        };
        let area = Rect::new(0, 0, content_width, height);
        let mut buffer = Buffer::empty(area);
        Table::new(rows, widths)
            .column_spacing(3)
            .render(area, &mut buffer);
        write_buffer(out, &buffer, indent)?;
    }
    Ok(())
}

fn heading(out: &mut impl Write, text: &str, width: u16, theme: Theme) -> io::Result<()> {
    let ascii;
    let text = if theme.unicode {
        text
    } else {
        ascii = text.replace(" · ", " | ");
        &ascii
    };
    for line in wrap(text, width) {
        write_line(out, Line::styled(line, theme.style(Tone::Heading)))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aligns_groups_at_wide_and_narrow_widths() {
        let render = |width| {
            let mut output = Vec::new();
            write_help(
                &mut output,
                Help::Scan,
                width,
                Theme {
                    color: false,
                    unicode: true,
                },
            )
            .unwrap();
            String::from_utf8(output).unwrap()
        };
        let wide = render(88);
        let description_column = wide
            .lines()
            .find_map(|line| line.find("Scan a host"))
            .unwrap();
        for (_, entries) in SCAN_SECTIONS {
            for (flag, description) in *entries {
                let row = wide
                    .lines()
                    .find(|line| line.starts_with(&format!("  {flag} ")))
                    .unwrap();
                assert!(
                    row[description_column..]
                        .starts_with(description.split_whitespace().next().unwrap())
                );
            }
        }
        let narrow = render(42);
        assert!(narrow.lines().all(|line| line.chars().count() <= 42));
        assert!(narrow.contains("\n  --json, -oJ <file>\n    Write JSON to stdout or a file\n"));
        assert!(narrow.contains("\n  --version-light, --version-all\n"));
        assert!(render(24).lines().all(|line| line.chars().count() <= 24));
        assert!(!wide.contains('\x1b') && !narrow.contains('\x1b'));
    }
}
