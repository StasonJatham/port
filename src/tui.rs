use crate::options::Options;
use crate::report::{
    Confidence, Coverage, Finding, PortState, Protocol, ScanReport, Status, display_safe,
};
use crossterm::cursor::{MoveTo, Show};
use crossterm::style::{Print, PrintStyledContent, Stylize};
use crossterm::terminal::{Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen, size};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, BorderType, Cell, LineGauge, Paragraph, Row, Table};
use ratatui::{Frame, Terminal};
use std::collections::VecDeque;
use std::fmt;
use std::io::{self, BufWriter, IsTerminal, Write};
use std::net::IpAddr;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::runtime::Handle;
use tokio_util::sync::CancellationToken;

mod help;
pub use help::{Help, show_help};

const LOGO: &str = include_str!("../assets/port-banner.txt");
const START_DELAY: Duration = Duration::from_millis(100);
const FRAME_INTERVAL: Duration = Duration::from_millis(125);
const SPINNER: [char; 8] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧'];
const MAX_ROWS: usize = 14;

pub fn banner(live: bool) {
    if live && size().is_ok_and(|(width, height)| width >= 16 && height >= 10) {
        eprintln!("{LOGO}port\n");
    } else {
        eprintln!("port");
    }
}

pub fn with_update_spinner<T>(update: impl FnOnce() -> T) -> T {
    let mut output = io::stderr();
    if !terminal_updates(&output) || !size().is_ok_and(|(width, _)| width >= 21) {
        return update();
    }
    let color = std::env::var_os("NO_COLOR").is_none();
    std::thread::scope(|scope| {
        let (stop, finished) = mpsc::channel::<()>();
        scope.spawn(move || {
            if finished.recv_timeout(START_DELAY) != Err(RecvTimeoutError::Timeout) {
                return;
            }
            for frame in SPINNER.into_iter().cycle() {
                let frame = if color { frame.cyan() } else { frame.stylize() };
                if crossterm::execute!(
                    output,
                    Print('\r'),
                    PrintStyledContent(frame),
                    Print(" Updating catalogs…")
                )
                .is_err()
                    || finished.recv_timeout(FRAME_INTERVAL) != Err(RecvTimeoutError::Timeout)
                {
                    break;
                }
            }
            let _ = crossterm::execute!(output, Print('\r'), Clear(ClearType::UntilNewLine));
        });
        let result = update();
        drop(stop);
        result
    })
}

pub fn update_complete(message: fmt::Arguments<'_>) -> io::Result<()> {
    let stdout = io::stdout();
    let mut output = stdout.lock();
    if terminal_updates(&stdout) {
        let check = if std::env::var_os("NO_COLOR").is_none() {
            '✓'.green().bold()
        } else {
            '✓'.stylize()
        };
        crossterm::queue!(output, PrintStyledContent(check), Print(' '))?;
    }
    writeln!(output, "{message}")
}

fn terminal_updates(output: &impl IsTerminal) -> bool {
    output.is_terminal()
        && std::env::var_os("TERM").as_deref() != Some(std::ffi::OsStr::new("dumb"))
}

#[derive(Clone, Copy, Default)]
pub struct Scope {
    protocols: &'static str,
    services: bool,
}

impl From<&Options> for Scope {
    fn from(options: &Options) -> Self {
        let protocols = match (options.tcp.is_empty(), options.udp.is_empty()) {
            (false, false) => "TCP + UDP",
            (false, true) => "TCP",
            (true, false) => "UDP",
            (true, true) => "",
        };
        Self {
            protocols,
            services: options.version,
        }
    }
}

pub async fn watch_scan(
    state: Arc<Mutex<ScanReport>>,
    monochrome: bool,
    done: CancellationToken,
    scope: Scope,
) -> io::Result<()> {
    let _guard = done.clone().drop_guard();
    let started = Instant::now();
    tokio::select! {
        biased;
        _ = done.cancelled() => return Ok(()),
        _ = tokio::time::sleep(START_DELAY) => {}
    }
    tokio::task::spawn_blocking(move || render(state, monochrome, done, scope, started))
        .await
        .map_err(io::Error::other)?
}

struct Screen;

impl Drop for Screen {
    fn drop(&mut self) {
        let _ = crossterm::execute!(io::stderr(), LeaveAlternateScreen, Show);
    }
}

fn render(
    state: Arc<Mutex<ScanReport>>,
    monochrome: bool,
    done: CancellationToken,
    scope: Scope,
    started: Instant,
) -> io::Result<()> {
    let mut activity = Activity::default();
    let Some(mut view) = activity.observe(&state) else {
        return Ok(());
    };
    if done.is_cancelled() {
        return Ok(());
    }
    let runtime = Handle::current();
    let _screen = Screen;
    crossterm::execute!(
        io::stderr(),
        EnterAlternateScreen,
        Clear(ClearType::All),
        MoveTo(0, 0)
    )?;
    let mut terminal = Terminal::new(CrosstermBackend::new(BufWriter::new(io::stderr())))?;
    let mut ticks = 0;
    loop {
        let frame_start = Instant::now();
        terminal.draw(|frame| {
            draw(
                frame,
                &view,
                scope,
                started.elapsed(),
                SPINNER[ticks % SPINNER.len()],
                monochrome,
            )
        })?;
        ticks += 1;
        runtime.block_on(async {
            tokio::select! {
                _ = done.cancelled() => {}
                _ = tokio::time::sleep(FRAME_INTERVAL.saturating_sub(frame_start.elapsed())) => {}
            }
        });
        if done.is_cancelled() {
            break;
        }
        let Some(next) = activity.observe(&state) else {
            break;
        };
        view = next;
    }
    Ok(())
}

#[derive(Default)]
struct Activity {
    seen: usize,
    open: usize,
    open_tcp: bool,
    closed: usize,
    recent_open: VecDeque<usize>,
    recent_closed: VecDeque<usize>,
}

struct View {
    target: String,
    addresses: usize,
    first_address: Option<IpAddr>,
    coverage: Coverage,
    open: usize,
    open_tcp: bool,
    closed: usize,
    recent: Vec<Finding>,
}

impl Activity {
    fn observe(&mut self, state: &Mutex<ScanReport>) -> Option<View> {
        let report = state.lock().unwrap_or_else(PoisonError::into_inner);
        if report.status != Status::Running {
            return None;
        }
        if self.seen > report.findings.len() {
            *self = Self::default();
        }
        for (index, row) in report.findings.iter().enumerate().skip(self.seen) {
            let recent = match row.state {
                PortState::Open => {
                    self.open += 1;
                    self.open_tcp |= row.protocol == Protocol::Tcp;
                    &mut self.recent_open
                }
                PortState::Closed => {
                    self.closed += 1;
                    &mut self.recent_closed
                }
                _ => continue,
            };
            if recent.len() == MAX_ROWS {
                recent.pop_front();
            }
            recent.push_back(index);
        }
        self.seen = report.findings.len();
        let recent = self
            .recent_open
            .iter()
            .rev()
            .chain(self.recent_closed.iter().rev())
            .take(MAX_ROWS)
            .map(|&index| report.findings[index].clone())
            .collect();
        Some(View {
            target: report.target.clone(),
            addresses: report.addresses.len(),
            first_address: report.addresses.first().copied(),
            coverage: report.coverage,
            open: self.open,
            open_tcp: self.open_tcp,
            closed: self.closed,
            recent,
        })
    }
}

fn draw(
    frame: &mut Frame<'_>,
    view: &View,
    scope: Scope,
    elapsed: Duration,
    spinner: char,
    mono: bool,
) {
    let area = frame.area();
    let wide = area.width >= 64 && area.height >= 20;
    let horizontal = if area.width >= 38 { 2 } else { 0 };
    let vertical = u16::from(area.height >= 12);
    let area = Rect::new(
        horizontal,
        vertical,
        area.width.saturating_sub(horizontal * 2).min(118),
        area.height.saturating_sub(vertical * 2).min(26),
    );
    let seconds = elapsed.as_secs_f64();
    let Coverage {
        total,
        attempted,
        completed,
    } = view.coverage;
    let active = accent(Color::Cyan, mono);
    let heading = Style::new().add_modifier(Modifier::BOLD);
    let target_style = active.add_modifier(Modifier::BOLD);
    let target = display_safe(&view.target);
    let progress = format!("{completed}/{total} checked");

    if area.height < 8 || area.width < 26 {
        frame.render_widget(
            Paragraph::new(vec![
                Line::from(vec![
                    Span::styled("port  ", heading),
                    Span::styled(target, target_style),
                ]),
                Line::raw(progress),
                Line::raw(format!("{} open · {seconds:.1}s", view.open)),
            ]),
            area,
        );
        return;
    }

    let [header, gauge, metrics, _, findings, footer] = Layout::vertical([
        Constraint::Length(if wide { 7 } else { 2 }),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(u16::from(area.height >= 12)),
        Constraint::Min(2),
        Constraint::Length(1),
    ])
    .areas(area);
    let services = completed == total && scope.services && view.open_tcp;
    let phase = if services {
        "Identifying services"
    } else {
        "Checking ports"
    };
    let address_label = match (view.addresses, view.first_address) {
        (1, Some(address)) if address.to_string() != target => address.to_string(),
        (count, _) if count > 1 => format!("{count} addresses"),
        _ => String::new(),
    };
    let scope_label = match (scope.protocols, address_label.as_str()) {
        ("", address) => address.to_owned(),
        (protocols, "") => protocols.to_owned(),
        (protocols, address) => format!("{protocols} · {address}"),
    };
    let status = Line::styled(format!("{spinner} {phase}"), active);

    if wide {
        let [brand, details] =
            Layout::horizontal([Constraint::Length(18), Constraint::Min(0)]).areas(header);
        frame.render_widget(Paragraph::new(LOGO), brand);
        frame.render_widget(
            Paragraph::new(vec![
                Line::styled("port", heading),
                Line::styled(target, target_style),
                Line::raw(scope_label),
                Line::default(),
                status,
            ]),
            details,
        );
    } else {
        let status = if area.width >= 48 && !scope_label.is_empty() {
            Line::from(vec![
                Span::styled(format!("{spinner} {phase}"), active),
                Span::raw(format!("  ·  {scope_label}")),
            ])
        } else {
            status
        };
        frame.render_widget(
            Paragraph::new(vec![
                Line::from(vec![
                    Span::styled("port  ", heading),
                    Span::styled(target, target_style),
                ]),
                status,
            ]),
            header,
        );
    }

    let ratio = completed as f64 / total.max(1) as f64;
    let ratio = ratio.clamp(0.0, 1.0);
    frame.render_widget(
        LineGauge::default()
            .label(Line::raw(format!("{progress}  {:.0}%", ratio * 100.0)))
            .ratio(ratio)
            .filled_style(active.add_modifier(Modifier::BOLD))
            .unfilled_style(Style::new().add_modifier(Modifier::DIM)),
        gauge,
    );

    let mut stats = vec![
        Span::styled(format!("{} open", view.open), accent(Color::Green, mono)),
        Span::raw(format!("  ·  {seconds:.1}s")),
    ];
    if area.width >= 42 && view.closed > 0 {
        stats.push(Span::raw(format!("  ·  {} closed", view.closed)));
    }
    if area.width >= 56 && !services {
        let in_flight = attempted.saturating_sub(completed);
        let rate = completed as f64 / seconds.max(f64::EPSILON);
        stats.push(Span::raw(format!("  ·  {in_flight} in flight")));
        if completed > 0 {
            stats.push(Span::raw(format!("  ·  {rate:.0} ports/s")));
        }
    }
    frame.render_widget(Line::from(stats), metrics);
    draw_findings(frame, findings, view, mono);
    frame.render_widget(Line::raw("Ctrl+C  Cancel"), footer);
}

fn draw_findings(frame: &mut Frame<'_>, area: Rect, view: &View, mono: bool) {
    let visible = view.open + view.closed;
    if area.height < 4 {
        if let Some(row) = view.recent.first() {
            let latest = format!(
                "{} / {}  {}",
                row.port,
                row.protocol.label(),
                row.state.label()
            );
            frame.render_widget(Paragraph::new(latest), area);
        }
        return;
    }
    let address_column = (view.addresses > 1)
        .then(|| {
            view.recent
                .iter()
                .map(|row| row.address.to_string().len() as u16)
                .fold(7, u16::max)
        })
        .filter(|width| area.width >= width + 37);
    let stacked_address = view.addresses > 1 && address_column.is_none() && area.height >= 5;
    let compact = area.width < 48;
    let row_height = 1 + u16::from(stacked_address);
    let count = usize::from((area.height - 3) / row_height).min(view.recent.len());
    let title = if count < visible {
        format!(" Findings · {count} of {visible} ")
    } else {
        " Findings ".to_owned()
    };
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().add_modifier(Modifier::DIM))
        .title(title);
    if view.recent.is_empty() {
        frame.render_widget(Paragraph::new(" Waiting for findings").block(block), area);
        return;
    }

    let (mut columns, mut widths) = if stacked_address {
        (vec!["PORT       STATE  SERVICE"], vec![Constraint::Min(1)])
    } else {
        (
            vec!["PORT", "STATE", "SERVICE"],
            vec![
                Constraint::Length(9),
                Constraint::Length(6),
                Constraint::Min(1),
            ],
        )
    };
    if let Some(address_width) = address_column {
        columns.insert(2, "ADDRESS");
        widths.insert(2, Constraint::Length(address_width));
    }
    let port_style = Style::new().add_modifier(Modifier::BOLD);
    let rows = view.recent.iter().take(count).map(|finding| {
        let detail = finding_detail(finding, compact);
        let port = format!("{}/{}", finding.port, finding.protocol.label());
        let state = finding.state.label();
        let color = if finding.state == PortState::Open {
            Color::Green
        } else {
            Color::Gray
        };
        let state_style = accent(color, mono);
        if stacked_address {
            return Row::new([Text::from(vec![
                Line::from(vec![
                    Span::styled(format!("{port:<9}  "), port_style),
                    Span::styled(format!("{state:<6} "), state_style),
                    Span::raw(detail),
                ]),
                Line::styled(
                    finding.address.to_string(),
                    Style::new().add_modifier(Modifier::DIM),
                ),
            ])])
            .height(row_height);
        }
        let mut cells = vec![
            Cell::from(port).style(port_style),
            Cell::from(state).style(state_style),
            Cell::from(detail),
        ];
        if address_column.is_some() {
            cells.insert(2, Cell::from(finding.address.to_string()));
        }
        Row::new(cells)
    });
    frame.render_widget(
        Table::new(rows, widths)
            .header(Row::new(columns).style(Style::new().add_modifier(Modifier::BOLD)))
            .block(block),
        area,
    );
}

fn finding_detail(finding: &Finding, compact: bool) -> String {
    let Some(service) = &finding.service else {
        return if !compact && finding.state != PortState::Open {
            display_safe(finding.reason)
        } else {
            "—".to_owned()
        };
    };
    let name = display_safe(&service.name);
    if service.confidence == Confidence::Hint {
        return format!("{name} (hint)");
    }
    let description = [service.product.as_deref(), service.version.as_deref()]
        .into_iter()
        .flatten()
        .map(display_safe)
        .collect::<Vec<_>>()
        .join(" ");
    if !description.is_empty() {
        format!("{name} · {description}")
    } else if let Some(evidence) = service.evidence.as_deref().filter(|_| !compact) {
        format!("{name} · {}", display_safe(evidence))
    } else {
        name
    }
}

fn accent(color: Color, mono: bool) -> Style {
    if mono {
        Style::new()
    } else {
        Style::new().fg(color)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{report::Service, request::ScanRequest};
    use ratatui::backend::TestBackend;

    #[test]
    fn live_view_adapts_and_refreshes_findings() {
        let address = "127.0.0.1".parse().unwrap();
        let mut report = ScanReport::new(&ScanRequest {
            target: "test.local".into(),
            addresses: vec![address, "127.0.0.2".parse().unwrap()],
            options: Options::parse(&[]).unwrap(),
        });
        report.coverage.completed = 32;
        report.coverage.attempted = 50;
        for port in 1..=20 {
            report.findings.push(Finding {
                address,
                protocol: Protocol::Udp,
                port,
                state: PortState::OpenFiltered,
                reason: "no matching reply",
                service: None,
            });
        }
        report.findings.push(Finding {
            address,
            protocol: Protocol::Tcp,
            port: 443,
            state: PortState::Closed,
            reason: "connection refused",
            service: None,
        });
        report.findings.push(Finding {
            address,
            protocol: Protocol::Tcp,
            port: 22,
            state: PortState::Open,
            reason: "connected",
            service: None,
        });
        let state = Mutex::new(report);
        let mut activity = Activity::default();
        let initial = activity.observe(&state).unwrap();
        assert_eq!(
            (initial.open, initial.closed, initial.recent.len()),
            (1, 1, 2)
        );
        assert!(initial.recent[0].service.is_none());
        state.lock().unwrap().findings.last_mut().unwrap().service = Some(Service {
            name: "ssh".into(),
            confidence: Confidence::Observed,
            product: None,
            version: Some("9.6".into()),
            evidence: None,
            fingerprint: None,
        });
        let view = activity.observe(&state).unwrap();
        let scope = Scope {
            protocols: "TCP + UDP",
            services: true,
        };
        for (width, height, mono) in [
            (104, 24, false),
            (68, 18, false),
            (36, 12, true),
            (20, 6, true),
        ] {
            let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
            terminal
                .draw(|frame| draw(frame, &view, scope, Duration::from_secs(2), '⠋', mono))
                .unwrap();
            let buffer = terminal.backend().buffer();
            let screen = buffer
                .content()
                .iter()
                .map(|cell| cell.symbol())
                .collect::<String>();
            assert!(screen.contains("32/68 checked") && screen.contains("1 open"));
            let target = buffer
                .content()
                .windows("test.local".len())
                .find(|cells| {
                    cells.iter().map(|cell| cell.symbol()).collect::<String>() == "test.local"
                })
                .unwrap();
            let target_color = if mono { Color::Reset } else { Color::Cyan };
            assert!(
                target.iter().all(|cell| {
                    cell.fg == target_color && cell.modifier.contains(Modifier::BOLD)
                })
            );
            if width >= 26 {
                assert!(screen.contains("22/tcp") && screen.contains("Findings"));
                assert!(screen.contains("127.0.0.1"));
            }
            if width >= 68 {
                assert!(screen.contains("ADDRESS"));
            }
            if width >= 104 {
                assert!(screen.contains("▄████") && screen.contains("ssh · 9.6"));
                assert!(screen.contains("18 in flight"));
                assert!(screen.contains("443/tcp") && screen.contains("1 closed"));
                assert!(!screen.contains("uncertain"));
            }
            if mono {
                assert!(buffer.content().iter().all(|cell| cell.fg == Color::Reset));
            }
        }
    }
}
