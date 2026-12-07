use crate::options::Options;
use crate::report::{
    Confidence, Coverage, Finding, PortState, Protocol, ScanReport, Status, display_safe,
};
use crossterm::cursor::{MoveTo, Show};
use crossterm::terminal::{Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen, size};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, BorderType, Cell, LineGauge, Paragraph, Row, Table};
use ratatui::{Frame, Terminal};
use std::collections::VecDeque;
use std::io::{self, BufWriter};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::runtime::Handle;
use tokio_util::sync::CancellationToken;

const LOGO: &str = include_str!("../assets/port-banner.txt");
const START_DELAY: Duration = Duration::from_millis(100);
const FRAME_INTERVAL: Duration = Duration::from_millis(125);
const MAX_ROWS: usize = 14;

pub fn banner(live: bool) {
    if live && size().is_ok_and(|(width, height)| width >= 16 && height >= 10) {
        eprintln!("{LOGO}port\n");
    } else {
        eprintln!("port");
    }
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
            services: options.version || !options.checks.is_empty(),
        }
    }
}

pub async fn watch(state: Arc<Mutex<ScanReport>>, monochrome: bool) -> io::Result<()> {
    watch_until(state, monochrome, CancellationToken::new()).await
}

pub async fn watch_until(
    state: Arc<Mutex<ScanReport>>,
    monochrome: bool,
    done: CancellationToken,
) -> io::Result<()> {
    watch_scan(state, monochrome, done, Scope::default()).await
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
    let spinner = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧'];
    let mut ticks = 0;
    loop {
        let frame_start = Instant::now();
        terminal.draw(|frame| {
            draw(
                frame,
                &view,
                scope,
                started.elapsed(),
                spinner[ticks % spinner.len()],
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
    uncertain: usize,
    recent_open: VecDeque<usize>,
    recent_uncertain: VecDeque<usize>,
}

struct View {
    target: String,
    addresses: usize,
    first_address: Option<IpAddr>,
    coverage: Coverage,
    open: usize,
    open_tcp: bool,
    uncertain: usize,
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
                PortState::Closed => continue,
                PortState::Open => {
                    self.open += 1;
                    self.open_tcp |= row.protocol == Protocol::Tcp;
                    &mut self.recent_open
                }
                _ => {
                    self.uncertain += 1;
                    &mut self.recent_uncertain
                }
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
            .chain(self.recent_uncertain.iter().rev())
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
            uncertain: self.uncertain,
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
    let target = display_safe(&view.target);
    let progress = format!("{completed}/{total} checked");

    if area.height < 8 || area.width < 26 {
        frame.render_widget(
            Paragraph::new(vec![
                Line::from(vec![Span::styled("port  ", heading), Span::raw(target)]),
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
                Line::raw(target),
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
                Line::from(vec![Span::styled("port  ", heading), Span::raw(target)]),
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
    if area.width >= 42 && view.uncertain > 0 {
        stats.push(Span::styled(
            format!("  ·  {} uncertain", view.uncertain),
            accent(Color::Yellow, mono),
        ));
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
    let visible = view.open + view.uncertain;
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
    let wide_address = view.addresses > 1 && area.width >= 95;
    let stacked_address = view.addresses > 1 && !wide_address && area.height >= 5;
    let compact = area.width < 48;
    let row_height = if stacked_address { 2 } else { 1 };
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

    let details = if compact {
        "SERVICE"
    } else {
        "SERVICE / EVIDENCE"
    };
    let mut columns = vec!["PORT", "STATE", details];
    let mut widths = vec![
        Constraint::Length(9),
        Constraint::Length(if compact { 8 } else { 13 }),
        Constraint::Min(1),
    ];
    if wide_address {
        columns.insert(2, "ADDRESS");
        let address_width = if view.recent.iter().any(|row| row.address.is_ipv6()) {
            39
        } else {
            15
        };
        widths.insert(2, Constraint::Length(address_width));
    }
    let rows = view.recent.iter().take(count).map(|finding| {
        let mut detail = finding_detail(finding, compact);
        if stacked_address {
            detail.push('\n');
            detail.push_str(&finding.address.to_string());
        }
        let color = if finding.state == PortState::Open {
            Color::Green
        } else {
            Color::Yellow
        };
        let state = match (compact, finding.state) {
            (true, PortState::OpenFiltered) => "no reply",
            (true, PortState::Inconclusive) => "unknown",
            _ => finding.state.label(),
        };
        let mut cells = vec![
            Cell::from(format!("{}/{}", finding.port, finding.protocol.label())),
            Cell::from(state).style(accent(color, mono)),
            Cell::from(Text::raw(detail)),
        ];
        if wide_address {
            cells.insert(2, Cell::from(finding.address.to_string()));
        }
        Row::new(cells).height(row_height)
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
            port: 22,
            state: PortState::Open,
            reason: "connected",
            service: crate::report::hint(Protocol::Tcp, 22),
        });
        let state = Mutex::new(report);
        let mut activity = Activity::default();
        let initial = activity.observe(&state).unwrap();
        assert_eq!(
            (initial.open, initial.uncertain, initial.recent.len()),
            (1, 20, MAX_ROWS)
        );
        assert_eq!(
            initial.recent[0].service.as_ref().unwrap().confidence,
            Confidence::Hint
        );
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
        for (width, height, mono) in [(104, 24, false), (36, 12, true), (20, 6, true)] {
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
            if width >= 26 {
                assert!(screen.contains("22/tcp") && screen.contains("Findings"));
            }
            if width >= 64 {
                assert!(screen.contains("▄████") && screen.contains("ssh · 9.6"));
                assert!(screen.contains("ADDRESS") && screen.contains("18 in flight"));
            }
            if mono {
                assert!(buffer.content().iter().all(|cell| cell.fg == Color::Reset));
            }
        }
    }
}
