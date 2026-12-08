use super::Scope;
use super::inline::Inline;
use super::theme::{Theme, Tone, capable};
use crate::report::{Coverage, PortState, ScanReport, Status, display_safe};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout};
use ratatui::text::{Line, Span};
use ratatui::widgets::LineGauge;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use tokio::runtime::Handle;
use tokio_util::sync::CancellationToken;

const START_DELAY: Duration = Duration::from_millis(110);
const FRAME_INTERVAL: Duration = Duration::from_millis(83);

#[derive(Clone, Copy)]
pub enum UpdateStage {
    Catalogs,
    Executable,
}

pub struct UpdateInterrupt {
    code: Arc<AtomicUsize>,
    #[cfg(unix)]
    registrations: Vec<signal_hook::SigId>,
}

impl UpdateInterrupt {
    pub fn new() -> io::Result<Self> {
        let interrupt = Self {
            code: Arc::new(AtomicUsize::new(0)),
            #[cfg(unix)]
            registrations: Vec::new(),
        };
        #[cfg(unix)]
        let mut interrupt = interrupt;
        #[cfg(unix)]
        for (signal, code) in [
            (signal_hook::consts::SIGINT, 130),
            (signal_hook::consts::SIGTERM, 143),
        ] {
            interrupt
                .registrations
                .push(signal_hook::flag::register_usize(
                    signal,
                    interrupt.code.clone(),
                    code,
                )?);
        }
        Ok(interrupt)
    }

    pub fn code(&self) -> Option<u8> {
        let code = self.code.load(Ordering::Relaxed) as u8;
        (code != 0).then_some(code)
    }
}

#[cfg(unix)]
impl Drop for UpdateInterrupt {
    fn drop(&mut self) {
        for registration in self.registrations.drain(..) {
            signal_hook::low_level::unregister(registration);
        }
    }
}

pub async fn interrupt_signal() -> u8 {
    #[cfg(unix)]
    if let Ok(mut terminate) =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        return tokio::select! {
            _ = tokio::signal::ctrl_c() => 130,
            _ = terminate.recv() => 143,
        };
    }
    let _ = tokio::signal::ctrl_c().await;
    130
}

pub fn with_update_progress<T>(
    enabled: bool,
    interrupt: &UpdateInterrupt,
    update: impl FnOnce(&mut dyn FnMut(UpdateStage)) -> T,
) -> T {
    if !enabled || !progress_capable() {
        return update(&mut |_| {});
    }
    let theme = Theme::detect(&io::stderr());
    std::thread::scope(|scope| {
        let (sender, receiver) = mpsc::sync_channel(2);
        scope.spawn(move || {
            let _ = render_update(receiver, interrupt, theme);
        });
        let result = update(&mut |stage| {
            let _ = sender.try_send(stage);
        });
        drop(sender);
        result
    })
}

fn render_update(
    receiver: mpsc::Receiver<UpdateStage>,
    interrupt: &UpdateInterrupt,
    theme: Theme,
) -> io::Result<()> {
    let started = Instant::now();
    let mut stage = UpdateStage::Catalogs;
    loop {
        if interrupt.code().is_some() {
            return Ok(());
        }
        match receiver.recv_timeout(START_DELAY.saturating_sub(started.elapsed())) {
            Ok(next) => stage = next,
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
            Err(RecvTimeoutError::Timeout) => break,
        }
    }
    let mut terminal = Inline::new()?;
    terminal.insert(Line::styled("Port update", theme.style(Tone::Heading)))?;
    for index in 0.. {
        if interrupt.code().is_some() {
            break;
        }
        let tick = Instant::now();
        terminal.draw(|frame| {
            let title = match stage {
                UpdateStage::Catalogs => "Refreshing catalogs",
                UpdateStage::Executable => "Checking GitHub release",
            };
            let mut line = Line::styled(
                format!("{} {title}", theme.spinner(index)),
                theme.style(Tone::Active),
            );
            if frame.area().width >= 37 {
                line.spans.push(Span::styled(
                    format!(
                        " {} {:.1}s",
                        theme.symbol("·", "|"),
                        started.elapsed().as_secs_f64()
                    ),
                    theme.style(Tone::Muted),
                ));
            }
            frame.render_widget(line, frame.area());
        })?;
        match receiver.recv_timeout(FRAME_INTERVAL.saturating_sub(tick.elapsed())) {
            Ok(next) => stage = next,
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
    Ok(())
}

pub async fn watch_scan(
    state: Arc<Mutex<ScanReport>>,
    monochrome: bool,
    done: CancellationToken,
    scope: Scope,
) -> io::Result<()> {
    let target = state
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .target
        .clone();
    let progress = Arc::new(ScanProgress::default());
    progress.discover(state, scope);
    watch_scan_setup(target, progress, monochrome, done).await
}

#[derive(Default)]
pub struct ScanProgress {
    discovery: OnceLock<Discovery>,
}

struct Discovery {
    report: Arc<Mutex<ScanReport>>,
    scope: Scope,
    started: Instant,
}

impl ScanProgress {
    pub fn discover(&self, report: Arc<Mutex<ScanReport>>, scope: Scope) {
        let _ = self.discovery.set(Discovery {
            report,
            scope,
            started: Instant::now(),
        });
    }
}

pub async fn watch_scan_setup(
    target: String,
    progress: Arc<ScanProgress>,
    monochrome: bool,
    done: CancellationToken,
) -> io::Result<()> {
    if !progress_capable() {
        return Ok(());
    }
    let started = Instant::now();
    tokio::select! {
        biased;
        _ = done.cancelled() => return Ok(()),
        _ = tokio::time::sleep(START_DELAY) => {}
    }
    tokio::task::spawn_blocking(move || {
        let mut theme = Theme::detect(&io::stderr());
        theme.color &= !monochrome;
        render_scan(&target, &progress, done, theme, started)
    })
    .await
    .map_err(io::Error::other)?
}

fn progress_capable() -> bool {
    capable(&io::stdin())
        && capable(&io::stderr())
        && capable(&io::stdout())
        && crossterm::terminal::size().is_ok_and(|(width, height)| width >= 8 && height > 0)
}

#[derive(Default)]
struct Activity {
    seen: usize,
    open: usize,
}

#[derive(Clone, Copy)]
struct ScanCounts {
    coverage: Coverage,
    open: usize,
}

impl Activity {
    fn observe(&mut self, state: &Mutex<ScanReport>) -> Option<ScanCounts> {
        let report = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if report.status != Status::Running {
            return None;
        }
        if self.seen > report.findings.len() {
            *self = Self::default();
        }
        self.open += report.findings[self.seen..]
            .iter()
            .filter(|finding| finding.state == PortState::Open)
            .count();
        self.seen = report.findings.len();
        Some(ScanCounts {
            coverage: report.coverage,
            open: self.open,
        })
    }
}

fn render_scan(
    target: &str,
    progress: &ScanProgress,
    done: CancellationToken,
    theme: Theme,
    started: Instant,
) -> io::Result<()> {
    if done.is_cancelled() {
        return Ok(());
    }
    let mut terminal = Inline::new()?;
    terminal.insert(Line::styled(
        format!("Scan {} {}", theme.symbol("·", "|"), display_safe(target)),
        theme.style(Tone::Heading),
    ))?;
    let mut counts = Activity::default();
    let runtime = Handle::current();
    for index in 0.. {
        let tick = Instant::now();
        if let Some(discovery) = progress.discovery.get() {
            let Some(stats) = counts.observe(&discovery.report) else {
                break;
            };
            terminal.draw(|frame| {
                draw_scan(
                    frame,
                    stats,
                    discovery.started.elapsed(),
                    index,
                    theme,
                    discovery.scope,
                );
            })?;
        } else {
            terminal.draw(|frame| {
                let area = frame.area();
                let title = if area.width >= 18 {
                    "Preparing scan"
                } else {
                    "Preparing"
                };
                let mut line = format!("{} {title}", theme.spinner(index));
                if area.width >= 26 {
                    line.push_str(&format!(
                        " {} {:.1}s",
                        theme.symbol("·", "|"),
                        started.elapsed().as_secs_f64()
                    ));
                }
                frame.render_widget(Line::styled(line, theme.style(Tone::Active)), area);
            })?;
        }
        runtime.block_on(async {
            tokio::select! {
                biased;
                _ = done.cancelled() => {}
                _ = tokio::time::sleep(FRAME_INTERVAL.saturating_sub(tick.elapsed())) => {}
            }
        });
        if done.is_cancelled() {
            break;
        }
    }
    Ok(())
}

fn draw_scan(
    frame: &mut Frame<'_>,
    stats: ScanCounts,
    elapsed: Duration,
    tick: usize,
    theme: Theme,
    scope: Scope,
) {
    let area = frame.area();
    let Coverage {
        completed, total, ..
    } = stats.coverage;
    let seconds = elapsed.as_secs_f64();
    let finishing = completed >= total && total > 0;
    let phase = if finishing { "Finishing" } else { "Checking" };
    let spinner = theme.spinner(tick);
    let counts = format!("{completed}/{total}");
    let mut line = if area.width < 23 {
        Line::styled(format!("{spinner} {counts}"), theme.style(Tone::Active))
    } else {
        Line::from(vec![
            Span::styled(format!("{spinner} {phase} "), theme.style(Tone::Active)),
            Span::raw(counts),
        ])
    };
    let separator = theme.symbol(" · ", " | ");
    let mut append = |content: String, tone| {
        let span = Span::styled(format!("{separator}{content}"), theme.style(tone));
        if line.width() + span.width() <= usize::from(area.width).saturating_sub(1) {
            line.spans.push(span);
        }
    };
    if area.width >= 28 {
        append(format!("{} open", stats.open), Tone::Success);
        append(format!("{seconds:.1}s"), Tone::Muted);
    }
    if completed > 0 && !finishing && area.width >= 54 {
        let rate = completed as f64 / seconds.max(0.001);
        append(format!("{rate:.0} ports/s"), Tone::Muted);
        if completed >= 8 && completed >= total / 5 && seconds >= 1.0 {
            let eta = total.saturating_sub(completed) as f64 / rate;
            append(format!("~{eta:.0}s left"), Tone::Muted);
        }
    }
    if area.width >= 76 && !finishing {
        let in_flight = stats.coverage.attempted.saturating_sub(completed);
        if in_flight != 0 {
            append(format!("{in_flight} active"), Tone::Muted);
        }
    }
    if area.width >= 100 && !scope.protocols.is_empty() {
        append(scope.protocols.to_owned(), Tone::Muted);
    }
    if theme.unicode && total > 0 && line.width() + 16 <= usize::from(area.width) {
        let [status, gauge] =
            Layout::horizontal([Constraint::Min(0), Constraint::Length(12)]).areas(area);
        frame.render_widget(line, status);
        frame.render_widget(
            LineGauge::default()
                .label(" ")
                .ratio((completed as f64 / total as f64).min(1.0))
                .filled_style(theme.style(Tone::Active))
                .unfilled_style(theme.style(Tone::Muted)),
            gauge,
        );
    } else {
        frame.render_widget(line, area);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{Terminal, backend::TestBackend};

    #[test]
    fn progress_renders_at_small_and_large_widths() {
        let stats = ScanCounts {
            coverage: Coverage {
                total: 40,
                attempted: 35,
                completed: 20,
            },
            open: 1,
        };
        for (width, unicode) in [(8, false), (24, false), (40, true), (80, true)] {
            let backend = TestBackend::new(width, 1);
            let mut terminal = Terminal::new(backend).unwrap();
            let theme = Theme {
                color: false,
                unicode,
            };
            terminal
                .draw(|frame| {
                    draw_scan(
                        frame,
                        stats,
                        Duration::from_secs(2),
                        0,
                        theme,
                        Scope::default(),
                    )
                })
                .unwrap();
            let cells = terminal.backend().buffer().content();
            let rendered = cells.iter().map(|cell| cell.symbol()).collect::<String>();
            assert!(rendered.contains("20/40"));
            if width >= 40 {
                assert!(rendered.contains("1 open"));
            }
            if width >= 80 {
                assert!(rendered.contains("10 ports/s") && rendered.contains("2s left"));
            }
            if !unicode {
                assert!(rendered.is_ascii());
            }
        }
    }
}
