use crate::report::{PortState, ScanReport, Status};
use crossterm::cursor::MoveToColumn;
use crossterm::queue;
use crossterm::style::SetForegroundColor;
use crossterm::terminal::{Clear, ClearType, size};
use ratatui::backend::IntoCrossterm;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Widget;
use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::runtime::Handle;
use tokio_util::sync::CancellationToken;

pub async fn watch(state: Arc<Mutex<ScanReport>>, monochrome: bool) -> io::Result<()> {
    watch_until(state, monochrome, CancellationToken::new()).await
}

pub async fn watch_until(
    state: Arc<Mutex<ScanReport>>,
    monochrome: bool,
    done: CancellationToken,
) -> io::Result<()> {
    let _guard = done.clone().drop_guard();
    tokio::task::spawn_blocking(move || render(state, monochrome, done))
        .await
        .map_err(io::Error::other)?
}

fn render(
    state: Arc<Mutex<ScanReport>>,
    monochrome: bool,
    done: CancellationToken,
) -> io::Result<()> {
    let runtime = Handle::current();
    let frames = ['|', '/', '-', '\\'];
    let mut spinner = frames.iter().cycle();
    let started = Instant::now();
    let mut painted = false;
    let rendered = loop {
        if done.is_cancelled() {
            break Ok(());
        }
        let frame_start = Instant::now();
        let (completed, total, open, newest) = {
            let report = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !matches!(report.status, Status::Running) {
                break Ok(());
            }
            let mut open = report
                .findings
                .iter()
                .rev()
                .filter(|finding| matches!(finding.state, PortState::Open));
            let newest = open
                .next()
                .map(|finding| (finding.port, finding.protocol.label()));
            (
                report.coverage.completed,
                report.coverage.total,
                open.count() + usize::from(newest.is_some()),
                newest,
            )
        };
        let spinner = spinner.next().copied().unwrap_or('|');
        let elapsed = started.elapsed().as_secs_f32();
        let mut spans = vec![
            Span::styled(format!("{spinner} "), colored(Color::Cyan, monochrome)),
            Span::raw(format!("{completed}/{total} checked  ")),
            Span::styled(format!("{open} open"), colored(Color::Green, monochrome)),
            Span::raw(format!("  {elapsed:.1}s")),
        ];
        if let Some((port, protocol)) = newest {
            spans.push(Span::raw(format!("  latest {port}/{protocol}")));
        }
        painted = true;
        if let Err(err) = write_frame(Line::from(spans)) {
            break Err(err);
        }
        runtime.block_on(async {
            tokio::select! {
                _ = done.cancelled() => {},
                _ = tokio::time::sleep(Duration::from_millis(125).saturating_sub(frame_start.elapsed())) => {},
            }
        });
    };
    if painted {
        let cleared =
            crossterm::execute!(io::stderr(), MoveToColumn(0), Clear(ClearType::CurrentLine));
        return rendered.and(cleared);
    }
    rendered
}

fn write_frame(line: Line<'_>) -> io::Result<()> {
    let width = size()?.0.saturating_sub(1).min(88);
    let area = Rect::new(0, 0, width, 1);
    let mut buffer = Buffer::empty(area);
    line.render(area, &mut buffer);
    let mut bytes = Vec::new();
    queue!(bytes, MoveToColumn(0), Clear(ClearType::CurrentLine))?;
    let mut fg = Color::Reset;
    for cell in buffer.content() {
        if cell.fg != fg {
            fg = cell.fg;
            queue!(bytes, SetForegroundColor(fg.into_crossterm()))?;
        }
        bytes.write_all(cell.symbol().as_bytes())?;
    }
    if fg != Color::Reset {
        queue!(bytes, SetForegroundColor(Color::Reset.into_crossterm()))?;
    }
    let mut stderr = io::stderr().lock();
    stderr.write_all(&bytes)?;
    stderr.flush()
}

fn colored(color: Color, monochrome: bool) -> Style {
    if monochrome {
        Style::default()
    } else {
        Style::default().fg(color)
    }
}
