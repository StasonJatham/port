use crossterm::cursor::{MoveToColumn, Show};
use crossterm::terminal::{Clear, ClearType as ClearRegion};
use ratatui::backend::{Backend, ClearType, CrosstermBackend, WindowSize};
use ratatui::buffer::Cell;
use ratatui::layout::{Position, Size};
use ratatui::text::Line;
use ratatui::widgets::Widget;
use ratatui::{Frame, Terminal, TerminalOptions, Viewport};
use std::io::{self, BufWriter, Stderr};

struct BackendWriter(CrosstermBackend<BufWriter<Stderr>>);

impl Backend for BackendWriter {
    type Error = io::Error;

    fn draw<'a, I>(&mut self, cells: I) -> io::Result<()>
    where
        I: Iterator<Item = (u16, u16, &'a Cell)>,
    {
        self.0.draw(cells)
    }

    fn append_lines(&mut self, count: u16) -> io::Result<()> {
        self.0.append_lines(count)
    }

    fn hide_cursor(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn show_cursor(&mut self) -> io::Result<()> {
        Ok(())
    }

    #[cfg(unix)]
    fn get_cursor_position(&mut self) -> io::Result<Position> {
        cursor_position()
    }

    #[cfg(not(unix))]
    fn get_cursor_position(&mut self) -> io::Result<Position> {
        self.0.get_cursor_position()
    }

    fn set_cursor_position<P: Into<Position>>(&mut self, position: P) -> io::Result<()> {
        self.0.set_cursor_position(position)
    }

    fn clear(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn clear_region(&mut self, region: ClearType) -> io::Result<()> {
        if matches!(region, ClearType::All) {
            Ok(())
        } else {
            self.0.clear_region(region)
        }
    }

    fn size(&self) -> io::Result<Size> {
        self.0.size()
    }

    fn window_size(&mut self) -> io::Result<WindowSize> {
        self.0.window_size()
    }

    fn flush(&mut self) -> io::Result<()> {
        Backend::flush(&mut self.0)
    }
}

pub(super) struct Inline(Terminal<BackendWriter>);

impl Inline {
    pub fn new() -> io::Result<Self> {
        let output = CrosstermBackend::new(BufWriter::new(io::stderr()));
        Terminal::with_options(
            BackendWriter(output),
            TerminalOptions {
                viewport: Viewport::Inline(1),
            },
        )
        .map(Self)
    }

    pub fn insert(&mut self, line: Line<'_>) -> io::Result<()> {
        self.0.insert_before(1, |buffer| {
            line.render(buffer.area, buffer);
        })
    }

    pub fn draw(&mut self, render: impl FnOnce(&mut Frame<'_>)) -> io::Result<()> {
        self.0.draw(|frame| {
            render(frame);
            frame.set_cursor_position(frame.area().as_position());
        })?;
        Ok(())
    }
}

impl Drop for Inline {
    fn drop(&mut self) {
        let _ = crossterm::execute!(
            self.0.backend_mut().0,
            MoveToColumn(0),
            Clear(ClearRegion::CurrentLine),
            Show
        );
    }
}

#[cfg(unix)]
fn cursor_position() -> io::Result<Position> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::termios::{
        LocalModes, OptionalActions, SpecialCodeIndex, Termios, tcgetattr, tcsetattr,
    };
    use std::io::{Stdin, Write};
    use std::time::{Duration, Instant};

    struct Input<'a>(&'a Stdin, Termios);
    impl Drop for Input<'_> {
        fn drop(&mut self) {
            let _ = tcsetattr(self.0, OptionalActions::Now, &self.1);
        }
    }

    let tty = io::stdin();
    let original = tcgetattr(&tty)?;
    let mut temporary = original.clone();
    temporary
        .local_modes
        .remove(LocalModes::ICANON | LocalModes::ECHO);
    temporary.special_codes[SpecialCodeIndex::VMIN] = 0;
    temporary.special_codes[SpecialCodeIndex::VTIME] = 0;
    tcsetattr(&tty, OptionalActions::Now, &temporary)?;
    let _input = Input(&tty, original);
    let mut output = io::stderr();
    output.write_all(b"\x1b[6n")?;
    output.flush()?;
    let deadline = Instant::now() + Duration::from_millis(60);
    let mut reply = [0; 32];
    let mut length = 0;
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        if length == reply.len() {
            break;
        }
        let timeout = Timespec {
            tv_sec: 0,
            tv_nsec: remaining.subsec_nanos().into(),
        };
        if poll(&mut [PollFd::new(&tty, PollFlags::IN)], Some(&timeout))? == 0 {
            break;
        }
        let received = rustix::io::read(&tty, &mut reply[length..])?;
        if received == 0 {
            break;
        }
        length += received;
        if let Some(position) = parse_cursor(&reply[..length]) {
            return Ok(position);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "terminal cursor query timed out",
    ))
}

#[cfg(unix)]
fn parse_cursor(reply: &[u8]) -> Option<Position> {
    let reply = std::str::from_utf8(reply).ok()?;
    let (_, position) = reply.rsplit_once("\x1b[")?;
    let (position, _) = position.split_once('R')?;
    let (row, column) = position.split_once(';')?;
    Some(Position::new(
        column.parse::<u16>().ok()?.checked_sub(1)?,
        row.parse::<u16>().ok()?.checked_sub(1)?,
    ))
}
