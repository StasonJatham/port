use crossterm::style::{Attribute, SetAttribute, SetForegroundColor};
use ratatui::buffer::Buffer;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use std::io::{self, IsTerminal, Write};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

#[derive(Clone, Copy)]
pub(super) enum Tone {
    Heading,
    Muted,
    Active,
    Success,
    Warning,
    Error,
}

#[derive(Clone, Copy)]
pub(super) struct Theme {
    pub color: bool,
    pub unicode: bool,
}

impl Theme {
    pub fn detect(stream: &impl IsTerminal) -> Self {
        let locale = ["LC_ALL", "LC_CTYPE", "LANG"]
            .into_iter()
            .filter_map(std::env::var_os)
            .find(|value| !value.is_empty());
        Self {
            color: capable(stream) && std::env::var_os("NO_COLOR").is_none(),
            unicode: locale.is_none_or(|value| {
                let locale = value.to_string_lossy().to_ascii_lowercase();
                locale.contains("utf-8") || locale.contains("utf8")
            }),
        }
    }

    pub fn style(self, tone: Tone) -> Style {
        if !self.color {
            return Style::new();
        }
        match tone {
            Tone::Heading => Style::new().add_modifier(Modifier::BOLD),
            Tone::Muted => Style::new().add_modifier(Modifier::DIM),
            Tone::Active => Style::new().fg(Color::Cyan),
            Tone::Success => Style::new().fg(Color::Green),
            Tone::Warning => Style::new().fg(Color::Yellow),
            Tone::Error => Style::new().fg(Color::Red).add_modifier(Modifier::BOLD),
        }
    }

    pub fn symbol(self, unicode: &'static str, ascii: &'static str) -> &'static str {
        if self.unicode { unicode } else { ascii }
    }

    pub fn spinner(self, frame: usize) -> char {
        const BRAILLE: [char; 8] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧'];
        const ASCII: [char; 4] = ['|', '/', '-', '\\'];
        let frames: &[char] = if self.unicode { &BRAILLE } else { &ASCII };
        frames[frame % frames.len()]
    }
}

pub(super) fn capable(stream: &impl IsTerminal) -> bool {
    stream.is_terminal()
        && std::env::var_os("TERM").as_deref() != Some(std::ffi::OsStr::new("dumb"))
}

pub(super) fn width(stream: &impl IsTerminal, fallback: u16) -> u16 {
    if capable(stream) {
        crossterm::terminal::size().map_or(fallback, |(width, _)| width.max(1))
    } else {
        fallback
    }
}

pub(super) fn wrap(mut content: &str, width: u16) -> Vec<&str> {
    let width = usize::from(width.max(1));
    let mut lines = Vec::new();
    loop {
        let mut columns = 0;
        let mut space = None;
        let mut limit = content.len();
        for (index, grapheme) in content.grapheme_indices(true) {
            columns += grapheme.width();
            if grapheme == " " && index > 0 {
                space = Some(index);
            }
            if columns > width && index > 0 {
                limit = space.unwrap_or(index);
                break;
            }
        }
        if limit == content.len() {
            lines.push(content);
            return lines;
        }
        let (line, rest) = content.split_at(limit);
        lines.push(line.trim_end());
        content = rest.trim_start();
    }
}

pub(super) fn text(content: &str, width: u16) -> Text<'_> {
    wrap(content, width).into_iter().map(Line::from).collect()
}

pub(super) fn write_line(out: &mut impl Write, line: Line<'_>) -> io::Result<()> {
    for Span { content, style } in line.spans {
        begin_style(out, style)?;
        write!(out, "{content}")?;
        if style != Style::default() {
            crossterm::queue!(out, SetAttribute(Attribute::Reset))?;
        }
    }
    writeln!(out)
}

pub(super) fn write_buffer(out: &mut impl Write, buffer: &Buffer, indent: &str) -> io::Result<()> {
    for cells in buffer.content().chunks(usize::from(buffer.area.width)) {
        let end = cells.iter().rposition(|cell| cell.symbol() != " ");
        write!(out, "{indent}")?;
        if let Some(end) = end {
            let mut active = Style::default();
            let mut column = 0;
            while column <= end {
                let cell = &cells[column];
                let style = Style::new().fg(cell.fg).add_modifier(cell.modifier);
                let style = if cell.fg == Color::Reset {
                    Style { fg: None, ..style }
                } else {
                    style
                };
                if style != active {
                    if active != Style::default() {
                        crossterm::queue!(out, SetAttribute(Attribute::Reset))?;
                    }
                    begin_style(out, style)?;
                    active = style;
                }
                write!(out, "{}", cell.symbol())?;
                column += if cell.symbol().is_ascii() {
                    1
                } else {
                    cell.symbol().width().max(1)
                };
            }
            if active != Style::default() {
                crossterm::queue!(out, SetAttribute(Attribute::Reset))?;
            }
        }
        writeln!(out)?;
    }
    Ok(())
}

fn begin_style(out: &mut impl Write, style: Style) -> io::Result<()> {
    if let Some(fg) = style.fg {
        use crossterm::style::Color as TerminalColor;
        let color = match fg {
            Color::Cyan => TerminalColor::Cyan,
            Color::Green => TerminalColor::Green,
            Color::Yellow => TerminalColor::Yellow,
            Color::Red => TerminalColor::Red,
            _ => TerminalColor::Reset,
        };
        crossterm::queue!(out, SetForegroundColor(color))?;
    }
    if style.add_modifier.contains(Modifier::BOLD) {
        crossterm::queue!(out, SetAttribute(Attribute::Bold))?;
    }
    if style.add_modifier.contains(Modifier::DIM) {
        crossterm::queue!(out, SetAttribute(Attribute::Dim))?;
    }
    Ok(())
}
