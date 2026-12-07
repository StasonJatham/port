use std::io;

const MAX_OUTPUT_BYTES: usize = 256;

pub(super) enum Captures<'a> {
    Linear(regex::bytes::Captures<'a>),
    Compatibility(pcre2::bytes::Captures<'a>),
}

impl<'a> Captures<'a> {
    fn get(&self, index: usize) -> &'a [u8] {
        match self {
            Self::Linear(captures) => captures.get(index).map_or(&[], |value| value.as_bytes()),
            Self::Compatibility(captures) => {
                captures.get(index).map_or(&[], |value| value.as_bytes())
            }
        }
    }

    fn name(&self, name: &str) -> &'a [u8] {
        match self {
            Self::Linear(captures) => captures.name(name).map_or(&[], |value| value.as_bytes()),
            Self::Compatibility(captures) => {
                captures.name(name).map_or(&[], |value| value.as_bytes())
            }
        }
    }
}

#[derive(Debug)]
pub(super) struct Template(Vec<Part>);

#[derive(Debug)]
enum Part {
    Literal(String),
    Index(usize),
    Name(String),
    Substitute {
        index: usize,
        from: Vec<u8>,
        to: Vec<u8>,
    },
    Integer {
        index: usize,
        big_endian: bool,
    },
}

#[derive(Clone, Copy)]
enum Helper {
    Printable,
    Substitute,
    Integer,
}

impl Template {
    pub(super) fn parse(mut text: &str) -> io::Result<Self> {
        let mut parts = Vec::new();
        while let Some((literal, rest)) = text.split_once('$') {
            if !literal.is_empty() {
                parts.push(Part::Literal(literal.into()));
            }
            let (part, remaining) = parse_expression(rest)?;
            parts.push(part);
            text = remaining;
        }
        if !text.is_empty() {
            parts.push(Part::Literal(text.into()));
        }
        Ok(Self(parts))
    }

    pub(super) fn render(&self, captures: &Captures<'_>, cpe: bool) -> Option<String> {
        let mut output = Output {
            value: String::new(),
            cpe,
        };
        for part in &self.0 {
            let complete = match part {
                Part::Literal(text) => output.append(text.as_bytes(), false),
                Part::Index(index) => output.append(captures.get(*index), true),
                Part::Name(name) => output.append(captures.name(name), true),
                Part::Substitute { index, from, to } => {
                    output.substitute(captures.get(*index), from, to)
                }
                Part::Integer { index, big_endian } => {
                    let value = unsigned(captures.get(*index), *big_endian)?;
                    output.append(value.to_string().as_bytes(), true)
                }
            };
            if !complete {
                if cpe {
                    return None;
                }
                break;
            }
        }
        (!output.value.is_empty()).then_some(output.value)
    }
}

fn parse_expression(text: &str) -> io::Result<(Part, &str)> {
    for (prefix, helper) in [
        ("P(", Helper::Printable),
        ("SUBST(", Helper::Substitute),
        ("I(", Helper::Integer),
    ] {
        if let Some(rest) = text.strip_prefix(prefix) {
            return helper.parse(rest).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid ${} capture helper", &prefix[..prefix.len() - 1]),
                )
            });
        }
    }
    if let Some((reference, rest)) = text.strip_prefix('{').and_then(|text| text.split_once('}')) {
        return Ok((reference_part(reference), rest));
    }
    let end = text
        .bytes()
        .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        .count();
    if end > 0 {
        return Ok((reference_part(&text[..end]), &text[end..]));
    }
    Ok((
        Part::Literal("$".into()),
        text.strip_prefix('$').unwrap_or(text),
    ))
}

fn reference_part(reference: &str) -> Part {
    match reference.parse::<usize>() {
        Ok(index) => Part::Index(index),
        Err(_) => Part::Name(reference.into()),
    }
}

impl Helper {
    fn parse(self, text: &str) -> Option<(Part, &str)> {
        let mut args = Arguments(text);
        let index = args.index()?;
        let part = match self {
            Self::Printable => Part::Index(index),
            Self::Substitute => {
                let from = args.next_string()?;
                let to = args.next_string()?;
                if from.is_empty() {
                    return None;
                }
                Part::Substitute { index, from, to }
            }
            Self::Integer => {
                let big_endian = match args.next_string()?.as_slice() {
                    b">" => true,
                    b"<" => false,
                    _ => return None,
                };
                Part::Integer { index, big_endian }
            }
        };
        args.consume(')')?;
        Some((part, args.0))
    }
}

struct Arguments<'a>(&'a str);

impl Arguments<'_> {
    fn consume(&mut self, token: char) -> Option<()> {
        self.0 = self.0.trim_ascii_start().strip_prefix(token)?;
        Some(())
    }

    fn index(&mut self) -> Option<usize> {
        let text = self.0.trim_ascii_start();
        let end = text.bytes().take_while(u8::is_ascii_digit).count();
        self.0 = &text[end..];
        text[..end].parse().ok()
    }

    fn next_string(&mut self) -> Option<Vec<u8>> {
        self.consume(',')?;
        self.consume('"')?;
        let original = self.0;
        let mut bytes = original.bytes();
        let mut decoded = Vec::new();
        while let Some(byte) = bytes.next() {
            match byte {
                b'"' => {
                    self.0 = &original[original.len() - bytes.len()..];
                    return Some(decoded);
                }
                b'\\' => decoded.push(read_escape(&mut bytes)?),
                byte => decoded.push(byte),
            }
        }
        None
    }
}

fn read_escape(bytes: &mut impl Iterator<Item = u8>) -> Option<u8> {
    Some(match bytes.next()? {
        byte @ (b'\\' | b'"') => byte,
        b'0' => 0,
        b'a' => 7,
        b'b' => 8,
        b'f' => 12,
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        b'v' => 11,
        b'x' => {
            (char::from(bytes.next()?).to_digit(16)? as u8) << 4
                | char::from(bytes.next()?).to_digit(16)? as u8
        }
        _ => return None,
    })
}

fn unsigned(bytes: &[u8], big_endian: bool) -> Option<u64> {
    let mut padded = [0; 8];
    if bytes.is_empty() || bytes.len() > padded.len() {
        return None;
    }
    if big_endian {
        padded[8 - bytes.len()..].copy_from_slice(bytes);
        Some(u64::from_be_bytes(padded))
    } else {
        padded[..bytes.len()].copy_from_slice(bytes);
        Some(u64::from_le_bytes(padded))
    }
}

struct Output {
    value: String,
    cpe: bool,
}

impl Output {
    fn append(&mut self, mut bytes: &[u8], capture: bool) -> bool {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        while let Some((&byte, rest)) = bytes.split_first() {
            bytes = rest;
            if !byte.is_ascii_graphic() && byte != b' ' {
                continue;
            }
            let remaining = MAX_OUTPUT_BYTES - self.value.len();
            if remaining == 0 {
                return false;
            }
            if self.cpe && capture {
                if byte == b' ' {
                    self.value.push('_');
                } else if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_') {
                    self.value.push(char::from(byte.to_ascii_lowercase()));
                } else {
                    if remaining < 3 {
                        return false;
                    }
                    self.value.push('%');
                    self.value.push(char::from(HEX[usize::from(byte >> 4)]));
                    self.value.push(char::from(HEX[usize::from(byte & 15)]));
                }
            } else if self.cpe
                && byte == b'%'
                && bytes
                    .get(..2)
                    .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
            {
                if remaining < 3 {
                    return false;
                }
                self.value.push('%');
                self.value.push(char::from(bytes[0]));
                self.value.push(char::from(bytes[1]));
                bytes = &bytes[2..];
            } else {
                self.value.push(char::from(byte));
            }
        }
        true
    }

    fn substitute(&mut self, mut bytes: &[u8], from: &[u8], to: &[u8]) -> bool {
        while let Some(index) = bytes.windows(from.len()).position(|window| window == from) {
            if !self.append(&bytes[..index], true) || !self.append(to, true) {
                return false;
            }
            bytes = &bytes[index + from.len()..];
        }
        self.append(bytes, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use regex::bytes::RegexBuilder;

    #[test]
    fn template_expands_passive_capture_helpers_and_bounds_cpe() {
        let pattern = RegexBuilder::new(r"(?P<text>.{4}) (\d_\d_\d) (.{2}) (.+)")
            .unicode(false)
            .build()
            .unwrap();
        let greeting = b"A\0B\0 1_2_3 \x01\x02 EX: %";
        let captures = Captures::Linear(pattern.captures(greeting).unwrap());
        let template =
            Template::parse(r#"$P(1) $SUBST(2,"\x5f",".") $I(3,">") $I(3,"<") ${text} $$ ${2}x"#)
                .unwrap();
        assert_eq!(
            template.render(&captures, false).as_deref(),
            Some("AB 1.2.3 258 513 AB $ 1_2_3x")
        );
        assert_eq!(
            Template::parse("cpe:/a:example:probe:$4")
                .unwrap()
                .render(&captures, true)
                .as_deref(),
            Some("cpe:/a:example:probe:ex%3a_%25")
        );
        let repeated = "$4".repeat(64);
        let template = Template::parse(&repeated).unwrap();
        assert!(template.render(&captures, true).is_none());
        assert_eq!(template.render(&captures, false).unwrap().len(), 256);
        for malformed in [r#"$P(1,x)"#, r#"$SUBST(1,"","a")"#, r#"$I(1,"?")"#] {
            assert!(Template::parse(malformed).is_err());
        }
    }
}
