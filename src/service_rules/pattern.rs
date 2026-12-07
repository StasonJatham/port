use regex_syntax::ast::{Ast, RepetitionKind, parse::Parser};
use std::borrow::Cow;
use std::fmt::Write as _;

enum Replacement<'a> {
    Byte(u8),
    Class(&'static str),
    Literal(&'a str),
}

pub(super) fn normalize(expression: &str) -> Cow<'_, str> {
    let extended = expression.contains(r"\Q") && inline_extended_mode(expression);
    let mut pending = expression;
    let mut copied = 0;
    let mut normalized = String::new();
    while let Some(backslash) = pending.find('\\') {
        let start = expression.len() - pending.len() + backslash;
        let escape = &pending[backslash + 1..];
        let Some(character) = escape.chars().next() else {
            break;
        };
        pending = &escape[character.len_utf8()..];
        let replacement = match character {
            '0' => {
                let mut value = 0;
                for _ in 0..2 {
                    let [digit @ b'0'..=b'7', ..] = pending.as_bytes() else {
                        break;
                    };
                    value = value * 8 + (digit - b'0');
                    pending = &pending[1..];
                }
                Replacement::Byte(value)
            }
            'e' => Replacement::Byte(0x1b),
            'h' => Replacement::Class(r"[\x09\x20\xa0]"),
            'H' => Replacement::Class(r"[^\x09\x20\xa0]"),
            'Q' if !extended => {
                let (literal, tail) = pending.split_once(r"\E").unwrap_or((pending, ""));
                pending = tail;
                if literal.is_empty() {
                    continue;
                }
                Replacement::Literal(literal)
            }
            _ => continue,
        };
        normalized.push_str(&expression[copied..start]);
        match replacement {
            Replacement::Byte(byte) => append_byte(&mut normalized, byte),
            Replacement::Class(class) => normalized.push_str(class),
            Replacement::Literal(literal) => {
                for byte in literal.bytes() {
                    append_byte(&mut normalized, byte);
                }
            }
        }
        copied = expression.len() - pending.len();
    }
    if copied == 0 {
        return Cow::Borrowed(expression);
    }
    normalized.push_str(&expression[copied..]);
    Cow::Owned(normalized)
}

fn inline_extended_mode(expression: &str) -> bool {
    expression.split("(?").skip(1).any(|options| {
        options
            .bytes()
            .take_while(|byte| {
                matches!(byte, b'i' | b'm' | b's' | b'R' | b'U' | b'u' | b'x' | b'-')
            })
            .any(|byte| byte == b'x')
    })
}

pub(super) fn uses_possessive_quantifier(expression: &str) -> bool {
    let adjacent = ["++", "*+", "?+", "}+"]
        .iter()
        .any(|candidate| expression.contains(*candidate));
    if !(adjacent || expression.contains('+') && inline_extended_mode(expression)) {
        return false;
    }
    Parser::new()
        .parse(expression)
        .is_ok_and(|ast| has_possessive_node(&ast))
}

fn has_possessive_node(ast: &Ast) -> bool {
    match ast {
        Ast::Repetition(repeat) => {
            (repeat.op.kind == RepetitionKind::OneOrMore
                && matches!(repeat.ast.as_ref(), Ast::Repetition(_)))
                || has_possessive_node(&repeat.ast)
        }
        Ast::Group(group) => has_possessive_node(&group.ast),
        Ast::Alternation(alternation) => alternation.asts.iter().any(has_possessive_node),
        Ast::Concat(concat) => concat.asts.iter().any(has_possessive_node),
        _ => false,
    }
}

fn append_byte(output: &mut String, byte: u8) {
    write!(output, "\\x{byte:02x}").expect("writing to a string cannot fail");
}

#[cfg(test)]
mod tests {
    use super::*;
    use regex::bytes::{Regex, RegexBuilder};

    fn pattern(expression: &str) -> Regex {
        RegexBuilder::new(&normalize(expression))
            .unicode(false)
            .build()
            .unwrap()
    }

    #[test]
    fn retains_supported_null_octal_and_literal_backslashes() {
        let plain = r"^SSH-[0-9.]\r\n$";
        assert!(matches!(normalize(plain), Cow::Borrowed(_)));
        let escaped = r"^\\0\\e\\h\\H\\Q$";
        assert!(matches!(normalize(escaped), Cow::Borrowed(_)));
        assert!(pattern(escaped).is_match(br"\0\e\h\H\Q"));
        assert!(pattern(r"^\0\07\077\078\0000\e$").is_match(b"\0\x07?\x078\x000\x1b"));
        assert!(pattern(r"^[\0\e]$").is_match(b"\x1b"));
    }

    #[test]
    fn space_classes_preserve_all_256_byte_values() {
        let horizontal = pattern(r"^\h$");
        let other = pattern(r"^\H$");
        let negated = pattern(r"^[^\h]$");
        let union = pattern(r"^[x\h]$");
        let nested = pattern(r"^[^\H]$");
        for byte in 0..=u8::MAX {
            let whitespace = matches!(byte, b'\t' | b' ' | 0xa0);
            assert_eq!(horizontal.is_match(&[byte]), whitespace);
            assert_eq!(other.is_match(&[byte]), !whitespace);
            assert_eq!(negated.is_match(&[byte]), !whitespace);
            assert_eq!(union.is_match(&[byte]), whitespace || byte == b'x');
            assert_eq!(nested.is_match(&[byte]), whitespace);
        }
    }

    #[test]
    fn quoting_respects_literal_bytes_classes_and_quantifiers() {
        let expression = pattern(r"^\Qbuild(2.4)\0\h? #\E\h$");
        assert!(expression.is_match(b"build(2.4)\\0\\h? #\xa0"));
        assert!(!expression.is_match(b"build(2.4)\\0\\h? #\n"));
        let class = pattern(r"^[\Q-]^\E]$");
        assert!(class.is_match(b"-"));
        assert!(class.is_match(b"]"));
        assert!(class.is_match(b"^"));
        assert!(!class.is_match(b"a"));
        assert!(pattern(r"^\Qab\E+$").is_match(b"abbb"));
        assert!(pattern(r"^\Qx\\E$").is_match(b"x\\"));
        assert!(pattern(r"^\Q[plain").is_match(b"[plain"));
        assert!(pattern(r"^\Qcafé\E$").is_match("café".as_bytes()));
        assert!(matches!(normalize(r"\R(?=x)"), Cow::Borrowed(_)));
    }

    #[test]
    fn quoting_does_not_consume_free_spacing_comment_boundaries() {
        for expression in [
            "(?x)^start # \\Q comment\n \\h end$",
            "(?ix)^START # \\Q comment\n \\h END$",
            "^(?imx-s:START # \\Q comment\n \\h END)$",
        ] {
            assert!(normalize(expression).contains("# \\Q comment\n"));
            let regex = pattern(expression);
            assert!(regex.is_match(b"start\xa0end"));
            assert!(!regex.is_match(b"start"));
        }
        let active_quote = r"(?x)^\Qstart end\E$";
        assert_eq!(normalize(active_quote), active_quote);
        assert!(RegexBuilder::new(&normalize(active_quote)).build().is_err());
    }
}
