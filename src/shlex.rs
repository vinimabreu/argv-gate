//! `shlex.split(s)` (POSIX mode, `whitespace_split=True`, no comments), ported from
//! CPython's `shlex.read_token`, plus the source span of every token.
//!
//! The gate only feeds it commands with no backslash and no unquoted shell specials, where
//! it is plain quote removal and word splitting. Escapes are still ported so the
//! differential test against Python's `shlex` can cover them as well.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    pub value: String,
    /// Byte range in the input, from the token's first character (a quote included)
    /// to just after its last one.
    pub start: usize,
    pub end: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// `ValueError("No closing quotation")`
    NoClosingQuotation,
    /// `ValueError("No escaped character")`
    NoEscapedCharacter,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Space,
    Word,
    Quote(char),
    Escape,
}

fn whitespace(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

pub fn split_tokens(s: &str) -> Result<Vec<Token>, Error> {
    let mut out = Vec::new();
    let mut chars = s.char_indices();
    let mut state = State::Space;
    loop {
        // One call of read_token.
        let mut token = String::new();
        let mut quoted = false;
        let mut escaped_state = State::Word;
        let mut start = None;
        let mut end = 0;
        let mut at_eof = false;
        loop {
            let next = chars.next();
            let consume = |end: &mut usize, start: &mut Option<usize>, i: usize, c: char| {
                start.get_or_insert(i);
                *end = i + c.len_utf8();
            };
            match state {
                State::Space => match next {
                    None => {
                        at_eof = true;
                        break;
                    }
                    Some((_, c)) if whitespace(c) => continue,
                    Some((i, '\\')) => {
                        consume(&mut end, &mut start, i, '\\');
                        escaped_state = State::Word;
                        state = State::Escape;
                    }
                    Some((i, q @ ('\'' | '"'))) => {
                        consume(&mut end, &mut start, i, q);
                        state = State::Quote(q);
                    }
                    Some((i, c)) => {
                        consume(&mut end, &mut start, i, c);
                        token.push(c);
                        state = State::Word;
                    }
                },
                State::Quote(q) => {
                    quoted = true;
                    match next {
                        None => return Err(Error::NoClosingQuotation),
                        Some((i, c)) => {
                            consume(&mut end, &mut start, i, c);
                            if c == q {
                                state = State::Word;
                            } else if c == '\\' && q == '"' {
                                escaped_state = State::Quote(q);
                                state = State::Escape;
                            } else {
                                token.push(c);
                            }
                        }
                    }
                }
                State::Escape => match next {
                    None => return Err(Error::NoEscapedCharacter),
                    Some((i, c)) => {
                        consume(&mut end, &mut start, i, c);
                        if matches!(escaped_state, State::Quote(q) if c != '\\' && c != q) {
                            token.push('\\');
                        }
                        token.push(c);
                        state = escaped_state;
                    }
                },
                State::Word => match next {
                    None => {
                        at_eof = true;
                        break;
                    }
                    Some((_, c)) if whitespace(c) => {
                        state = State::Space;
                        if !token.is_empty() || quoted {
                            break;
                        }
                        continue;
                    }
                    Some((i, q @ ('\'' | '"'))) => {
                        consume(&mut end, &mut start, i, q);
                        state = State::Quote(q);
                    }
                    Some((i, '\\')) => {
                        consume(&mut end, &mut start, i, '\\');
                        escaped_state = State::Word;
                        state = State::Escape;
                    }
                    Some((i, c)) => {
                        consume(&mut end, &mut start, i, c);
                        token.push(c);
                    }
                },
            }
        }
        if !token.is_empty() || quoted {
            out.push(Token {
                value: token,
                start: start.unwrap_or(end),
                end,
            });
        }
        if at_eof {
            return Ok(out);
        }
    }
}

/// `shlex.split(s)`.
pub fn split(s: &str) -> Result<Vec<String>, Error> {
    Ok(split_tokens(s)?.into_iter().map(|t| t.value).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_removal_and_concatenation() {
        assert_eq!(
            split("python3 tools/x.py \"a b\"'c'd \"\" '' x\"\"y").unwrap(),
            ["python3", "tools/x.py", "a bcd", "", "", "xy"]
        );
        assert_eq!(split("  ").unwrap(), Vec::<String>::new());
        assert_eq!(split("it's\"\"").unwrap_err(), Error::NoClosingQuotation);
        assert_eq!(split("\"it's\"").unwrap(), ["it's"]);
    }

    #[test]
    fn escapes_follow_posix_shlex() {
        assert_eq!(
            split(r#"a\ b "c\"d\x" 'e\f'"#).unwrap(),
            ["a b", "c\"d\\x", "e\\f"]
        );
        assert_eq!(split("x\\").unwrap_err(), Error::NoEscapedCharacter);
    }

    #[test]
    fn spans_cover_the_source_text() {
        let s = " \"python3\" tools/x.py a'b c' ";
        let t = split_tokens(s).unwrap();
        assert_eq!(&s[t[0].start..t[0].end], "\"python3\"");
        assert_eq!(&s[t[1].start..t[1].end], "tools/x.py");
        assert_eq!(&s[t[2].start..t[2].end], "a'b c'");
    }
}
