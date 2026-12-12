//! A reader for the part of TOML a rules file uses, ported from CPython's `tomllib`.
//!
//! Supported: comments, `[table.headers]` with bare, basic or literal keys, dotted keys,
//! one-line basic and literal strings, booleans and decimal integers. The control flow,
//! the duplicate and redefinition checks, and the error messages follow `tomllib`
//! statement by statement, so an [`Error::Invalid`] is one `tomllib` raises too, at the
//! same place and with the same text.
//!
//! Anything else that `tomllib` would accept (arrays, inline tables, floats, dates,
//! multi-line strings, hex/octal/binary integers, arrays of tables) is
//! [`Error::Unsupported`]. The gate treats both errors as a broken rules file and denies
//! every script, so a file is either read exactly as Python reads it or not used at all.

use crate::pyfmt;

/// `sys.getrecursionlimit()` default, which `tomllib` uses as its key-part limit.
const MAX_KEY_PARTS: usize = 1000;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Str(String),
    Bool(bool),
    /// Decimal digits with an optional `-`, as Python's `int` prints it.
    Int(String),
    Table(Table),
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Table(Vec<(String, Value)>);

impl Table {
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn get_mut(&mut self, key: &str) -> Option<&mut Value> {
        self.0.iter_mut().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn contains(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    pub fn iter(&self) -> impl Iterator<Item = &(String, Value)> {
        self.0.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not valid TOML. `message` is the text of `tomllib.TOMLDecodeError`.
    Invalid { message: String },
    /// Valid or not, it uses TOML this reader does not implement.
    Unsupported { message: String },
    /// `tomllib` raises `RecursionError` (more than 1,000 key parts).
    Recursion,
    /// An integer with more than 4,300 digits: `int()` raises `ValueError`.
    IntTooLong,
}

fn coord(doc: &[char], pos: usize) -> String {
    if pos >= doc.len() {
        return "end of document".into();
    }
    let lineno = doc[..pos].iter().filter(|c| **c == '\n').count() + 1;
    let colno = if lineno == 1 {
        pos + 1
    } else {
        pos - doc[..pos].iter().rposition(|c| *c == '\n').unwrap_or(0)
    };
    format!("line {lineno}, column {colno}")
}

fn invalid(doc: &[char], pos: usize, msg: &str) -> Error {
    Error::Invalid {
        message: format!("{msg} (at {})", coord(doc, pos)),
    }
}

fn unsupported(doc: &[char], pos: usize, what: &str) -> Error {
    Error::Unsupported {
        message: format!("{what} (at {})", coord(doc, pos)),
    }
}

type Key = Vec<String>;

/// Python's `repr()` of a key tuple, as `tomllib` prints it in messages.
fn key_repr(key: &[String]) -> String {
    let parts: Vec<String> = key.iter().map(|k| pyfmt::repr_str(k).0).collect();
    if parts.len() == 1 {
        format!("({},)", parts[0])
    } else {
        format!("({})", parts.join(", "))
    }
}

fn is_ws(c: char) -> bool {
    c == ' ' || c == '\t'
}

fn is_bare(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}

fn is_ctrl(c: char) -> bool {
    (c as u32) < 32 || c == '\u{7f}'
}

/// `ILLEGAL_BASIC_STR_CHARS`, also used for literal strings and comments.
fn illegal_one_line(c: char) -> bool {
    is_ctrl(c) && c != '\t'
}

// Explicit-nest flags, a port of `tomllib.Flags` without FROZEN, which only arrays and
// inline tables set (both unsupported here).
#[derive(Default)]
struct FlagNode {
    explicit: bool,
    nested: Vec<(String, FlagNode)>,
}

impl FlagNode {
    fn child(&self, k: &str) -> Option<&FlagNode> {
        self.nested.iter().find(|(n, _)| n == k).map(|(_, f)| f)
    }

    fn child_mut(&mut self, k: &str) -> &mut FlagNode {
        if let Some(i) = self.nested.iter().position(|(n, _)| n == k) {
            return &mut self.nested[i].1;
        }
        self.nested.push((k.to_string(), FlagNode::default()));
        let last = self.nested.len() - 1;
        &mut self.nested[last].1
    }
}

#[derive(Default)]
struct Flags {
    root: FlagNode,
    pending: Vec<Key>,
}

impl Flags {
    fn set_explicit(&mut self, key: &[String]) {
        let mut node = &mut self.root;
        for k in key {
            node = node.child_mut(k);
        }
        node.explicit = true;
    }

    fn is_explicit(&self, key: &[String]) -> bool {
        if key.is_empty() {
            return false;
        }
        let mut node = &self.root;
        for k in key {
            match node.child(k) {
                Some(n) => node = n,
                None => return false,
            }
        }
        node.explicit
    }

    fn finalize_pending(&mut self) {
        for key in std::mem::take(&mut self.pending) {
            self.set_explicit(&key);
        }
    }
}

/// `NestedDict.get_or_create_nest`: `None` stands for its `KeyError`.
fn get_or_create_nest<'a>(root: &'a mut Table, key: &[String]) -> Option<&'a mut Table> {
    let mut cont = root;
    for k in key {
        if !cont.contains(k) {
            cont.0.push((k.clone(), Value::Table(Table::default())));
        }
        match cont.get_mut(k) {
            Some(Value::Table(t)) => cont = t,
            _ => return None,
        }
    }
    Some(cont)
}

struct Parser<'a> {
    src: &'a [char],
    data: Table,
    flags: Flags,
}

/// `tomllib.loads`.
pub fn loads(text: &str) -> Result<Table, Error> {
    let src: Vec<char> = text.replace("\r\n", "\n").chars().collect();
    let mut p = Parser {
        src: &src,
        data: Table::default(),
        flags: Flags::default(),
    };
    p.run()?;
    Ok(p.data)
}

impl Parser<'_> {
    fn at(&self, pos: usize) -> Option<char> {
        self.src.get(pos).copied()
    }

    fn starts_with(&self, pos: usize, s: &str) -> bool {
        s.chars()
            .enumerate()
            .all(|(k, c)| self.at(pos + k) == Some(c))
    }

    fn skip_ws(&self, mut pos: usize) -> usize {
        while self.at(pos).is_some_and(is_ws) {
            pos += 1;
        }
        pos
    }

    fn run(&mut self) -> Result<(), Error> {
        let mut pos = 0;
        let mut header: Key = Vec::new();
        loop {
            pos = self.skip_ws(pos);
            let Some(c) = self.at(pos) else { break };
            if c == '\n' {
                pos += 1;
                continue;
            }
            if is_bare(c) || c == '"' || c == '\'' {
                pos = self.key_value_rule(pos, &header)?;
                pos = self.skip_ws(pos);
            } else if c == '[' {
                self.flags.finalize_pending();
                if self.at(pos + 1) == Some('[') {
                    return Err(unsupported(self.src, pos, "an array of tables"));
                }
                let (p, h) = self.create_dict_rule(pos)?;
                pos = self.skip_ws(p);
                header = h;
            } else if c != '#' {
                return Err(invalid(self.src, pos, "Invalid statement"));
            }
            pos = self.skip_comment(pos)?;
            match self.at(pos) {
                None => break,
                Some('\n') => pos += 1,
                Some(_) => {
                    return Err(invalid(
                        self.src,
                        pos,
                        "Expected newline or end of document after a statement",
                    ));
                }
            }
        }
        Ok(())
    }

    fn skip_until(
        &self,
        pos: usize,
        expect: char,
        error_on: fn(char) -> bool,
        error_on_eof: bool,
    ) -> Result<usize, Error> {
        let new_pos = match self.src[pos.min(self.src.len())..]
            .iter()
            .position(|c| *c == expect)
        {
            Some(i) => pos + i,
            None => {
                let end = self.src.len();
                if error_on_eof {
                    let shown = pyfmt::repr_str(&expect.to_string()).0;
                    return Err(invalid(self.src, end, &format!("Expected {shown}")));
                }
                end
            }
        };
        let lo = pos.min(new_pos);
        if let Some(i) = self.src[lo..new_pos].iter().position(|c| error_on(*c)) {
            let bad = self.src[lo + i];
            let shown = pyfmt::repr_str(&bad.to_string()).0;
            return Err(invalid(
                self.src,
                lo + i,
                &format!("Found invalid character {shown}"),
            ));
        }
        Ok(new_pos)
    }

    fn skip_comment(&self, pos: usize) -> Result<usize, Error> {
        if self.at(pos) == Some('#') {
            return self.skip_until(pos + 1, '\n', illegal_one_line, false);
        }
        Ok(pos)
    }

    fn create_dict_rule(&mut self, pos: usize) -> Result<(usize, Key), Error> {
        let pos = self.skip_ws(pos + 1);
        let (pos, key) = self.parse_key(pos)?;
        if self.flags.is_explicit(&key) {
            return Err(invalid(
                self.src,
                pos,
                &format!("Cannot declare {} twice", key_repr(&key)),
            ));
        }
        self.flags.set_explicit(&key);
        if get_or_create_nest(&mut self.data, &key).is_none() {
            return Err(invalid(self.src, pos, "Cannot overwrite a value"));
        }
        if self.at(pos) != Some(']') {
            return Err(invalid(
                self.src,
                pos,
                "Expected ']' at the end of a table declaration",
            ));
        }
        Ok((pos + 1, key))
    }

    fn key_value_rule(&mut self, pos: usize, header: &[String]) -> Result<usize, Error> {
        let (pos, key) = self.parse_key(pos)?;
        if self.at(pos) != Some('=') {
            return Err(invalid(
                self.src,
                pos,
                "Expected '=' after a key in a key/value pair",
            ));
        }
        let pos = self.skip_ws(pos + 1);
        let (pos, value) = self.parse_value(pos)?;

        let (key_parent, key_stem) = key.split_at(key.len() - 1);
        let mut abs_parent: Key = header.to_vec();
        abs_parent.extend_from_slice(key_parent);
        for i in 1..key.len() {
            let mut cont_key: Key = header.to_vec();
            cont_key.extend_from_slice(&key[..i]);
            if self.flags.is_explicit(&cont_key) {
                return Err(invalid(
                    self.src,
                    pos,
                    &format!("Cannot redefine namespace {}", key_repr(&cont_key)),
                ));
            }
            self.flags.pending.push(cont_key);
        }
        let Some(nest) = get_or_create_nest(&mut self.data, &abs_parent) else {
            return Err(invalid(self.src, pos, "Cannot overwrite a value"));
        };
        if nest.contains(&key_stem[0]) {
            return Err(invalid(self.src, pos, "Cannot overwrite a value"));
        }
        nest.0.push((key_stem[0].clone(), value));
        Ok(pos)
    }

    fn parse_key(&self, pos: usize) -> Result<(usize, Key), Error> {
        let (mut pos, part) = self.parse_key_part(pos)?;
        let mut key = vec![part];
        pos = self.skip_ws(pos);
        loop {
            if self.at(pos) != Some('.') {
                return Ok((pos, key));
            }
            pos = self.skip_ws(pos + 1);
            let (p, part) = self.parse_key_part(pos)?;
            key.push(part);
            if key.len() > MAX_KEY_PARTS {
                return Err(Error::Recursion);
            }
            pos = self.skip_ws(p);
        }
    }

    fn parse_key_part(&self, pos: usize) -> Result<(usize, String), Error> {
        match self.at(pos) {
            Some(c) if is_bare(c) => {
                let mut end = pos;
                while self.at(end).is_some_and(is_bare) {
                    end += 1;
                }
                Ok((end, self.src[pos..end].iter().collect()))
            }
            Some('\'') => self.parse_literal_str(pos),
            Some('"') => self.parse_basic_str(pos + 1),
            _ => Err(invalid(
                self.src,
                pos,
                "Invalid initial character for a key part",
            )),
        }
    }

    fn parse_literal_str(&self, pos: usize) -> Result<(usize, String), Error> {
        let start = pos + 1;
        let end = self.skip_until(start, '\'', illegal_one_line, true)?;
        Ok((end + 1, self.src[start..end].iter().collect()))
    }

    fn parse_basic_str(&self, mut pos: usize) -> Result<(usize, String), Error> {
        let mut result = String::new();
        let mut start = pos;
        loop {
            let Some(c) = self.at(pos) else {
                return Err(invalid(self.src, pos, "Unterminated string"));
            };
            if c == '"' {
                result.extend(&self.src[start..pos]);
                return Ok((pos + 1, result));
            }
            if c == '\\' {
                result.extend(&self.src[start..pos]);
                let (p, ch) = self.parse_escape(pos)?;
                result.push(ch);
                pos = p;
                start = pos;
                continue;
            }
            if illegal_one_line(c) {
                let shown = pyfmt::repr_str(&c.to_string()).0;
                return Err(invalid(
                    self.src,
                    pos,
                    &format!("Illegal character {shown}"),
                ));
            }
            pos += 1;
        }
    }

    fn parse_escape(&self, pos: usize) -> Result<(usize, char), Error> {
        let id = self.at(pos + 1);
        let pos = pos + 2;
        let simple = match id {
            Some('u') => return self.parse_hex_char(pos, 4),
            Some('U') => return self.parse_hex_char(pos, 8),
            Some('b') => '\u{8}',
            Some('t') => '\t',
            Some('n') => '\n',
            Some('f') => '\u{c}',
            Some('r') => '\r',
            Some('"') => '"',
            Some('\\') => '\\',
            _ => return Err(invalid(self.src, pos, "Unescaped '\\' in a string")),
        };
        Ok((pos, simple))
    }

    fn parse_hex_char(&self, pos: usize, len: usize) -> Result<(usize, char), Error> {
        let digits: Vec<char> = self.src[pos.min(self.src.len())..]
            .iter()
            .take(len)
            .copied()
            .collect();
        if digits.len() != len || !digits.iter().all(char::is_ascii_hexdigit) {
            return Err(invalid(self.src, pos, "Invalid hex value"));
        }
        let pos = pos + len;
        let v = digits
            .iter()
            .fold(0u32, |acc, d| acc * 16 + d.to_digit(16).unwrap_or(0));
        match char::from_u32(v) {
            Some(c) => Ok((pos, c)),
            None => Err(invalid(
                self.src,
                pos,
                "Escaped character is not a Unicode scalar value",
            )),
        }
    }

    fn digit_run(&self, mut pos: usize, digit: fn(&char) -> bool) -> usize {
        // `[d](?:_?[d])*` after the first digit has been checked by the caller.
        pos += 1;
        loop {
            match self.at(pos) {
                Some(c) if digit(&c) => pos += 1,
                Some('_') if self.at(pos + 1).is_some_and(|c| digit(&c)) => pos += 2,
                _ => return pos,
            }
        }
    }

    fn matches_date(&self, pos: usize) -> bool {
        let d = |i: usize| self.at(pos + i).is_some_and(|c| c.is_ascii_digit());
        let ch = |i: usize| self.at(pos + i).unwrap_or('\0');
        let month = matches!((ch(5), ch(6)), ('0', '1'..='9') | ('1', '0'..='2'));
        let day = matches!(
            (ch(8), ch(9)),
            ('0', '1'..='9') | ('1' | '2', '0'..='9') | ('3', '0' | '1')
        );
        d(0) && d(1) && d(2) && d(3) && ch(4) == '-' && month && ch(7) == '-' && day
    }

    fn matches_time(&self, pos: usize) -> bool {
        let ch = |i: usize| self.at(pos + i).unwrap_or('\0');
        let hour = matches!((ch(0), ch(1)), ('0' | '1', '0'..='9') | ('2', '0'..='3'));
        let sixty = |i: usize| matches!((ch(i), ch(i + 1)), ('0'..='5', '0'..='9'));
        hour && ch(2) == ':' && sixty(3) && ch(5) == ':' && sixty(6)
    }

    fn parse_value(&self, pos: usize) -> Result<(usize, Value), Error> {
        let c = self.at(pos);
        match c {
            Some('"') if self.starts_with(pos, "\"\"\"") => {
                return Err(unsupported(self.src, pos, "a multi-line string"));
            }
            Some('"') => {
                let (p, s) = self.parse_basic_str(pos + 1)?;
                return Ok((p, Value::Str(s)));
            }
            Some('\'') if self.starts_with(pos, "'''") => {
                return Err(unsupported(self.src, pos, "a multi-line string"));
            }
            Some('\'') => {
                let (p, s) = self.parse_literal_str(pos)?;
                return Ok((p, Value::Str(s)));
            }
            Some('t') if self.starts_with(pos, "true") => return Ok((pos + 4, Value::Bool(true))),
            Some('f') if self.starts_with(pos, "false") => {
                return Ok((pos + 5, Value::Bool(false)));
            }
            Some('[') => return Err(unsupported(self.src, pos, "an array")),
            Some('{') => return Err(unsupported(self.src, pos, "an inline table")),
            _ => {}
        }
        if self.matches_date(pos) || self.matches_time(pos) {
            return Err(unsupported(self.src, pos, "a date or time"));
        }
        // RE_NUMBER, first alternative: 0x / 0b / 0o.
        if c == Some('0') {
            let based = match self.at(pos + 1) {
                Some('x') => self.at(pos + 2).is_some_and(|c| c.is_ascii_hexdigit()),
                Some('b') => matches!(self.at(pos + 2), Some('0' | '1')),
                Some('o') => matches!(self.at(pos + 2), Some('0'..='7')),
                _ => false,
            };
            if based {
                return Err(unsupported(self.src, pos, "a hex, octal or binary integer"));
            }
        }
        // Second alternative: [+-]?(0|[1-9](_?[0-9])*) plus an optional float part.
        let mut p = pos;
        if let Some('+' | '-') = self.at(p) {
            p += 1;
        }
        let int_end = match self.at(p) {
            Some('0') => Some(p + 1),
            Some('1'..='9') => Some(self.digit_run(p, char::is_ascii_digit)),
            _ => None,
        };
        if let Some(mut end) = int_end {
            let int_text: String = self.src[pos..end].iter().filter(|c| **c != '_').collect();
            let mut float = false;
            if self.at(end) == Some('.') && self.at(end + 1).is_some_and(|c| c.is_ascii_digit()) {
                end = self.digit_run(end + 1, char::is_ascii_digit);
                float = true;
            }
            if let Some('e' | 'E') = self.at(end) {
                let mut q = end + 1;
                if let Some('+' | '-') = self.at(q) {
                    q += 1;
                }
                if self.at(q).is_some_and(|c| c.is_ascii_digit()) {
                    float = true;
                }
            }
            if float {
                return Err(unsupported(self.src, pos, "a float"));
            }
            let digits = int_text.trim_start_matches(['+', '-']);
            if digits.len() > crate::json::INT_MAX_STR_DIGITS {
                return Err(Error::IntTooLong);
            }
            let negative = int_text.starts_with('-') && digits != "0";
            let shown = if negative {
                format!("-{digits}")
            } else {
                digits.to_string()
            };
            return Ok((end, Value::Int(shown)));
        }
        for special in ["inf", "nan", "-inf", "+inf", "-nan", "+nan"] {
            if self.starts_with(pos, special) {
                return Err(unsupported(self.src, pos, "a float"));
            }
        }
        Err(invalid(self.src, pos, "Invalid value"))
    }
}

/// Python's `repr()` of a parsed value (`policy!r` in the rules errors).
pub fn repr(v: &Value) -> String {
    match v {
        Value::Str(s) => pyfmt::repr_str(s).0,
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Int(d) => d.clone(),
        Value::Table(t) => {
            let items: Vec<String> = t
                .iter()
                .map(|(k, v)| format!("{}: {}", pyfmt::repr_str(k).0, repr(v)))
                .collect();
            format!("{{{}}}", items.join(", "))
        }
    }
}

/// Python's `str()` of a parsed value.
pub fn str(v: &Value) -> String {
    match v {
        Value::Str(s) => s.clone(),
        other => repr(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(text: &str) -> String {
        match loads(text) {
            Err(Error::Invalid { message }) => message,
            other => panic!("{text:?} gave {other:?}"),
        }
    }

    #[test]
    fn reads_the_switchboard_rules() {
        let t = loads(
            "# comment\n\n[tools.pay]\npolicy = \"approve\"\nreason = 'money leaves'  # why\n[tools.ledger]\npolicy=\"allow\"\n",
        )
        .unwrap();
        let Some(Value::Table(tools)) = t.get("tools") else {
            panic!()
        };
        let names: Vec<&str> = tools.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(names, ["pay", "ledger"]);
    }

    #[test]
    fn same_errors_as_tomllib() {
        assert_eq!(
            err("this is = not [valid"),
            "Expected '=' after a key in a key/value pair (at line 1, column 6)"
        );
        assert_eq!(
            err("a=1\na=2"),
            "Cannot overwrite a value (at end of document)"
        );
        assert_eq!(
            err("[a]\n[a]"),
            "Cannot declare ('a',) twice (at line 2, column 3)"
        );
        assert_eq!(
            err("x = \"\\e\""),
            "Unescaped '\\' in a string (at line 1, column 8)"
        );
        assert_eq!(err("x = tru"), "Invalid value (at line 1, column 5)");
        assert_eq!(err("x = 'abc"), "Expected \"'\" (at end of document)");
    }

    #[test]
    fn outside_the_subset_is_unsupported_not_misread() {
        for text in [
            "x = [1]",
            "x = {a = 1}",
            "x = 1.5",
            "x = 1e3",
            "x = 1979-05-27",
            "x = 07:32:00",
            "x = 0x1f",
            "x = inf",
            "x = \"\"\"a\"\"\"",
            "[[x]]",
        ] {
            assert!(
                matches!(loads(text), Err(Error::Unsupported { .. })),
                "{text}"
            );
        }
    }
}
