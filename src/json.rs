//! JSON reader and writer that agree with Python's `json` module on everything the gate
//! touches: hook payloads, approval records, the audit log and the hook's answer.
//!
//! Reading follows `json.loads`: last duplicate key wins at the first key's position,
//! `NaN`, `Infinity` and `-Infinity` are accepted, integers keep every digit and more than
//! 4,300 digits is Python's `ValueError`. Two things Python accepts are refused here, so the
//! gate never holds text it cannot represent: escapes that leave a lone surrogate, and
//! nesting deeper than [`MAX_DEPTH`]. Writing follows `json.dumps` with its defaults
//! (`ensure_ascii`, `", "` and `": "`) and with `indent=2`.

use crate::pyfmt;
use std::fmt::Write as _;

/// Deepest array/object nesting the reader accepts.
pub const MAX_DEPTH: usize = 512;
/// Python's default `sys.get_int_max_str_digits()`.
pub const INT_MAX_STR_DIGITS: usize = 4300;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// Decimal digits with an optional leading `-`, normalized like Python's `int` (`-0` is `0`).
    Int(String),
    Float(f64),
    Str(String),
    Array(Vec<Value>),
    Object(Object),
}

/// Insertion-ordered map with Python `dict` semantics for repeated keys.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Object(Vec<(String, Value)>);

impl Object {
    pub fn new() -> Self {
        Object(Vec::new())
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// `d[key] = value`: replaces in place when the key exists, appends otherwise.
    pub fn insert(&mut self, key: &str, value: Value) {
        match self.0.iter_mut().find(|(k, _)| k == key) {
            Some(slot) => slot.1 = value,
            None => self.0.push((key.to_string(), value)),
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &(String, Value)> {
        self.0.iter()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Value {
    pub fn str(s: &str) -> Value {
        Value::Str(s.to_string())
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&Object> {
        match self {
            Value::Object(o) => Some(o),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// Not JSON at all: Python raises `JSONDecodeError` too.
    Syntax(&'static str),
    /// A `\uXXXX` escape that leaves an unpaired surrogate. Python accepts it; this reader does not.
    LoneSurrogate,
    /// Nesting deeper than [`MAX_DEPTH`]. Newer Pythons accept it; this reader does not.
    TooDeep,
    /// An integer with more than 4,300 digits: Python raises `ValueError`, not `JSONDecodeError`.
    IntTooLong,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub kind: ErrorKind,
    pub pos: usize,
}

pub fn parse(text: &str) -> Result<Value, Error> {
    let mut p = Parser {
        s: text.as_bytes(),
        text,
        i: 0,
    };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    if p.i != p.s.len() {
        return Err(p.err(ErrorKind::Syntax("Extra data")));
    }
    Ok(v)
}

struct Parser<'a> {
    s: &'a [u8],
    text: &'a str,
    i: usize,
}

impl Parser<'_> {
    fn err(&self, kind: ErrorKind) -> Error {
        Error { kind, pos: self.i }
    }

    fn ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.s.get(self.i) {
            self.i += 1;
        }
    }

    fn eat(&mut self, lit: &str) -> bool {
        if self.s[self.i..].starts_with(lit.as_bytes()) {
            self.i += lit.len();
            true
        } else {
            false
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, Error> {
        match self.s.get(self.i) {
            None => Err(self.err(ErrorKind::Syntax("Expecting value"))),
            Some(b'"') => Ok(Value::Str(self.string()?)),
            Some(b'{') => self.object(depth + 1),
            Some(b'[') => self.array(depth + 1),
            Some(b'n') if self.eat("null") => Ok(Value::Null),
            Some(b't') if self.eat("true") => Ok(Value::Bool(true)),
            Some(b'f') if self.eat("false") => Ok(Value::Bool(false)),
            Some(b'N') if self.eat("NaN") => Ok(Value::Float(f64::NAN)),
            Some(b'I') if self.eat("Infinity") => Ok(Value::Float(f64::INFINITY)),
            Some(b'-') if self.eat("-Infinity") => Ok(Value::Float(f64::NEG_INFINITY)),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => Err(self.err(ErrorKind::Syntax("Expecting value"))),
        }
    }

    fn number(&mut self) -> Result<Value, Error> {
        let start = self.i;
        let digit = |s: &[u8], i: usize| s.get(i).is_some_and(u8::is_ascii_digit);
        if self.s[self.i] == b'-' {
            self.i += 1;
        }
        match self.s.get(self.i) {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                while digit(self.s, self.i) {
                    self.i += 1;
                }
            }
            _ => {
                self.i = start;
                return Err(self.err(ErrorKind::Syntax("Expecting value")));
            }
        }
        let mut is_float = false;
        if self.s.get(self.i) == Some(&b'.') && digit(self.s, self.i + 1) {
            is_float = true;
            self.i += 1;
            while digit(self.s, self.i) {
                self.i += 1;
            }
        }
        if let Some(b'e' | b'E') = self.s.get(self.i) {
            let e_start = self.i;
            self.i += 1;
            if let Some(b'+' | b'-') = self.s.get(self.i) {
                self.i += 1;
            }
            if digit(self.s, self.i) {
                is_float = true;
                while digit(self.s, self.i) {
                    self.i += 1;
                }
            } else {
                self.i = e_start; // "1e" is the integer 1 followed by something else
            }
        }
        let lit = &self.text[start..self.i];
        if is_float {
            // Rust's parser rounds correctly, as Python's float() does.
            let f: f64 = lit.parse().map_err(|_| Error {
                kind: ErrorKind::Syntax("Expecting value"),
                pos: start,
            })?;
            return Ok(Value::Float(f));
        }
        let digits = lit.trim_start_matches('-');
        if digits.len() > INT_MAX_STR_DIGITS {
            return Err(Error {
                kind: ErrorKind::IntTooLong,
                pos: start,
            });
        }
        Ok(Value::Int(if digits == "0" {
            "0".to_string()
        } else {
            lit.to_string()
        }))
    }

    fn hex4(&self, at: usize) -> Option<u32> {
        let h = self.s.get(at..at + 4)?;
        let mut v = 0u32;
        for b in h {
            v = v * 16 + (*b as char).to_digit(16)?;
        }
        Some(v)
    }

    fn string(&mut self) -> Result<String, Error> {
        self.i += 1; // opening quote
        let mut out = String::new();
        let mut run = self.i;
        loop {
            let Some(&b) = self.s.get(self.i) else {
                return Err(self.err(ErrorKind::Syntax("Unterminated string starting at")));
            };
            match b {
                b'"' => {
                    out.push_str(&self.text[run..self.i]);
                    self.i += 1;
                    return Ok(out);
                }
                b'\\' => {
                    out.push_str(&self.text[run..self.i]);
                    self.i += 1;
                    let Some(&e) = self.s.get(self.i) else {
                        return Err(self.err(ErrorKind::Syntax("Unterminated string starting at")));
                    };
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let Some(c) = self.hex4(self.i) else {
                                return Err(self.err(ErrorKind::Syntax("Invalid \\uXXXX escape")));
                            };
                            self.i += 4;
                            let cp = if (0xd800..=0xdbff).contains(&c)
                                && self.s.get(self.i) == Some(&b'\\')
                                && self.s.get(self.i + 1) == Some(&b'u')
                            {
                                match self.hex4(self.i + 2) {
                                    Some(lo) if (0xdc00..=0xdfff).contains(&lo) => {
                                        self.i += 6;
                                        0x10000 + ((c - 0xd800) << 10) + (lo - 0xdc00)
                                    }
                                    Some(_) => c,
                                    None => {
                                        self.i += 2;
                                        return Err(
                                            self.err(ErrorKind::Syntax("Invalid \\uXXXX escape"))
                                        );
                                    }
                                }
                            } else {
                                c
                            };
                            match char::from_u32(cp) {
                                Some(ch) => out.push(ch),
                                None => return Err(self.err(ErrorKind::LoneSurrogate)),
                            }
                        }
                        _ => return Err(self.err(ErrorKind::Syntax("Invalid \\escape"))),
                    }
                    run = self.i;
                }
                0x00..=0x1f => {
                    return Err(self.err(ErrorKind::Syntax("Invalid control character at")));
                }
                _ => self.i += 1,
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, Error> {
        if depth > MAX_DEPTH {
            return Err(self.err(ErrorKind::TooDeep));
        }
        self.i += 1;
        let mut items = Vec::new();
        self.ws();
        if self.s.get(self.i) == Some(&b']') {
            self.i += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.ws();
            items.push(self.value(depth)?);
            self.ws();
            match self.s.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(self.err(ErrorKind::Syntax("Expecting ',' delimiter"))),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, Error> {
        if depth > MAX_DEPTH {
            return Err(self.err(ErrorKind::TooDeep));
        }
        self.i += 1;
        let mut obj = Object::new();
        self.ws();
        if self.s.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Ok(Value::Object(obj));
        }
        loop {
            self.ws();
            if self.s.get(self.i) != Some(&b'"') {
                return Err(self.err(ErrorKind::Syntax(
                    "Expecting property name enclosed in double quotes",
                )));
            }
            let key = self.string()?;
            self.ws();
            if self.s.get(self.i) != Some(&b':') {
                return Err(self.err(ErrorKind::Syntax("Expecting ':' delimiter")));
            }
            self.i += 1;
            self.ws();
            let v = self.value(depth)?;
            obj.insert(&key, v);
            self.ws();
            match self.s.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Value::Object(obj));
                }
                _ => return Err(self.err(ErrorKind::Syntax("Expecting ',' delimiter"))),
            }
        }
    }
}

/// `json.dumps(s)` for a string (`ensure_ascii=True`).
pub fn write_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(ch),
            _ => {
                let mut units = [0u16; 2];
                for u in ch.encode_utf16(&mut units) {
                    let _ = write!(out, "\\u{u:04x}");
                }
            }
        }
    }
    out.push('"');
}

fn write_scalar(out: &mut String, v: &Value) -> bool {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Int(d) => out.push_str(d),
        Value::Float(f) if f.is_nan() => out.push_str("NaN"),
        Value::Float(f) if f.is_infinite() => {
            out.push_str(if *f > 0.0 { "Infinity" } else { "-Infinity" })
        }
        Value::Float(f) => out.push_str(&pyfmt::float_repr(*f)),
        Value::Str(s) => write_str(out, s),
        Value::Array(_) | Value::Object(_) => return false,
    }
    true
}

/// `json.dumps(v)` with default arguments.
pub fn dumps(v: &Value) -> String {
    let mut out = String::new();
    write_compact(&mut out, v);
    out
}

fn write_compact(out: &mut String, v: &Value) {
    if write_scalar(out, v) {
        return;
    }
    match v {
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_compact(out, item);
            }
            out.push(']');
        }
        Value::Object(obj) => {
            out.push('{');
            for (i, (k, item)) in obj.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_str(out, k);
                out.push_str(": ");
                write_compact(out, item);
            }
            out.push('}');
        }
        _ => {}
    }
}

/// `json.dumps(v, indent=2)`.
pub fn dumps_indent2(v: &Value) -> String {
    let mut out = String::new();
    write_indented(&mut out, v, 0);
    out
}

fn newline(out: &mut String, level: usize) {
    out.push('\n');
    for _ in 0..level * 2 {
        out.push(' ');
    }
}

fn write_indented(out: &mut String, v: &Value, level: usize) {
    if write_scalar(out, v) {
        return;
    }
    match v {
        Value::Array(items) if items.is_empty() => out.push_str("[]"),
        Value::Object(obj) if obj.is_empty() => out.push_str("{}"),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                newline(out, level + 1);
                write_indented(out, item, level + 1);
            }
            newline(out, level);
            out.push(']');
        }
        Value::Object(obj) => {
            out.push('{');
            for (i, (k, item)) in obj.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                newline(out, level + 1);
                write_str(out, k);
                out.push_str(": ");
                write_indented(out, item, level + 1);
            }
            newline(out, level);
            out.push('}');
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(pairs: &[(&str, Value)]) -> Value {
        let mut o = Object::new();
        for (k, v) in pairs {
            o.insert(k, v.clone());
        }
        Value::Object(o)
    }

    #[test]
    fn reads_what_python_reads() {
        assert_eq!(parse(" {} ").unwrap(), Value::Object(Object::new()));
        assert_eq!(parse("-0").unwrap(), Value::Int("0".into()));
        assert_eq!(parse("-12").unwrap(), Value::Int("-12".into()));
        assert_eq!(parse("1.5e3").unwrap(), Value::Float(1500.0));
        assert!(matches!(parse("NaN").unwrap(), Value::Float(f) if f.is_nan()));
        assert_eq!(parse("-Infinity").unwrap(), Value::Float(f64::NEG_INFINITY));
        assert_eq!(parse(r#""\ud83d\ude00""#).unwrap(), Value::str("\u{1f600}"));
        assert_eq!(parse("\"\u{7f}\"").unwrap(), Value::str("\u{7f}"));
        assert_eq!(
            parse(r#"{"a": 1, "b": 2, "a": 3}"#).unwrap(),
            obj(&[("a", Value::Int("3".into())), ("b", Value::Int("2".into()))])
        );
    }

    #[test]
    fn refuses_what_python_refuses() {
        for bad in [
            "",
            "not json",
            "{",
            "[1,]",
            "{\"a\":1,}",
            "01",
            "1.",
            "1e",
            ".5",
            "+1",
            "\"\t\"",
            "\"\\x\"",
            "\"\\u12\"",
            "{'a': 1}",
            "[1] [2]",
            "\u{feff}{}",
            "nan",
            "-",
            "tru",
        ] {
            assert!(
                matches!(
                    parse(bad),
                    Err(Error {
                        kind: ErrorKind::Syntax(_),
                        ..
                    })
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn stricter_than_python_only_where_documented() {
        assert_eq!(
            parse(r#""\ud800""#).unwrap_err().kind,
            ErrorKind::LoneSurrogate
        );
        assert_eq!(
            parse(r#""\udc00x""#).unwrap_err().kind,
            ErrorKind::LoneSurrogate
        );
        assert_eq!(
            parse(r#""\ud800\u0041""#).unwrap_err().kind,
            ErrorKind::LoneSurrogate
        );
        let deep = "[".repeat(MAX_DEPTH + 1) + &"]".repeat(MAX_DEPTH + 1);
        assert_eq!(parse(&deep).unwrap_err().kind, ErrorKind::TooDeep);
        let ok = "[".repeat(MAX_DEPTH) + &"]".repeat(MAX_DEPTH);
        assert!(parse(&ok).is_ok());
        assert_eq!(
            parse(&"7".repeat(4301)).unwrap_err().kind,
            ErrorKind::IntTooLong
        );
        assert!(parse(&format!("-{}", "7".repeat(4300))).is_ok());
    }

    #[test]
    fn writes_like_json_dumps() {
        let v = obj(&[
            ("a", Value::str("x\"\\\n\u{7f}é\u{1f600}")),
            (
                "b",
                Value::Array(vec![Value::Null, Value::Bool(true), Value::Float(1e16)]),
            ),
            ("c", Value::Object(Object::new())),
        ]);
        assert_eq!(
            dumps(&v),
            r#"{"a": "x\"\\\n\u007f\u00e9\ud83d\ude00", "b": [null, true, 1e+16], "c": {}}"#
        );
        assert_eq!(
            dumps_indent2(&v),
            "{\n  \"a\": \"x\\\"\\\\\\n\\u007f\\u00e9\\ud83d\\ude00\",\n  \"b\": [\n    null,\n    true,\n    1e+16\n  ],\n  \"c\": {}\n}"
        );
    }
}
