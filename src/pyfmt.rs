//! Python's text conversions that leak into the gate's answers: `str()`, `repr()`,
//! `float.__repr__`, `str.isspace()`/`strip()` and truthiness.
//!
//! Reason strings and audit lines quote values the way the Python gate prints them, so these
//! have to match character for character. Where an exact match would need Unicode tables
//! (whether a character above U+00FF is printable), the result is flagged as inexact. The
//! gate never lets an inexact rendering decide anything: it only ever shows up in text.

use crate::json::Value;
use std::fmt::Write as _;

/// `repr(float)`: the shortest digits that round-trip, laid out like CPython.
pub fn float_repr(x: f64) -> String {
    if x.is_nan() {
        return "nan".into();
    }
    if x.is_infinite() {
        return if x > 0.0 { "inf".into() } else { "-inf".into() };
    }
    let sign = if x.is_sign_negative() { "-" } else { "" };
    if x == 0.0 {
        return format!("{sign}0.0");
    }
    // Rust's `{:e}` gives the shortest digit count that round-trips. Among the strings of that
    // length CPython picks the one nearest the exact value, which is the correctly rounded
    // one whenever that one round-trips too.
    let shortest = format!("{:e}", x.abs());
    let n_digits = shortest
        .split('e')
        .next()
        .map_or(1, |m| m.replace('.', "").len());
    let nearest = format!("{:.*e}", n_digits - 1, x.abs());
    let e = if nearest.parse::<f64>().ok() == Some(x.abs()) {
        nearest
    } else {
        shortest
    };
    let (mantissa, exp) = e.split_once('e').expect("LowerExp always has an exponent");
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let decpt: i64 = exp.parse::<i64>().expect("integer exponent") + 1;
    let n = digits.len() as i64;
    let mut out = String::from(sign);
    if decpt <= -4 || decpt > 16 {
        out.push_str(&digits[..1]);
        if n > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        let e = decpt - 1;
        let _ = write!(out, "e{}{:02}", if e < 0 { '-' } else { '+' }, e.abs());
    } else if decpt <= 0 {
        out.push_str("0.");
        for _ in 0..-decpt {
            out.push('0');
        }
        out.push_str(&digits);
    } else if decpt >= n {
        out.push_str(&digits);
        for _ in 0..decpt - n {
            out.push('0');
        }
        out.push_str(".0");
    } else {
        out.push_str(&digits[..decpt as usize]);
        out.push('.');
        out.push_str(&digits[decpt as usize..]);
    }
    out
}

/// `str.isprintable()` for one character, when it can be known without Unicode tables.
fn printable(c: char) -> Option<bool> {
    match c as u32 {
        0x20..=0x7e => Some(true),
        0x00..=0x1f | 0x7f..=0xa0 | 0xad => Some(false),
        0xa1..=0xff => Some(true),
        _ => None,
    }
}

/// `repr(s)` and whether it is exact.
pub fn repr_str(s: &str) -> (String, bool) {
    let quote = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut exact = true;
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ if c == quote => {
                out.push('\\');
                out.push(c);
            }
            _ => match printable(c) {
                Some(true) => out.push(c),
                Some(false) => {
                    let _ = write!(out, "\\x{:02x}", c as u32);
                }
                None => {
                    exact = false;
                    out.push(c);
                }
            },
        }
    }
    out.push(quote);
    (out, exact)
}

/// `repr(value)` for a parsed JSON value, and whether it is exact.
pub fn repr(v: &Value) -> (String, bool) {
    match v {
        Value::Str(s) => repr_str(s),
        Value::Array(items) => {
            let mut exact = true;
            let mut out = String::from("[");
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                let (r, e) = repr(item);
                exact &= e;
                out.push_str(&r);
            }
            out.push(']');
            (out, exact)
        }
        Value::Object(obj) => {
            let mut exact = true;
            let mut out = String::from("{");
            for (i, (k, item)) in obj.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                let (rk, ek) = repr_str(k);
                let (rv, ev) = repr(item);
                exact &= ek && ev;
                out.push_str(&rk);
                out.push_str(": ");
                out.push_str(&rv);
            }
            out.push('}');
            (out, exact)
        }
        other => (str_scalar(other), true),
    }
}

fn str_scalar(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Int(d) => d.clone(),
        Value::Float(f) => float_repr(*f),
        Value::Str(s) => s.clone(),
        Value::Array(_) | Value::Object(_) => repr(v).0,
    }
}

/// `str(value)` and whether it is exact.
pub fn str(v: &Value) -> (String, bool) {
    match v {
        Value::Array(_) | Value::Object(_) => repr(v),
        other => (str_scalar(other), true),
    }
}

/// `bool(value)`.
pub fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Int(d) => d != "0",
        Value::Float(f) => *f != 0.0,
        Value::Str(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// `str.isspace()` for one character (CPython's whitespace table, Unicode 15/16).
pub fn isspace(c: char) -> bool {
    matches!(
        c,
        '\t'..='\r'
            | '\u{1c}'..='\u{20}'
            | '\u{85}'
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
    )
}

/// `s.strip()` with no argument.
pub fn strip(s: &str) -> &str {
    s.trim_matches(isspace)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn float_repr_matches_cpython_layout() {
        let cases = [
            (1e16, "1e+16"),
            (1e15, "1000000000000000.0"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (1.5e16, "1.5e+16"),
            (-0.0, "-0.0"),
            (123.456, "123.456"),
            (1e-7, "1e-07"),
            (5e-324, "5e-324"),
            (f64::MAX, "1.7976931348623157e+308"),
            (100.0, "100.0"),
            (0.1, "0.1"),
            (-2.5, "-2.5"),
            (1e22, "1e+22"),
            (123456789012345680.0, "1.2345678901234568e+17"),
        ];
        for (x, want) in cases {
            assert_eq!(float_repr(x), want, "{x:e}");
        }
    }

    #[test]
    fn repr_picks_quotes_and_escapes_like_python() {
        assert_eq!(repr_str("abc").0, "'abc'");
        assert_eq!(repr_str("it's").0, "\"it's\"");
        assert_eq!(repr_str("it's \"x\"").0, "'it\\'s \"x\"'");
        assert_eq!(repr_str("\\").0, "'\\\\'");
        assert_eq!(repr_str("\n\t\r\x1b\x7f").0, "'\\n\\t\\r\\x1b\\x7f'");
        assert_eq!(repr_str("\u{a0}\u{ad}é"), ("'\\xa0\\xadé'".into(), true));
        assert!(!repr_str("中").1);
    }

    #[test]
    fn str_and_truthiness_of_json_values() {
        let v = crate::json::parse(r#"[null, true, -0, 1.0, "a", {"k": [1e400]}]"#).unwrap();
        assert_eq!(str(&v).0, "[None, True, 0, 1.0, 'a', {'k': [inf]}]");
        for falsy in ["null", "false", "0", "0.0", "-0.0", "\"\"", "[]", "{}"] {
            assert!(!truthy(&crate::json::parse(falsy).unwrap()), "{falsy}");
        }
        for t in ["NaN", "1", "\" \"", "[0]", "{\"\": 0}"] {
            assert!(truthy(&crate::json::parse(t).unwrap()), "{t}");
        }
    }

    #[test]
    fn strip_uses_python_whitespace() {
        assert_eq!(strip("\u{1c} money \u{3000}\u{85}"), "money");
        assert_eq!(strip("\u{200b}x"), "\u{200b}x");
    }
}
