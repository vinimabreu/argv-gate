//! Differential tests of the hand-written parts against the Python modules they replace:
//! `hashlib`, `datetime`, `float.__repr__`, `repr`/`str.strip`/`str.isspace`, `shlex.split`,
//! `json` and `tomllib`. Inputs come from a seeded PRNG and go to `python3 -I -c` hex-encoded,
//! so the comparison never depends on the code under test to carry them.
//!
//! The parsers are checked in one direction: whatever argv-gate accepts, Python accepts with
//! the same value; whatever it calls invalid, Python rejects with the same message. Where
//! argv-gate is stricter on purpose (lone surrogates, deep nesting, TOML outside the subset)
//! the count is printed.

mod common;

use argv_gate::json::{self, ErrorKind, Value};
use argv_gate::{pyfmt, shlex, toml};
use common::*;

const SEED: u64 = 0x5eed_a26a_7e00_0001;

fn python_or_skip() -> Option<std::path::PathBuf> {
    let p = python();
    if p.is_none() {
        skip("python3 with tomllib (3.11+)");
    }
    p
}

#[test]
fn sha256_matches_hashlib() {
    let Some(py) = python_or_skip() else { return };
    let mut rng = Rng(SEED);
    let inputs: Vec<Vec<u8>> = (0..600)
        .map(|i| {
            let len = if i % 50 == 0 {
                1000 + rng.below(5000)
            } else {
                rng.below(300)
            };
            (0..len).map(|_| rng.next() as u8).collect()
        })
        .collect();
    let stdin: String = inputs.iter().map(|b| hex(b) + "\n").collect();
    let want = py_lines(
        &py,
        "import sys, hashlib\nfor l in sys.stdin: print(hashlib.sha256(bytes.fromhex(l.strip())).hexdigest())",
        &stdin,
    );
    assert_eq!(want.len(), inputs.len());
    for (b, w) in inputs.iter().zip(&want) {
        assert_eq!(&hex(&argv_gate::sha256::digest(b)), w, "len {}", b.len());
    }
    eprintln!("sha256: {} inputs agree with hashlib", inputs.len());
}

#[test]
fn utc_format_matches_datetime() {
    let Some(py) = python_or_skip() else { return };
    let mut rng = Rng(SEED ^ 1);
    let secs: Vec<i64> = (0..3000)
        .map(|_| (rng.next() % 253_402_300_800) as i64)
        .chain([0, 951_782_400, 4_107_542_399, 253_402_300_799])
        .collect();
    let stdin: String = secs.iter().map(|s| format!("{s}\n")).collect();
    let want = py_lines(
        &py,
        "import sys\nfrom datetime import datetime, timezone\nfor l in sys.stdin: print(datetime.fromtimestamp(int(l), timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))",
        &stdin,
    );
    for (s, w) in secs.iter().zip(&want) {
        assert_eq!(&argv_gate::utc::format(*s), w, "{s}");
    }
}

#[test]
fn float_repr_matches_python() {
    let Some(py) = python_or_skip() else { return };
    let mut rng = Rng(SEED ^ 2);
    let mut xs: Vec<f64> = Vec::new();
    while xs.len() < 6000 {
        let x = match xs.len() % 3 {
            0 => f64::from_bits(rng.next()),
            1 => (rng.next() % 1_000_000) as f64 / 10f64.powi(rng.below(12) as i32),
            _ => (rng.next() as f64) * 10f64.powi(rng.below(40) as i32 - 20),
        };
        if x.is_finite() {
            xs.push(x);
        }
    }
    let stdin: String = xs.iter().map(|x| hex(&x.to_be_bytes()) + "\n").collect();
    let want = py_lines(
        &py,
        "import sys, struct\nfor l in sys.stdin: print(repr(struct.unpack('>d', bytes.fromhex(l.strip()))[0]))",
        &stdin,
    );
    for (x, w) in xs.iter().zip(&want) {
        assert_eq!(&pyfmt::float_repr(*x), w, "{:x}", x.to_bits());
    }
}

const LATIN: &[char] = &[
    'a', 'Z', '0', ' ', '\'', '"', '\\', '\n', '\t', '\r', '\x00', '\x1b', '\x7f', '\u{80}',
    '\u{9f}', '\u{a0}', '\u{a1}', '\u{ad}', 'é', 'ÿ', '\u{1c}', '\u{85}', '~', '{', '$',
];
const WIDE: &[char] = &[
    '中',
    '\u{2028}',
    '\u{3000}',
    '\u{200b}',
    '\u{1f600}',
    '\u{fffd}',
    'Ł',
];

#[test]
fn repr_strip_and_isspace_match_python() {
    let Some(py) = python_or_skip() else { return };
    let mut rng = Rng(SEED ^ 3);
    let strings: Vec<String> = (0..4000)
        .map(|_| {
            let n = rng.below(10);
            (0..n)
                .map(|_| {
                    if rng.chance(85) {
                        *rng.pick(LATIN)
                    } else {
                        *rng.pick(WIDE)
                    }
                })
                .collect()
        })
        .collect();
    let stdin: String = strings.iter().map(|s| hex(s.as_bytes()) + "\n").collect();
    let want = py_lines(
        &py,
        "import sys\nfor l in sys.stdin:\n s = bytes.fromhex(l.strip()).decode()\n print(repr(s).encode().hex(), s.strip().encode().hex())",
        &stdin,
    );
    let mut exact = 0;
    for (s, w) in strings.iter().zip(&want) {
        let (r, st) = w.split_once(' ').unwrap();
        let (mine, is_exact) = pyfmt::repr_str(s);
        if is_exact {
            exact += 1;
            assert_eq!(hex(mine.as_bytes()), r, "repr {s:?}");
        } else {
            assert!(
                s.chars().any(|c| c as u32 > 0xff),
                "inexact only above U+00FF: {s:?}"
            );
        }
        assert_eq!(hex(pyfmt::strip(s).as_bytes()), st, "strip {s:?}");
    }
    let spaces = py_lines(
        &py,
        "print(','.join(str(c) for c in range(0x110000) if chr(c).isspace()))",
        "",
    );
    let mine: Vec<String> = (0..0x110000u32)
        .filter_map(char::from_u32)
        .filter(|c| pyfmt::isspace(*c))
        .map(|c| (c as u32).to_string())
        .collect();
    assert_eq!(mine.join(","), spaces[0]);
    eprintln!(
        "repr: {exact} of {} strings rendered exactly and equal to Python",
        strings.len()
    );
}

#[test]
fn shlex_split_matches_python() {
    let Some(py) = python_or_skip() else { return };
    let mut rng = Rng(SEED ^ 4);
    let alphabet: &[&str] = &[
        "a", "b", "-", "=", "/", ".", " ", " ", " ", "'", "'", "\"", "\"", "\\", "\t", "\n", "\r",
        "#", "{", "}", "~", "*", "é", "\u{a0}", "\u{3000}", "中", "''", "\"\"", "python3",
    ];
    let inputs: Vec<String> = (0..6000)
        .map(|_| (0..rng.below(14)).map(|_| *rng.pick(alphabet)).collect())
        .collect();
    let stdin: String = inputs.iter().map(|s| hex(s.as_bytes()) + "\n").collect();
    let want = py_lines(
        &py,
        "import sys, shlex\nfor l in sys.stdin:\n s = bytes.fromhex(l.strip()).decode()\n try:\n  t = shlex.split(s)\n  print('OK', len(t), ','.join(x.encode().hex() for x in t))\n except ValueError as e:\n  print('ERR', str(e).replace(' ', '_'))",
        &stdin,
    );
    let (mut ok, mut err) = (0, 0);
    for (s, w) in inputs.iter().zip(&want) {
        let mine = match shlex::split(s) {
            Ok(t) => {
                ok += 1;
                format!(
                    "OK {} {}",
                    t.len(),
                    t.iter()
                        .map(|x| hex(x.as_bytes()))
                        .collect::<Vec<_>>()
                        .join(",")
                )
            }
            Err(e) => {
                err += 1;
                match e {
                    shlex::Error::NoClosingQuotation => "ERR No_closing_quotation".into(),
                    shlex::Error::NoEscapedCharacter => "ERR No_escaped_character".into(),
                }
            }
        };
        assert_eq!(&mine, w, "{s:?}");
    }
    eprintln!(
        "shlex: {} inputs agree ({ok} split, {err} errors)",
        inputs.len()
    );
}

// JSON

fn gen_json_string(rng: &mut Rng) -> String {
    let pieces: &[&str] = &[
        "a",
        " ",
        "é",
        "中",
        "\u{1f600}",
        "\\\"",
        "\\\\",
        "\\/",
        "\\n",
        "\\t",
        "\\b",
        "\\f",
        "\\r",
        "\\u0041",
        "\\u00E9",
        "\\ud83d\\ude00",
        "\\uD83D\\uDE00",
        "\\ud800",
        "\\udc00",
        "\\ud800x",
        "\\u12",
        "\\x",
        "\u{7f}",
        "\t",
        "\u{1}",
        "$",
        "'",
    ];
    let mut s = String::from("\"");
    for _ in 0..rng.below(6) {
        s.push_str(rng.pick(pieces));
    }
    if rng.chance(97) {
        s.push('"');
    }
    s
}

fn gen_json_number(rng: &mut Rng) -> String {
    let forms: &[&str] = &[
        "0",
        "-0",
        "7",
        "-12",
        "1.5",
        "-0.0",
        "1e5",
        "1E-7",
        "2.5e+300",
        "1e400",
        "-1e400",
        "5e-324",
        "123456789012345678901234567890",
        "0.1",
        "01",
        "1.",
        ".5",
        "+1",
        "1e",
        "-",
        "NaN",
        "Infinity",
        "-Infinity",
        "nan",
        "infinity",
        "100.000",
        "1.7976931348623157e308",
    ];
    if rng.chance(3) {
        let digits = 4299 + rng.below(4);
        return "9".repeat(digits);
    }
    rng.pick(forms).to_string()
}

fn gen_json_value(rng: &mut Rng, depth: usize) -> String {
    let ws = |rng: &mut Rng| [" ", "", "\n", "\t", "\r\n", "  "][rng.below(6)].to_string();
    match if depth > 4 {
        rng.below(5)
    } else {
        rng.below(8)
    } {
        0 => gen_json_string(rng),
        1 => gen_json_number(rng),
        2 => ["null", "true", "false", "nul", "True"][rng.below(5)].to_string(),
        3 => gen_json_string(rng),
        4 => gen_json_number(rng),
        5 | 6 => {
            let n = rng.below(4);
            let mut s = String::from("{");
            for i in 0..n {
                if i > 0 {
                    s.push(',');
                }
                s.push_str(&ws(rng));
                s.push_str(&format!(
                    "\"{}\"",
                    ["a", "b", "tool_name", "a"][rng.below(4)]
                ));
                s.push_str(&ws(rng));
                s.push(':');
                s.push_str(&gen_json_value(rng, depth + 1));
            }
            if rng.chance(5) {
                s.push(',');
            }
            s.push('}');
            s
        }
        _ => {
            let n = rng.below(4);
            let items: Vec<String> = (0..n).map(|_| gen_json_value(rng, depth + 1)).collect();
            format!(
                "[{}{}]",
                items.join(","),
                if rng.chance(5) { "," } else { "" }
            )
        }
    }
}

#[test]
fn json_reader_and_writer_match_python() {
    let Some(py) = python_or_skip() else { return };
    let mut rng = Rng(SEED ^ 5);
    let mut docs: Vec<String> = (0..4000).map(|_| gen_json_value(&mut rng, 0)).collect();
    for n in [
        json::MAX_DEPTH - 1,
        json::MAX_DEPTH,
        json::MAX_DEPTH + 1,
        2000,
    ] {
        docs.push("[".repeat(n) + &"]".repeat(n));
    }
    docs.extend(["\u{feff}{}", "  {} ", "{\"a\": 1} x", ""].map(str::to_string));
    let stdin: String = docs.iter().map(|s| hex(s.as_bytes()) + "\n").collect();
    let code = r#"
import sys, json
for l in sys.stdin:
    s = bytes.fromhex(l.strip()).decode()
    try:
        v = json.loads(s)
    except json.JSONDecodeError:
        print('ERR JSONDecodeError')
        continue
    except Exception as e:
        print('ERR', type(e).__name__)
        continue
    try:
        print('OK', json.dumps(v).encode().hex(), json.dumps(v, indent=2).encode().hex(),
              str(v).encode('utf-8', 'surrogatepass').hex())
    except Exception as e:
        print('OKX', type(e).__name__)
"#;
    let want = py_lines(&py, code, &stdin);
    assert_eq!(want.len(), docs.len());
    let (mut ok, mut rejected, mut stricter, mut str_exact) = (0, 0, 0, 0);
    for (doc, w) in docs.iter().zip(&want) {
        match json::parse(doc) {
            Ok(v) => {
                ok += 1;
                let parts: Vec<&str> = w.split(' ').collect();
                assert_eq!(
                    parts[0], "OK",
                    "argv-gate accepted what Python rejects: {doc:?} ({w})"
                );
                assert_eq!(hex(json::dumps(&v).as_bytes()), parts[1], "dumps {doc:?}");
                assert_eq!(
                    hex(json::dumps_indent2(&v).as_bytes()),
                    parts[2],
                    "indent {doc:?}"
                );
                let (s, exact) = pyfmt::str(&v);
                if exact {
                    str_exact += 1;
                    assert_eq!(hex(s.as_bytes()), parts[3], "str {doc:?}");
                }
            }
            Err(e) => match e.kind {
                ErrorKind::Syntax(_) => {
                    rejected += 1;
                    assert_eq!(w, "ERR JSONDecodeError", "{doc:?}");
                }
                ErrorKind::IntTooLong => assert_eq!(w, "ERR ValueError", "{doc:?}"),
                ErrorKind::LoneSurrogate | ErrorKind::TooDeep => stricter += 1,
            },
        }
    }
    eprintln!(
        "json: {} docs; {ok} read the same as Python ({str_exact} with str() compared), \
         {rejected} rejected by both, {stricter} refused here on purpose (lone surrogate or depth > {})",
        docs.len(),
        json::MAX_DEPTH
    );
}

// TOML

fn gen_toml_key(rng: &mut Rng) -> String {
    let parts: &[&str] = &[
        "tools",
        "tools",
        "pay",
        "ledger",
        "a",
        "b",
        "\"pay\"",
        "'pay'",
        "\"a.b\"",
        "\"\"",
        "x-y",
        "1",
        "é",
        "\"\\u00e9\"",
        "\"\\q\"",
    ];
    let n = 1 + rng.below(3);
    let sep = [".", " . ", ".", "."];
    (0..n)
        .map(|_| rng.pick(parts).to_string())
        .collect::<Vec<_>>()
        .join(rng.pick(&sep))
}

fn gen_toml_value(rng: &mut Rng) -> String {
    let forms: &[&str] = &[
        "\"allow\"",
        "\"approve\"",
        "\"deny\"",
        "\"maybe\"",
        "'allow'",
        "\"money \\\"leaves\\\"\"",
        "\"\\u00e9\\U0001F600\"",
        "\"\\e\"",
        "\"\\x41\"",
        "\"\\ud800\"",
        "\"\\u12\"",
        "\"a\tb\"",
        "\"a\u{1}b\"",
        "'lit\\eral'",
        "'open",
        "\"open",
        "true",
        "false",
        "tru",
        "falsey",
        "0",
        "42",
        "-0",
        "+5",
        "1_000",
        "01",
        "1__0",
        "1_",
        "0x1f",
        "0o7",
        "0b1",
        "0x",
        "1.5",
        "1e3",
        "1e",
        "1979-05-27",
        "1979-02-30",
        "07:32:00",
        "24:00:00",
        "inf",
        "-nan",
        "[1]",
        "{a = 1}",
        "\"\"\"x\"\"\"",
        "'''y'''",
        "x",
        "@",
        "",
        "\"  \"",
        "\" \u{3000} \"",
    ];
    if rng.chance(2) {
        return "9".repeat(4299 + rng.below(4));
    }
    rng.pick(forms).to_string()
}

fn gen_toml_doc(rng: &mut Rng) -> String {
    let mut doc = String::new();
    for _ in 0..rng.below(7) {
        match rng.below(10) {
            0 | 1 => doc.push_str(&format!("[{}]", gen_toml_key(rng))),
            2 => doc
                .push_str(["[[x]]", "[ ]", "[a", "[tools.pay] x", "[ tools . pay ]"][rng.below(5)]),
            3 => doc.push_str(
                ["# comment", "#\u{0}", "#\u{7f}", "#\ttab", "  # c", "#\r"][rng.below(6)],
            ),
            4 => {}
            _ => {
                let eq = ["=", " = ", "  =\t", " "][rng.below(4)];
                doc.push_str(&format!("{}{eq}{}", gen_toml_key(rng), gen_toml_value(rng)));
                if rng.chance(20) {
                    doc.push_str(" # trailing");
                }
            }
        }
        doc.push_str(["\n", "\n", "\n", "\r\n", "\r", ""][rng.below(6)]);
    }
    doc
}

fn toml_to_json(t: &toml::Table) -> Value {
    let mut o = json::Object::new();
    for (k, v) in t.iter() {
        let jv = match v {
            toml::Value::Str(s) => Value::str(s),
            toml::Value::Bool(b) => Value::Bool(*b),
            toml::Value::Int(d) => Value::Int(d.clone()),
            toml::Value::Table(t) => toml_to_json(t),
        };
        o.insert(k, jv);
    }
    Value::Object(o)
}

#[test]
fn toml_reader_matches_tomllib() {
    let Some(py) = python_or_skip() else { return };
    let mut rng = Rng(SEED ^ 6);
    let mut docs: Vec<String> = (0..5000).map(|_| gen_toml_doc(&mut rng)).collect();
    docs.push(SWITCHBOARD_RULES.to_string());
    docs.push(format!("x = {}", "1".repeat(4301)));
    docs.push(format!("[{}]", vec!["a"; 1001].join(".")));
    let stdin: String = docs.iter().map(|s| hex(s.as_bytes()) + "\n").collect();
    let code = r#"
import sys, tomllib, json
print('VERSION', '%d.%d.%d' % sys.version_info[:3])
for l in sys.stdin:
    s = bytes.fromhex(l.strip()).decode()
    try:
        v = tomllib.loads(s)
    except tomllib.TOMLDecodeError as e:
        print('INVALID', str(e).encode().hex())
        continue
    except Exception as e:
        print('RAISED', type(e).__name__)
        continue
    try:
        print('OK', json.dumps(v, default=repr).encode().hex())
    except RecursionError:
        print('DEEP')  # read fine, too deeply nested for json.dumps
"#;
    let mut want = py_lines(&py, code, &stdin);
    let version = want.remove(0);
    let version = version.strip_prefix("VERSION ").unwrap().to_string();
    // The error texts were taken from Python 3.14's tomllib. Another version may word some
    // of them differently; there only the verdict (valid, invalid) is compared, and the
    // count of differing texts is printed.
    let exact = version.starts_with("3.14.");
    // Python 3.15's tomllib reads TOML 1.1.0, which adds the `\xHH` and `\e` string escapes;
    // argv-gate reads TOML 1.0, like tomllib 3.11 to 3.14. On 3.15 a document this tomllib
    // reads may be one argv-gate calls invalid, the safe side (every script is denied).
    // Those are counted and printed; the other direction still fails the test.
    let toml_1_1 = version
        .split('.')
        .nth(1)
        .and_then(|m| m.parse::<u32>().ok())
        >= Some(15);
    let mut newer_reads: Vec<String> = Vec::new();
    let mut worded_differently = 0;
    let mut older_reads_deep_key: Option<String> = None;
    assert_eq!(want.len(), docs.len());
    let (mut ok, mut invalid, mut unsupported, mut unsupported_py_ok) = (0, 0, 0, 0);
    for (doc, w) in docs.iter().zip(&want) {
        // `DEEP` has no payload: read fine, but too deeply nested for json.dumps.
        let (tag, rest) = w.split_once(' ').unwrap_or((w.as_str(), ""));
        match toml::loads(doc) {
            Ok(t) => {
                ok += 1;
                assert_eq!(
                    tag,
                    "OK",
                    "argv-gate read what tomllib rejects: {doc:?} ({})",
                    String::from_utf8_lossy(&unhex(rest))
                );
                assert_eq!(
                    hex(json::dumps(&toml_to_json(&t)).as_bytes()),
                    rest,
                    "{doc:?}"
                );
            }
            Err(toml::Error::Invalid { .. }) if toml_1_1 && tag == "OK" => {
                newer_reads.push(doc.clone());
            }
            Err(toml::Error::Invalid { message }) => {
                invalid += 1;
                assert_eq!(
                    tag, "INVALID",
                    "argv-gate called valid TOML invalid: {doc:?} ({message})"
                );
                let theirs = String::from_utf8(unhex(rest)).unwrap();
                if exact {
                    assert_eq!(message, theirs, "{doc:?}");
                } else if message != theirs {
                    worded_differently += 1;
                }
            }
            Err(toml::Error::Unsupported { .. }) => {
                unsupported += 1;
                unsupported_py_ok += usize::from(tag == "OK");
            }
            // A key of more than 1000 parts: tomllib raises RecursionError from a 3.14
            // bugfix release on (3.14.7 does), and an earlier one reads it (3.14.4 does).
            // Decided by what this Python answered, not by its version number; argv-gate
            // refuses the key either way.
            Err(toml::Error::Recursion) => {
                assert!(
                    tag == "OK" || tag == "DEEP" || w == "RAISED RecursionError",
                    "{doc:?}: {w}"
                );
                if w != "RAISED RecursionError" {
                    older_reads_deep_key = Some(w.clone())
                }
            }
            Err(toml::Error::IntTooLong) => assert_eq!(w, "RAISED ValueError", "{doc:?}"),
        }
    }
    eprintln!(
        "toml (Python {version}): {} docs; {ok} read the same as tomllib, {invalid} invalid for both \
         ({}), {unsupported} outside the subset ({unsupported_py_ok} of those valid for tomllib)",
        docs.len(),
        if exact {
            "same message, compared exactly".to_string()
        } else {
            format!("{worded_differently} worded differently by this tomllib")
        }
    );
    if !newer_reads.is_empty() {
        let escapes = newer_reads
            .iter()
            .filter(|d| d.contains("\\x") || d.contains("\\e"))
            .count();
        eprintln!(
            "toml: {} docs invalid in TOML 1.0 (argv-gate denies) are read by this TOML 1.1 tomllib, \
             {escapes} of them with a \\x or \\e escape; first ones: {:?}",
            newer_reads.len(),
            &newer_reads[..newer_reads.len().min(3)]
        );
    }
    if let Some(w) = older_reads_deep_key {
        let shown = w.split_once(' ').map_or(w.as_str(), |(tag, _)| tag);
        eprintln!(
            "toml: the key of 1001 parts, refused by argv-gate, gives {shown} on Python {version}"
        );
    }
}
