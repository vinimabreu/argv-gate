//! The command generator shared by the shell differential and the parity test.

use super::Rng;

const PREFIXES: &[(&str, u64)] = &[
    ("python3 tools/ledger.py", 55),
    ("python3 tools/vendors.py", 10),
    ("python3 tools/schedule.py", 5),
    ("\"python3\" tools/ledger.py", 5),
    ("'python3' tools/vendors.py", 5),
    ("py\"thon\"3 tools/ledger.py", 5),
    ("python3 'tools/ledger.py'", 5),
    ("python3 tools/\"ledger\".py", 5),
    ("  python3   tools/ledger.py", 5),
];

const SAFE: &[char] = &[
    'a', 'b', 'z', 'Q', '0', '7', '-', '_', '.', '/', ':', '@', '%', '+', ',', '=',
];
const SPECIAL: &[char] = &[
    '{', '}', '~', '*', '?', '[', ']', '#', '!', '^', ';', '&', '|', '<', '>', '(', ')', '$', '\\',
    '`', '\t',
];
const UNICODE: &[&str] = &[
    "é",
    "ç",
    "中文",
    "\u{1f642}",
    "\u{a0}",
    "\u{2028}",
    "\u{feff}",
    "\u{85}",
    "Ŝ",
    "Ą",
    "ł",
    "€",
    "\u{3000}",
    "\u{200b}",
    "e\u{301}",
    "\u{ad}",
    "ẞ",
    "Ω",
    "\u{83}",
    "\u{9c}",
];
const QUOTED_INSIDE: &[&str] = &[
    "a", "b c", " ", "{a,b}", "{1..3}", "~", "~/x", "*", "?", "[a]", "#", "!", "^", ";", "&", "|",
    ">", "(x)", "=", "==", "=x", "a=~", "'", "\"", "$", "\\", "it's", "%s", "\u{a0}", "中", "-n",
    "-e",
];

fn weighted<'a>(rng: &mut Rng, items: &'a [(&'a str, u64)]) -> &'a str {
    let total: u64 = items.iter().map(|(_, w)| w).sum();
    let mut r = rng.next() % total;
    for (s, w) in items {
        if r < *w {
            return s;
        }
        r -= w;
    }
    items[0].0
}

fn piece(rng: &mut Rng) -> String {
    match rng.below(20) {
        0..=5 => {
            let n = 1 + rng.below(5);
            let mut s: String = (0..n).map(|_| *rng.pick(SAFE)).collect();
            if rng.chance(8) {
                s.insert(rng.below(s.len() + 1), *rng.pick(SPECIAL));
            }
            s
        }
        6..=9 => {
            let inner: String = (0..rng.below(4))
                .map(|_| rng.pick(QUOTED_INSIDE).replace('\'', "\""))
                .collect();
            format!("'{inner}'")
        }
        10..=13 => {
            let inner: String = (0..rng.below(4))
                .map(|_| rng.pick(QUOTED_INSIDE).replace('"', "'"))
                .collect();
            format!("\"{inner}\"")
        }
        14 => ["''", "\"\""][rng.below(2)].to_string(),
        15 | 16 => rng.pick(UNICODE).to_string(),
        17 => ["=x", "--k=v", "a==b", "--by=x", "k=", "x=y=z"][rng.below(6)].to_string(),
        18 => {
            ["'{a,b}'", "\"{1..3}\"", "'~'", "\"~/x\"", "\"a=~\"", "'*'"][rng.below(6)].to_string()
        }
        _ => "-".to_string(),
    }
}

/// One `python3 tools/<script>.py ...` command, weighted toward the characters that matter.
pub fn generate(rng: &mut Rng) -> String {
    let mut cmd = weighted(rng, PREFIXES).to_string();
    for _ in 0..rng.below(7) {
        cmd.push_str(&" ".repeat(1 + rng.below(3) * rng.below(2)));
        let pieces = 1 + rng.below(4);
        for _ in 0..pieces {
            cmd.push_str(&piece(rng));
        }
    }
    if rng.chance(10) {
        cmd.push(' ');
    }
    cmd
}
