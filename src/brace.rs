//! The refusal message for an unquoted brace, with both readings spelled out.
//!
//! `python3 tools/pay.py INV-104{1,2}` is one argument to the gate and two to the shell.
//! The command is still refused; this only computes what the shell would have passed, so
//! the message can say it. The expansion is computed for a narrow set of forms that bash
//! 3.2, bash 5 and zsh expand the same way (one group, a comma list or an `a..b` range with
//! no step and no zero padding). Anything else gets the generic message.
//!
//! Replay uses the same group forms, any number of them in a word ([`expand_word`]), to
//! decide which refused brace commands may go to a shell at all.

use crate::gate::{UNQUOTED, unquoted_special};

const MAX_VALUES: usize = 1000;

fn is_special(c: char) -> bool {
    UNQUOTED.contains(c)
}

fn plain_int(s: &str) -> Option<i64> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    let valid = !digits.is_empty()
        && digits.len() <= 6
        && digits.chars().all(|c| c.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'))
        && s != "-0";
    valid.then(|| s.parse().ok()).flatten()
}

fn sequence(body: &str) -> Option<Vec<String>> {
    let (a, b) = body.split_once("..")?;
    if let (Some(x), Some(y)) = (plain_int(a), plain_int(b)) {
        if x.abs_diff(y) as usize >= MAX_VALUES {
            return None;
        }
        let range: Vec<i64> = if x <= y {
            (x..=y).collect()
        } else {
            (y..=x).rev().collect()
        };
        return Some(range.iter().map(i64::to_string).collect());
    }
    let (mut ca, mut cb) = (a.chars(), b.chars());
    let (x, y) = (ca.next()?, cb.next()?);
    let same_case = (x.is_ascii_lowercase() && y.is_ascii_lowercase())
        || (x.is_ascii_uppercase() && y.is_ascii_uppercase());
    if ca.next().is_some() || cb.next().is_some() || !same_case {
        return None;
    }
    let range: Vec<u8> = if x <= y {
        (x as u8..=y as u8).collect()
    } else {
        (y as u8..=x as u8).rev().collect()
    };
    Some(range.iter().map(|b| (*b as char).to_string()).collect())
}

/// One brace body as bash and zsh expand it, for the two forms this module computes exactly:
/// a comma list with no nested group (`{1,2}`, `{a,,b}`), or an `a..b` range with no step of
/// plain integers (no leading zero, at most six digits) or of single letters of one case.
/// Between 2 and 1,000 values. `None` for anything else.
fn group(body: &str) -> Option<Vec<String>> {
    if body.contains(is_special) {
        return None;
    }
    let items: Vec<String> = if body.contains(',') {
        body.split(',').map(str::to_string).collect()
    } else {
        sequence(body)?
    };
    (2..=MAX_VALUES).contains(&items.len()).then_some(items)
}

/// Every argument a shell builds from one word of a command by brace expansion, or why
/// argv-gate will not say. Only words whose every brace group is a form [`group`] expands
/// exactly qualify: no quotes, no other special character, no nested or unclosed group, no
/// stray `}`, no value that is empty or starts with `=`, and at most `cap` values in all.
/// Replay uses this to decide which refused brace commands may reach a shell.
pub fn expand_word(word: &str, cap: usize) -> Result<Vec<String>, &'static str> {
    const NOT_EXACT: &str = "a brace word argv-gate does not expand exactly";
    if word.contains(['\'', '"']) {
        return Err("quotes in a word with a brace group");
    }
    let mut values = vec![String::new()];
    let mut rest = word;
    while let Some(at) = rest.find(['{', '}']) {
        let (literal, tail) = rest.split_at(at);
        if literal.contains(is_special) || tail.starts_with('}') {
            return Err(NOT_EXACT);
        }
        let close = tail.find('}').ok_or(NOT_EXACT)?;
        let items = group(&tail[1..close]).ok_or(NOT_EXACT)?;
        if values.len().saturating_mul(items.len()) > cap {
            return Err("brace expansion too large");
        }
        values = values
            .iter()
            .flat_map(|v| items.iter().map(move |i| format!("{v}{literal}{i}")))
            .collect();
        rest = &tail[close + 1..];
    }
    if rest.contains(is_special) {
        return Err(NOT_EXACT);
    }
    for v in &mut values {
        v.push_str(rest);
    }
    if values.iter().any(|v| v.is_empty() || v.starts_with('=')) {
        return Err(NOT_EXACT);
    }
    Ok(values)
}

fn listed(values: &[String]) -> String {
    match values.len() {
        0 | 1 => values.join(""),
        2..=4 => {
            let (last, head) = values.split_last().expect("at least two");
            format!("{} and {last}", head.join(", "))
        }
        n => format!(
            "{n} arguments ({}, {}, ..., {})",
            values[0],
            values[1],
            values[n - 1]
        ),
    }
}

/// The full reason for a command whose first unquoted special is the `{` at byte `at`,
/// or `None` when the expansion is not one this module computes.
pub fn hint(command: &str, at: usize) -> Option<String> {
    let (values, word) = readings(command, at)?;
    Some(format!(
        "'{{' outside quotes is not allowed: the shell would pass {}; the gate read one argument, \
         {word}; run one command per value if that is what you meant.",
        listed(&values)
    ))
}

/// Both readings of the brace word: the arguments the shell would pass in its place, and
/// the single word the gate read. `None` when the expansion is not one this module computes.
pub fn readings(command: &str, at: usize) -> Option<(Vec<String>, &str)> {
    let bytes = command.as_bytes();
    if bytes.get(at) != Some(&b'{') {
        return None;
    }
    // The word around the brace, which must carry no quotes.
    let start = command[..at].rfind(' ').map_or(0, |i| i + 1);
    let end = command[at..].find(' ').map_or(command.len(), |i| at + i);
    let word = &command[start..end];
    if word.contains(['\'', '"']) {
        return None;
    }
    // The brace group must be the only problem in the whole command.
    if unquoted_special(&command[end..]).is_some() {
        return None;
    }
    let open = at - start;
    let close = word[open..].find('}')? + open;
    let (prefix, body, suffix) = (&word[..open], &word[open + 1..close], &word[close + 1..]);
    if prefix.contains(is_special) || suffix.contains(is_special) {
        return None;
    }
    let items = group(body)?;
    let values: Vec<String> = items
        .iter()
        .map(|i| format!("{prefix}{i}{suffix}"))
        .collect();
    // An empty value, or one starting with `=` (zsh looks `=name` up as a command).
    if values.iter().any(|v| v.is_empty() || v.starts_with('=')) {
        return None;
    }
    Some((values, word))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(cmd: &str) -> Option<String> {
        hint(cmd, cmd.find('{')?)
    }

    #[test]
    fn names_both_readings() {
        assert_eq!(
            h("python3 tools/pay.py INV-104{1,2} --amount 1840.00").unwrap(),
            "'{' outside quotes is not allowed: the shell would pass INV-1041 and INV-1042; \
             the gate read one argument, INV-104{1,2}; run one command per value if that is what you meant."
        );
        assert!(
            h("python3 tools/x.py f{a..c}")
                .unwrap()
                .contains("fa, fb and fc;")
        );
        assert!(
            h("python3 tools/x.py {3..1}")
                .unwrap()
                .contains("pass 3, 2 and 1;")
        );
        assert!(
            h("python3 tools/x.py n{1..20}")
                .unwrap()
                .contains("20 arguments (n1, n2, ..., n20)")
        );
        assert!(
            h("python3 tools/x.py {-1..1}")
                .unwrap()
                .contains("-1, 0 and 1;")
        );
    }

    #[test]
    fn falls_back_when_unsure() {
        for cmd in [
            "python3 tools/x.py {}",
            "python3 tools/x.py {a}",
            "python3 tools/x.py {01..03}",
            "python3 tools/x.py {1..9..2}",
            "python3 tools/x.py {a..Z}",
            "python3 tools/x.py {1,2}{3,4}",
            "python3 tools/x.py {1,{2,3}}",
            "python3 tools/x.py \"x\"{1,2}",
            "python3 tools/x.py {1,2} ; ls",
            "python3 tools/x.py {1,2}*",
            "python3 tools/x.py {,}",
            "python3 tools/x.py {1..100000}",
            "python3 tools/x.py {a,=b}",
            "python3 tools/x.py {=,a}x",
        ] {
            assert_eq!(h(cmd), None, "{cmd}");
        }
    }
}
