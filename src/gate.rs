//! The decision for one tool call, in the same order and with the same words as
//! switchboard's `gate.evaluate`.
//!
//! ```text
//! kill switch on (state/STOP)        -> deny everything
//! Read / Glob / Grep / TodoWrite     -> allow
//! Agent / Task (delegate)            -> allow
//! Bash                               -> only `python3 tools/<name>.py <args>`, then rules/approvals.toml:
//!                                         allow   -> allow
//!                                         approve -> allow once if a person approved these exact args
//!                                         deny    -> deny
//! Write / Edit / network / anything else -> deny
//! ```

use crate::approvals::{Approvals, Raised, Status};
use crate::brace;
use crate::fsx;
use crate::json::{Object, Value};
use crate::pyfmt;
use crate::rules::{self, LoadError};
use crate::shlex;
use crate::utc::Clock;
use std::path::{Path, PathBuf};

pub const READ_ONLY: [&str; 4] = ["Read", "Glob", "Grep", "TodoWrite"];
pub const DELEGATE: [&str; 2] = ["Agent", "Task"];
pub const MAX_COMMAND: usize = 4096;
/// Outside quotes these chain, pipe, redirect, glob, brace-expand, expand `~` or start a comment.
pub const UNQUOTED: &str = ";&|<>()*?[]{}~#!^";
pub const IDENTITY_FLAGS: [&str; 2] = ["--by", "--from"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub allow: bool,
    pub reason: String,
    pub approval: String,
    /// The argv the gate read, when it got as far as splitting the command.
    pub argv: Option<Vec<String>>,
}

impl Decision {
    fn new(allow: bool, reason: impl Into<String>) -> Decision {
        Decision {
            allow,
            reason: reason.into(),
            approval: String::new(),
            argv: None,
        }
    }

    fn deny(reason: impl Into<String>) -> Decision {
        Decision::new(false, reason)
    }
}

/// Expand or smuggle even inside double quotes: `$`, backtick, backslash, control characters.
pub fn expands(c: char) -> bool {
    matches!(c, '`' | '$' | '\\' | '\u{0}'..='\u{1f}' | '\u{7f}')
}

/// The first character of `EXPANDS.search(raw)`.
pub fn first_expanding(raw: &str) -> Option<char> {
    raw.chars().find(|c| expands(*c))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Special {
    Char(char),
    Unbalanced,
}

/// `unquoted_special`: the first shell-special character outside quotes and its byte offset,
/// or `Unbalanced` for an open quote. With backslashes banned, quote state is unambiguous.
pub fn unquoted_special(command: &str) -> Option<(Special, usize)> {
    let mut quote: Option<char> = None;
    for (i, ch) in command.char_indices() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                }
            }
            None if ch == '\'' || ch == '"' => quote = Some(ch),
            None if UNQUOTED.contains(ch) => return Some((Special::Char(ch), i)),
            None => {}
        }
    }
    quote.map(|_| (Special::Unbalanced, command.len()))
}

/// `TOOL_SCRIPT = ^tools/([a-z][a-z0-9_]*)\.py$`, returning the name.
pub fn tool_script(arg: &str) -> Option<&str> {
    let name = arg.strip_prefix("tools/")?.strip_suffix(".py")?;
    let mut chars = name.chars();
    let first = chars.next()?;
    let ok = first.is_ascii_lowercase()
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    ok.then_some(name)
}

pub const RC_QUOTES_REASON: &str = "Two single-quoted strings back to back ('a''b') read as a'b in zsh with RC_QUOTES. Write them as one quoted string.";
pub const MAGIC_EQUAL_REASON: &str = "An '=' outside quotes right after another '=', or after a ':' that follows an earlier '=' in the same word, is not allowed: zsh with MAGIC_EQUAL_SUBST would expand it. Put that part in quotes.";

/// Readings that change in a zsh with one option on. Both were found by the shell
/// differential test and are written up in FINDINGS.md. Claude Code 2.1.346 turns both
/// options off in its Bash tool shell (after sourcing the snapshot it runs `setopt
/// NO_EXTENDED_GLOB NO_BARE_GLOB_QUAL NO_BRACE_CCL NO_MAGIC_EQUAL_SUBST NO_RC_QUOTES
/// NO_EQUALS`), so neither reaches a command there. The gate does not control the shell that
/// runs the command, so both are refused as defense in depth:
///
/// - `RC_QUOTES`: inside single quotes `''` is a literal quote, so `'a''b'` is `a'b`, not `ab`.
/// - `MAGIC_EQUAL_SUBST`: in a word with an unquoted `=`, a part right after that `=` or
///   after a later `:`, quoted or not, that starts with an unquoted `=` becomes a command
///   path (`a==ls` and `a=":"=ls` are `a=/bin/ls` and `a=:/bin/ls`). Empty quotes in between
///   do not stop it. The random differential found the unquoted cases; the quoted `:` came
///   from an exhaustive search over short words, which a test now runs.
///
/// Runs only on commands the scanner already accepted, so quote state is unambiguous.
pub fn option_dependent(command: &str) -> Option<&'static str> {
    let chars: Vec<char> = command.chars().collect();
    let mut quote: Option<char> = None;
    let mut seen_eq = false; // an unquoted '=' earlier in this word
    let mut after_sep = false; // the last thing that counts was that '=', or a ':' after it
    for (i, &ch) in chars.iter().enumerate() {
        match quote {
            Some(q) if ch == q => {
                if q == '\'' && chars.get(i + 1) == Some(&'\'') {
                    return Some(RC_QUOTES_REASON);
                }
                quote = None;
            }
            // A quoted ':' still separates for MAGIC_EQUAL_SUBST (a=":"=ls is a=:/bin/ls).
            Some(_) => after_sep = ch == ':' && seen_eq,
            None => match ch {
                '\'' | '"' => quote = Some(ch),
                ' ' => {
                    seen_eq = false;
                    after_sep = false;
                }
                '=' => {
                    if after_sep {
                        return Some(MAGIC_EQUAL_REASON);
                    }
                    seen_eq = true;
                    after_sep = true;
                }
                ':' => after_sep = seen_eq,
                _ => after_sep = false,
            },
        }
    }
    None
}

/// Who is calling, as `caller(payload)` names it, and whether that text is exactly Python's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    pub name: String,
    pub exact: bool,
}

/// Claude Code names the subagent in `agent_type`; the main session (the dispatcher) has none.
pub fn caller(payload: &Object) -> Caller {
    if let Some(v) = payload.get("agent_type").filter(|v| pyfmt::truthy(v)) {
        let (name, exact) = pyfmt::str(v);
        return Caller { name, exact };
    }
    let name = if payload.get("agent_id").is_some_and(pyfmt::truthy) {
        "unknown-subagent"
    } else {
        "dispatcher"
    };
    Caller {
        name: name.into(),
        exact: true,
    }
}

/// `switchboard.state_dir(root)`: `root/state`, created when missing.
pub fn state_dir(root: &Path) -> Result<PathBuf, Raised> {
    let state = root.join("state");
    fsx::mkdir_p(&state)?;
    Ok(state)
}

fn special_reason(special: char) -> String {
    format!(
        "{} outside quotes is not allowed: no chaining, pipes, redirects, globs or comments. \
         Put text in quotes or use plain words.",
        pyfmt::repr_str(&special.to_string()).0
    )
}

/// `gate.evaluate`. An `Err` is an exception the Python gate would have raised; the hook
/// answers "Gate error, denied: <name>" and writes no audit line for it.
pub fn evaluate(payload: &Object, root: &Path, clock: &Clock) -> Result<Decision, Raised> {
    let state = state_dir(root)?;
    if state.join("STOP").exists() {
        return Ok(Decision::deny(
            "Kill switch is on. Nothing runs until a person runs ./kill --off. Stop and report.",
        ));
    }

    let tool = match payload.get("tool_name") {
        None => String::new(),
        Some(v) => pyfmt::str(v).0,
    };
    let empty = Object::new();
    let tool_input = match payload.get("tool_input") {
        None => &empty,
        Some(v) if !pyfmt::truthy(v) => &empty,
        Some(Value::Object(o)) => o,
        Some(_) => return Ok(Decision::deny("Malformed tool input.")),
    };

    if READ_ONLY.contains(&tool.as_str()) {
        return Ok(Decision::new(true, "read-only"));
    }
    if DELEGATE.contains(&tool.as_str()) {
        return Ok(Decision::new(true, "delegation"));
    }
    if tool != "Bash" {
        return Ok(Decision::deny(format!(
            "{tool} is not available on this desk. Work through the scripts in tools/."
        )));
    }

    let command_value = tool_input.get("command");
    let raw = match command_value {
        None => String::new(),
        Some(v) => pyfmt::str(v).0,
    };
    let command = raw.trim_matches(' ');
    if command.chars().count() > MAX_COMMAND {
        return Ok(Decision::deny(format!(
            "Command longer than {MAX_COMMAND} characters. Put long text in fewer words."
        )));
    }
    // On the raw text: a trailing \r or \n is still something the shell would see.
    if let Some(ch) = first_expanding(&raw) {
        if ch == '$' {
            return Ok(Decision::deny(
                "No $ in commands, the shell would expand it. Write amounts as USD 240.",
            ));
        }
        return Ok(Decision::deny(format!(
            "{} is not allowed in a command: no substitution, escapes, control characters or second lines.",
            pyfmt::repr_str(&ch.to_string()).0
        )));
    }
    match unquoted_special(command) {
        Some((Special::Unbalanced, _)) => {
            return Ok(Decision::deny(
                "Could not parse that command (unbalanced quotes).",
            ));
        }
        Some((Special::Char(ch), at)) => {
            let reason = if ch == '{' {
                brace::hint(command, at).unwrap_or_else(|| special_reason(ch))
            } else {
                special_reason(ch)
            };
            return Ok(Decision::deny(reason));
        }
        None => {}
    }
    let Ok(argv) = shlex::split(command) else {
        return Ok(Decision::deny(
            "Could not parse that command (unbalanced quotes).",
        ));
    };
    let with_argv = |d: Decision| Decision {
        argv: Some(argv.clone()),
        ..d
    };
    // A command that is not a JSON string never reaches here as "python3 ...": str() of a
    // number, null or boolean is one word, and a list or object starts with '[' or '{'.
    if argv.len() < 2 || argv[0] != "python3" || !matches!(command_value, Some(Value::Str(_))) {
        return Ok(with_argv(Decision::deny(
            "Only `python3 tools/<name>.py ...` runs here.",
        )));
    }
    if argv.iter().any(|a| a.starts_with('=')) {
        return Ok(with_argv(Decision::deny(
            "An argument may not start with '=' (zsh would expand it).",
        )));
    }
    let Some(name) = tool_script(&argv[1]).filter(|_| root.join(&argv[1]).is_file()) else {
        return Ok(with_argv(Decision::deny(
            "Only the scripts in tools/ run here.",
        )));
    };
    let name = name.to_string();
    let args = &argv[2..];

    let who = caller(payload);
    if name == "handoff" {
        // Elsewhere --from can be a date.
        for flag in IDENTITY_FLAGS {
            let prefix = format!("{flag}=");
            for (i, arg) in args.iter().enumerate() {
                let claimed = if arg == flag && i + 1 < args.len() {
                    Some(args[i + 1].as_str())
                } else {
                    arg.strip_prefix(prefix.as_str())
                };
                // An inexact rendering of the caller never confirms a claim.
                if let Some(claimed) = claimed.filter(|c| !who.exact || *c != who.name) {
                    return Ok(with_argv(Decision::deny(format!(
                        "You are {}. {flag} {claimed} is someone else.",
                        who.name
                    ))));
                }
            }
        }
    }

    let rules = match rules::load(&root.join("rules").join("approvals.toml")) {
        Ok(r) => r,
        Err(LoadError::Rules(msg)) => {
            return Ok(with_argv(Decision::deny(format!(
                "Rules file problem, everything is denied until it is fixed: {msg}"
            ))));
        }
        Err(LoadError::Raised(exc)) => return Err(Raised(exc)),
    };
    let rule = rules::decide(&rules, &name);

    // A command that a zsh option would read differently stops here, after the rules lookup
    // and only for allow and approve scripts, but before the approval lookup: it never spends
    // a granted approval or opens a pending one. For an approve script it therefore replaces
    // whatever that lookup would answer (an allow for a granted approval, "Approval
    // required", "already ran once", "approved for different arguments", or a Gate error from
    // the approvals directory), and its audit line has no approval field (FINDINGS.md).
    if let Some(reason) = option_dependent(command).filter(|_| rule.policy != "deny") {
        return Ok(with_argv(Decision::deny(reason)));
    }
    if rule.policy == "allow" {
        return Ok(with_argv(Decision::new(
            true,
            format!("tools/{name}.py is allowed"),
        )));
    }
    if rule.policy == "deny" {
        let why = if rule.reason.is_empty() {
            "by rule"
        } else {
            &rule.reason
        };
        return Ok(with_argv(Decision::deny(format!(
            "tools/{name}.py is denied: {why}"
        ))));
    }

    let outcome = Approvals::open(&state)?.check(&name, args, &rule.reason, &who.name, clock)?;
    let aid = outcome.approval_id;
    let (allow, reason) = match outcome.status {
        Status::Consumed => (
            true,
            format!("approved by a person ({aid}), used now and gone"),
        ),
        Status::AlreadyUsed => (
            false,
            format!("{aid} already ran once. The same action does not run twice. Do not retry."),
        ),
        Status::Mismatch => (
            false,
            format!("{aid} was approved for different arguments. Do not retry. Report it."),
        ),
        Status::Unreadable => (
            false,
            format!(
                "The approval record for {aid} holds JSON argv-gate does not read (a lone surrogate \
                 escape, or nesting deeper than 512). Do not retry. Report it."
            ),
        ),
        Status::Requested | Status::StillPending => (
            false,
            format!(
                "Approval required: {aid} ({}). Do not retry. Record it with \
                 `python3 tools/handoff.py wait <handoff> --approval {aid} --by <you>` and report back. \
                 A person approves with ./approve {aid}.",
                rule.reason
            ),
        ),
    };
    Ok(with_argv(Decision {
        allow,
        reason,
        approval: aid,
        argv: None,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scanner_matches_the_python_sets() {
        assert_eq!(first_expanding("a\tb$"), Some('\t'));
        assert_eq!(first_expanding("plain 'text'"), None);
        assert_eq!(
            unquoted_special("a '; b' \"{x}\" c;"),
            Some((Special::Char(';'), 15))
        );
        assert_eq!(unquoted_special("a 'open"), Some((Special::Unbalanced, 7)));
        assert_eq!(unquoted_special("a \"it's\" b"), None);
    }

    #[test]
    fn option_dependent_readings() {
        let rc = Some(RC_QUOTES_REASON);
        let eq = Some(MAGIC_EQUAL_REASON);
        for (cmd, want) in [
            ("p 'a''b'", rc),
            ("p ''''", rc),
            ("p x'''y'", rc),
            ("p '' ''", None),
            ("p x''y", None),
            (r#"p 'a'"'"'b'"#, None),
            (r#"p "a""b""#, None),
            (r#"p "''""#, None),
            ("p a==ls", eq),
            ("p --by==ls", eq),
            ("p a=:=ls", eq),
            ("p a=x:=ls", eq),
            ("p a:==ls", eq),
            (r#"p a=""=ls"#, eq),
            ("p a=''=ls", eq),
            (r#"p "a"==ls"#, eq),
            (r#"p a=="ls""#, eq),
            ("p a=b==ls", eq),
            (r#"p a="x"==ls"#, eq),
            ("p a=b:x==ls", eq),
            // A quoted ':' separates too (found by the exhaustive short-word search).
            (r#"p a=":"=ls"#, eq),
            ("p a=':'=ls", eq),
            (r#"p a="x:"=ls"#, eq),
            (r#"p a=ls":"=ls"#, eq),
            (r#"p a=":"""=ls"#, eq),
            // What "put that part in quotes" leads to: the '=' quoted, read as written.
            (r#"p a=":=ls""#, None),
            ("p a=':=ls'", None),
            ("p a=:'=ls'", None),
            (r#"p "a=:=ls""#, None),
            ("p a=x=ls", None),
            ("p a=:x=ls", None),
            (r#"p "a="=ls"#, None),
            (r#"p a"="=ls"#, None),
            ("p a='='ls", None),
            (r#"p a="=ls""#, None),
            ("p a=b:c=d", None),
            ("p --time=12:00", None),
            ("p a= =b", None),
        ] {
            assert_eq!(option_dependent(cmd), want, "{cmd}");
        }
    }

    #[test]
    fn tool_script_is_the_python_regex() {
        assert_eq!(tool_script("tools/pay.py"), Some("pay"));
        assert_eq!(tool_script("tools/a_1.py"), Some("a_1"));
        for bad in [
            "tools/Pay.py",
            "tools/1a.py",
            "tools/.py",
            "tools/a-b.py",
            "tools/../x.py",
            "./tools/a.py",
            "tools/a.pyc",
            "tools/é.py",
        ] {
            assert_eq!(tool_script(bad), None, "{bad}");
        }
    }
}
