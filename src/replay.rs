//! `argv-gate replay state/gate.jsonl`: send logged commands back through the shell oracle.
//!
//! - Allowed lines: does the shell build the argv the gate logged? A difference means the
//!   scanner let something through that the shell reads another way.
//! - Refused lines whose only problem is `{ } * ? [ ] ~` outside quotes, or an argument
//!   starting with `=`: does the shell build the same argv the gate read? If it does, the
//!   refusal was stricter than it needed to be.
//! - Refused lines that only a zsh option reads differently (`'a''b'`, `a==ls`): does zsh
//!   with that option build a different argv? If it does not, the refusal was not needed.
//! - Everything else (chaining, substitution, control characters, ...) is counted as not
//!   replayable and never runs.
//!
//! Nothing in the log is trusted: the `allow` field only sorts lines, and every command is
//! checked again by the oracle before it can reach a shell.

use crate::gate;
use crate::json::{self, Value};
use crate::oracle::{self, Safety, Shell};
use crate::shlex;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

#[derive(Default, Debug)]
pub struct Report {
    pub lines: usize,
    pub unreadable: usize,
    pub bash_lines: usize,
    pub allowed_replayed: usize,
    pub allowed_differs: Vec<String>,
    pub refused_replayed: usize,
    pub refused_needed: usize,
    pub refused_stricter: Vec<String>,
    pub option_replayed: usize,
    pub option_needed: usize,
    pub option_not_needed: Vec<String>,
    pub not_replayable: usize,
    pub not_parsing: usize,
    pub shells: Vec<&'static str>,
}

impl Report {
    pub fn render(&self, path: &str) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "replay {path}  (shells: {})", self.shells.join(", "));
        let _ = writeln!(
            s,
            "  {} lines, {} Bash commands, {} unreadable",
            self.lines, self.bash_lines, self.unreadable
        );
        let _ = writeln!(
            s,
            "  allowed, replayed: {}   shell argv differs from the gate's: {}",
            self.allowed_replayed,
            self.allowed_differs.len()
        );
        for d in &self.allowed_differs {
            let _ = writeln!(s, "    {d}");
        }
        let _ = writeln!(
            s,
            "  refused for {{ }} * ? [ ] ~ or a leading =, replayed: {}   the shell reads it differently: {}   stricter than needed: {}",
            self.refused_replayed,
            self.refused_needed,
            self.refused_stricter.len()
        );
        for d in &self.refused_stricter {
            let _ = writeln!(s, "    {d}");
        }
        let _ = writeln!(
            s,
            "  refused for a zsh option reading, replayed with that option: {}   it reads differently: {}   it does not: {}",
            self.option_replayed,
            self.option_needed,
            self.option_not_needed.len()
        );
        for d in &self.option_not_needed {
            let _ = writeln!(s, "    {d}");
        }
        let _ = writeln!(
            s,
            "  not replayable (never executed): {}",
            self.not_replayable
        );
        let _ = writeln!(
            s,
            "  refused for policy, approvals or the script name, not replayed: {}",
            self.not_parsing
        );
        s
    }
}

fn logged_argv(line: &json::Object) -> Option<Vec<String>> {
    match line.get("argv")? {
        Value::Array(items) => items
            .iter()
            .map(|v| v.as_str().map(str::to_string))
            .collect(),
        _ => None,
    }
}

/// Replay every line of `text` through the given shells.
pub fn replay(text: &str, shells: &[(Shell, PathBuf)]) -> Report {
    let mut r = Report {
        shells: shells.iter().map(|(s, _)| s.name()).collect(),
        ..Report::default()
    };
    for (n, raw_line) in text.lines().enumerate() {
        let lineno = n + 1;
        if raw_line.trim().is_empty() {
            continue;
        }
        r.lines += 1;
        let Ok(Value::Object(line)) = json::parse(raw_line) else {
            r.unreadable += 1;
            continue;
        };
        if line.get("tool").and_then(Value::as_str) != Some("Bash") {
            continue;
        }
        r.bash_lines += 1;
        let Some(command) = line.get("command").and_then(Value::as_str) else {
            r.not_replayable += 1;
            continue;
        };
        let allowed = matches!(line.get("allow"), Some(Value::Bool(true)));
        if allowed {
            if oracle::check(command, Safety::Allowed).is_err() {
                r.not_replayable += 1;
                continue;
            }
            let Some(gate_argv) =
                logged_argv(&line).or_else(|| shlex::split(command.trim_matches(' ')).ok())
            else {
                r.not_replayable += 1;
                continue;
            };
            if gate_argv.is_empty() {
                r.not_replayable += 1;
                continue;
            }
            r.allowed_replayed += 1;
            for (shell, path) in shells {
                let Ok(outcome) = oracle::run(path, command, Safety::Allowed) else {
                    continue;
                };
                if !oracle::agrees(&gate_argv[1..], &outcome) {
                    r.allowed_differs.push(format!(
                        "line {lineno} ({}): {command:?}  gate {:?}  shell {}",
                        shell.name(),
                        &gate_argv[1..],
                        oracle::show_outcome(&outcome)
                    ));
                }
            }
            continue;
        }
        let trimmed = command.trim_matches(' ');
        match refusal(command) {
            Refusal::OptionReading(reason) => {
                replay_option(&mut r, lineno, command, reason, shells);
                continue;
            }
            Refusal::Policy => {
                r.not_parsing += 1;
                continue;
            }
            Refusal::NotReplayable => {
                r.not_replayable += 1;
                continue;
            }
            Refusal::Replayable => {}
        }
        let Ok(gate_argv) = shlex::split(trimmed) else {
            r.not_replayable += 1;
            continue;
        };
        r.refused_replayed += 1;
        let mut same_in: Vec<&str> = Vec::new();
        for (shell, path) in shells {
            let Some(outcome) = refused_reading(command, path) else {
                continue;
            };
            if oracle::agrees(&gate_argv[1..], &outcome) {
                same_in.push(shell.name());
            }
        }
        if same_in.is_empty() {
            r.refused_needed += 1;
        } else {
            r.refused_stricter.push(format!(
                "line {lineno} ({}): {command:?} reads as {:?}",
                same_in.join(", "),
                &gate_argv[1..]
            ));
        }
    }
    r
}

/// Why a logged command was refused, as far as replay is concerned.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Only `{ } * ? [ ] ~` outside quotes, or an argument starting with `=`: may be replayed.
    Replayable,
    /// A reading that only a zsh option changes; replayed in zsh with that option.
    OptionReading(&'static str),
    /// Anything else the scanner refuses. Never sent to a shell.
    NotReplayable,
    /// The command reads fine; it was refused for policy, approvals or the script name.
    Policy,
}

/// Sort a refused command, by the scanner's rules today (the logged reason is not trusted).
pub fn refusal(command: &str) -> Refusal {
    let trimmed = command.trim_matches(' ');
    let scanner_refused = gate::first_expanding(command).is_some()
        || gate::unquoted_special(trimmed).is_some()
        || trimmed.chars().count() > gate::MAX_COMMAND;
    if scanner_refused {
        return if oracle::scanner_refusal_is_replayable(command) {
            Refusal::Replayable
        } else {
            Refusal::NotReplayable
        };
    }
    if let Some(reason) = gate::option_dependent(trimmed) {
        return Refusal::OptionReading(reason);
    }
    match shlex::split(trimmed) {
        Ok(argv) if argv.iter().any(|a| a.starts_with('=')) => {
            if oracle::check(command, Safety::Replayable).is_ok() {
                Refusal::Replayable
            } else {
                Refusal::NotReplayable
            }
        }
        _ => Refusal::Policy,
    }
}

/// What `shell` passes for a refused command, through the same checks replay applies:
/// `None` unless [`refusal`] says the command may be replayed (or the shell did not run).
pub fn refused_reading(command: &str, shell: &Path) -> Option<oracle::Outcome> {
    if refusal(command) != Refusal::Replayable {
        return None;
    }
    oracle::run(shell, command, Safety::Replayable).ok()
}

/// A refusal for a zsh option reading: replay it in zsh with that option set.
fn replay_option(
    r: &mut Report,
    lineno: usize,
    command: &str,
    reason: &str,
    shells: &[(Shell, PathBuf)],
) {
    let option = if reason == gate::RC_QUOTES_REASON {
        "RC_QUOTES"
    } else {
        "MAGIC_EQUAL_SUBST"
    };
    let zsh = shells.iter().find(|(s, _)| *s == Shell::Zsh);
    let (Some((_, path)), Ok(gate_argv)) = (zsh, shlex::split(command.trim_matches(' '))) else {
        r.not_replayable += 1;
        return;
    };
    let Ok(outcome) = oracle::run_with_options(path, &["-o", option], command, Safety::Allowed)
    else {
        r.not_replayable += 1;
        return;
    };
    r.option_replayed += 1;
    if oracle::agrees(&gate_argv[1..], &outcome) {
        r.option_not_needed.push(format!(
            "line {lineno} (zsh -o {option}): {command:?} reads as {:?}",
            &gate_argv[1..]
        ));
    } else {
        r.option_needed += 1;
    }
}

/// The shells found on this machine.
pub fn available_shells() -> Vec<(Shell, PathBuf)> {
    [Shell::Bash, Shell::Zsh]
        .into_iter()
        .filter_map(|s| s.find().map(|p| (s, p)))
        .collect()
}

/// The `replay` subcommand. Exit 1 when an allowed line differs, 2 on usage or I/O errors.
pub fn main_replay(path: &Path) -> i32 {
    let text = match std::fs::read(path) {
        Ok(b) => match String::from_utf8(b) {
            Ok(t) => t,
            Err(_) => {
                eprintln!("argv-gate replay: {} is not UTF-8", path.display());
                return 2;
            }
        },
        Err(e) => {
            eprintln!("argv-gate replay: cannot read {}: {e}", path.display());
            return 2;
        }
    };
    let shells = available_shells();
    if shells.is_empty() {
        eprintln!("argv-gate replay: neither bash nor zsh found in /bin or /usr/bin");
        return 2;
    }
    let report = replay(&text, &shells);
    print!("{}", report.render(&path.display().to_string()));
    if report.allowed_differs.is_empty() {
        0
    } else {
        1
    }
}
