//! `argv-gate replay`: logs written by the real gate go back through bash and zsh.
//!
//! The brace message is checked here too: for every brace word the message spells out, the
//! arguments it names must be the ones bash and zsh pass.

mod common;

use argv_gate::brace;
use argv_gate::gate::unquoted_special;
use argv_gate::json::{self, Value};
use argv_gate::oracle::{self, Outcome, Shell};
use argv_gate::replay::{self, Report};
use argv_gate::shlex;
use common::*;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn shells_or_skip() -> Option<Vec<(Shell, PathBuf)>> {
    let shells = replay::available_shells();
    if shells.len() == 2 {
        Some(shells)
    } else {
        skip("bash and zsh in /bin or /usr/bin");
        None
    }
}

/// A desk whose audit log holds exactly these commands, written by the gate binary.
fn logged(commands: &[&str]) -> Desk {
    let d = Desk::new();
    for c in commands {
        run_hook_binary(&d.root, json::dumps(&bash(c)).as_bytes());
    }
    assert_eq!(d.audit_lines().len(), commands.len());
    d
}

fn replay_desk(d: &Desk, shells: &[(Shell, PathBuf)]) -> Report {
    let text = fs::read_to_string(d.root.join("state/gate.jsonl")).unwrap();
    replay::replay(&text, shells)
}

#[test]
fn allowed_lines_replay_clean() {
    let Some(shells) = shells_or_skip() else {
        return;
    };
    let d = logged(&[
        "python3 tools/ledger.py list",
        "python3 tools/ledger.py list --due-by 2026-11-30",
        "python3 tools/handoff.py open --from dispatcher --to ledger-clerk --task \"Why 4 servers? [3 in contract] {line 6} ~USD 240 #INV-1042 a; b & c | d > e (f)!\"",
        "\"python3\" tools/vendors.py terms 'it'\"'\"'s' é",
    ]);
    let r = replay_desk(&d, &shells);
    assert_eq!((r.lines, r.bash_lines, r.allowed_replayed), (4, 4, 4));
    assert!(r.allowed_differs.is_empty(), "{:?}", r.allowed_differs);
}

#[test]
fn refusals_are_sorted_into_needed_stricter_and_not_replayable() {
    let Some(shells) = shells_or_skip() else {
        return;
    };
    let d = logged(&[
        // The shell reads these differently: the refusal was needed.
        "python3 tools/pay.py INV-104{1,2} --amount 1840.00",
        "python3 tools/vendors.py terms ~",
        "python3 tools/vendors.py =ls",
        // Same argv in bash (no match, so the glob stays literal).
        // `=ls` above is also one of these in bash; zsh makes it /bin/ls.
        "python3 tools/vendors.py terms [a]x",
        // Never sent to a shell. `{}` is not a brace group argv-gate expands exactly.
        "python3 tools/vendors.py {}",
        "python3 tools/ledger.py list; zz_not_a_command",
        "python3 tools/ledger.py $(zz_not_a_command)",
        "python3 tools/ledger.py list | zz_not_a_command",
        // Refused for policy or the script name: nothing to replay.
        "python3 tools/missing.py",
        "python3 tools/pay.py INV-1041 --amount 1840.00",
        // Refused for a zsh option reading: confirmed in zsh with that option.
        "python3 tools/ledger.py 'a''b'",
        "python3 tools/ledger.py a==ls",
    ]);
    let r = replay_desk(&d, &shells);
    eprint!("{}", r.render("fixture"));
    assert_eq!(r.allowed_replayed, 0);
    assert_eq!(r.refused_replayed, 4);
    // `=ls` is a command path in zsh but a plain word in bash, so bash shows it as stricter.
    assert_eq!(r.refused_needed, 2);
    assert_eq!(r.refused_stricter.len(), 2, "{:?}", r.refused_stricter);
    assert!(
        r.refused_stricter.iter().all(|s| s.contains("bash")),
        "{:?}",
        r.refused_stricter
    );
    assert_eq!(r.not_replayable, 4);
    assert_eq!(r.not_parsing, 2);
    assert_eq!(
        (r.option_replayed, r.option_needed),
        (2, 2),
        "{:?}",
        r.option_not_needed
    );
}

#[test]
fn tampered_allowed_lines_are_checked_again_and_never_trusted() {
    let Some(shells) = shells_or_skip() else {
        return;
    };
    let line = |command: &str, argv: Option<Vec<&str>>| {
        let mut o = json::Object::new();
        o.insert("at", Value::Str("2026-12-12T12:00:00Z".into()));
        o.insert("tool", Value::Str("Bash".into()));
        o.insert("command", Value::Str(command.into()));
        o.insert("agent", Value::Str("dispatcher".into()));
        o.insert("allow", Value::Bool(true));
        o.insert("reason", Value::Str("tools/ledger.py is allowed".into()));
        o.insert("agent_id", Value::Null);
        if let Some(a) = argv {
            o.insert(
                "argv",
                Value::Array(a.into_iter().map(|s| Value::Str(s.into())).collect()),
            );
        }
        json::dumps(&Value::Object(o))
    };
    let text = [
        // Marked allowed, but the oracle refuses them before any shell sees them.
        line("python3 tools/ledger.py list; zz_not_a_command", None),
        line("python3 tools/ledger.py `zz_not_a_command`", None),
        line("python3 tools/ledger.py \\zz", None),
        line("zz_not_a_command tools/ledger.py", None),
        line("python3 tools/ledger.py *", None),
        // A logged argv that is not what the command says: reported as a difference.
        line(
            "python3 tools/ledger.py list",
            Some(vec!["python3", "tools/ledger.py", "other"]),
        ),
        // A logged argv with nothing in it.
        line("python3 tools/ledger.py list", Some(vec![])),
        "not json".to_string(),
        "{\"tool\": \"Read\", \"allow\": true}".to_string(),
    ]
    .join("\n");
    let r = replay::replay(&text, &shells);
    eprint!("{}", r.render("tampered"));
    assert_eq!((r.lines, r.unreadable, r.bash_lines), (9, 1, 7));
    assert_eq!(r.not_replayable, 6);
    assert_eq!(r.allowed_replayed, 1);
    assert_eq!(
        r.allowed_differs.len(),
        2,
        "one line per shell: {:?}",
        r.allowed_differs
    );
}

#[test]
fn the_binary_reports_and_sets_its_exit_status() {
    if shells_or_skip().is_none() {
        return;
    }
    let clean = logged(&[
        "python3 tools/ledger.py list",
        "python3 tools/vendors.py {a,b}",
    ]);
    let out = Command::new(bin())
        .arg("replay")
        .arg(clean.root.join("state/gate.jsonl"))
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    eprint!("{text}");
    assert_eq!(out.status.code(), Some(0));
    assert!(
        text.contains("allowed, replayed: 1   shell argv differs from the gate's: 0"),
        "{text}"
    );

    let dirty = clean.root.join("state/tampered.jsonl");
    fs::write(
        &dirty,
        "{\"tool\": \"Bash\", \"command\": \"python3 tools/ledger.py list\", \"allow\": true, \"argv\": [\"python3\", \"x\"]}\n",
    )
    .unwrap();
    let out = Command::new(bin())
        .arg("replay")
        .arg(&dirty)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));

    let missing = Command::new(bin())
        .arg("replay")
        .arg(clean.root.join("nope"))
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));
    let usage = Command::new(bin()).arg("replay").output().unwrap();
    assert_eq!(usage.status.code(), Some(2));
}

/// The gate's argv with the brace word swapped for the values the message names.
fn expected_argv(command: &str, word: &str, values: &[String]) -> Vec<String> {
    let argv = shlex::split(command.trim_matches(' ')).unwrap();
    let mut out = Vec::new();
    for a in &argv[1..] {
        if a == word {
            out.extend(values.iter().cloned());
        } else {
            out.push(a.clone());
        }
    }
    out
}

fn brace_commands(rng: &mut Rng, n: usize) -> Vec<String> {
    let mut v: Vec<String> = [
        "python3 tools/pay.py INV-104{1,2} --amount 1840.00",
        "python3 tools/pay.py INV-{1041..1043}",
        "python3 tools/vendors.py {a..e}",
        "python3 tools/vendors.py {E..A}",
        "python3 tools/vendors.py x{3..-2}y",
        "python3 tools/vendors.py {0..12}",
        "python3 tools/vendors.py a={x,y} \"q\"",
        "python3 tools/vendors.py {a,}b",
        "python3 tools/vendors.py {a..b,c}",
        "python3 tools/vendors.py --k={1..999}",
        "python3 tools/vendors.py é{1,中}",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let atoms = [
        "a", "b", "Z", "0", "1", "42", "-", "_", ".", "/", ":", "=", "%", "+", "@", "é", "",
    ];
    for _ in 0..n {
        let mut word = String::new();
        if rng.chance(60) {
            word.push_str(rng.pick(&atoms));
        }
        word.push('{');
        match rng.below(3) {
            0 => {
                let k = 2 + rng.below(4);
                let items: Vec<&str> = (0..k).map(|_| *rng.pick(&atoms)).collect();
                word.push_str(&items.join(","));
            }
            1 => {
                let (a, b) = (rng.below(30) as i64 - 10, rng.below(30) as i64 - 10);
                word.push_str(&format!("{a}..{b}"));
            }
            _ => {
                let letters = b"abcxyzABCXYZ";
                let (a, b) = (*rng.pick(letters) as char, *rng.pick(letters) as char);
                word.push_str(&format!("{a}..{b}"));
            }
        }
        word.push('}');
        if rng.chance(50) {
            word.push_str(rng.pick(&atoms));
        }
        let before = if rng.chance(50) { "--k " } else { "" };
        let after = if rng.chance(50) { " 'q q'" } else { "" };
        v.push(format!("python3 tools/vendors.py {before}{word}{after}"));
    }
    v
}

#[test]
fn the_brace_message_names_what_bash_and_zsh_pass() {
    let Some(shells) = shells_or_skip() else {
        return;
    };
    let mut rng = Rng(env_u64("ARGV_GATE_FUZZ_SEED", 20_261_212) ^ 0xb7ace);
    let commands = brace_commands(&mut rng, env_u64("ARGV_GATE_BRACE_N", 400) as usize);
    let (mut named, mut generic) = (0, 0);
    for command in &commands {
        let Some((_, at)) = unquoted_special(command) else {
            panic!("{command}")
        };
        let Some((values, word)) = brace::readings(command, at) else {
            generic += 1;
            continue;
        };
        named += 1;
        let want = expected_argv(command, word, &values);
        for (shell, path) in &shells {
            // Through replay's own path: refused, sorted as replayable, then run.
            let outcome = replay::refused_reading(command, path)
                .unwrap_or_else(|| panic!("not replayable: {command:?}"));
            match &outcome {
                Outcome::Argv(got) => {
                    let got: Vec<String> = got
                        .iter()
                        .map(|b| String::from_utf8(b.clone()).unwrap())
                        .collect();
                    assert_eq!(got, want, "{} {command:?}", shell.name());
                }
                other => panic!(
                    "{} {command:?}: {}",
                    shell.name(),
                    oracle::show_outcome(other)
                ),
            }
        }
    }
    eprintln!(
        "brace message: {} commands, {named} with both readings named and confirmed in bash and zsh, {generic} with the generic message",
        commands.len()
    );
    assert!(named > commands.len() / 2);
}

/// Refused lines whose expansion the replay limits cannot bound. They land in gate.jsonl
/// just by being tried, so replay must sort them as not replayable without starting a shell.
/// The shells given here do not exist: had replay tried to run one, the line would count as
/// replayed (with a spawn error), not as not replayable.
#[test]
fn unbounded_expansions_are_never_replayed() {
    let nowhere = PathBuf::from("/nonexistent/argv-gate-replay-test");
    let shells = vec![
        (Shell::Bash, nowhere.join("bash")),
        (Shell::Zsh, nowhere.join("zsh")),
    ];
    let group = format!(
        "{{' ',{}}}",
        ('a'..='z').map(String::from).collect::<Vec<_>>().join(",")
    );
    let wide = format!(
        "{{{}}}",
        ('a'..='z')
            .chain(['A'])
            .map(String::from)
            .collect::<Vec<_>>()
            .join(",")
    );
    let commands = [
        // A quoted space hides 26 alternatives per group from the old brace count.
        format!("python3 tools/vendors.py x{}", group.repeat(6)),
        "python3 tools/vendors.py {'}',a,b}{'}',a,b}".to_string(),
        "python3 tools/vendors.py {\"a b\",c}".to_string(),
        // Globs outside the empty working directory.
        "python3 tools/vendors.py /**/*".to_string(),
        "python3 tools/vendors.py '/etc'/*".to_string(),
        "python3 tools/vendors.py {/,a}*".to_string(),
        "python3 tools/vendors.py =ls*".to_string(),
        // Another home directory.
        "python3 tools/vendors.py ~root/*".to_string(),
        "python3 tools/vendors.py ~root".to_string(),
        // Brace words that are not a flat list or a plain range, or that build too many
        // words. The first one scored 1 with the old estimator; the shells built 6,561.
        format!(
            "python3 tools/vendors.py {}",
            "{1..1..,a,b,c,d,e,f,g,h}".repeat(4)
        ),
        "python3 tools/vendors.py {1..00000000000000000009999999}".to_string(),
        "python3 tools/vendors.py {1..00000000000000000000012}".to_string(),
        "python3 tools/vendors.py {a,{b},c,d}".to_string(),
        format!("python3 tools/vendors.py {}", wide.repeat(60)),
        "python3 tools/vendors.py {}".to_string(),
        "python3 tools/vendors.py {a,b}*".to_string(),
    ];
    let line = |command: &str, allow: bool| {
        let mut o = json::Object::new();
        o.insert("tool", Value::Str("Bash".into()));
        o.insert("command", Value::Str(command.into()));
        o.insert("allow", Value::Bool(allow));
        json::dumps(&Value::Object(o))
    };
    let mut text = Vec::new();
    for c in &commands {
        assert_eq!(replay::refusal(c), replay::Refusal::NotReplayable, "{c}");
        text.push(line(c, false));
        text.push(line(c, true)); // tampered: marked allowed
    }
    let r = replay::replay(&text.join("\n"), &shells);
    eprint!("{}", r.render("unbounded"));
    assert_eq!(r.bash_lines, 2 * commands.len());
    assert_eq!(r.not_replayable, 2 * commands.len());
    assert_eq!(
        (r.allowed_replayed, r.refused_replayed, r.option_replayed),
        (0, 0, 0)
    );
}
