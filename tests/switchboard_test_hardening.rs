//! The gate cases of switchboard's tests/test_hardening.py, against argv-gate.
//!
//! Not ported, because they test switchboard's Python scripts rather than the gate:
//! `test_abbreviated_flags_are_not_accepted` (argparse in tools/handoff.py and tools/pay.py),
//! `test_wait_only_on_your_own_pending_approval` (switchboard/handoffs.py),
//! `test_concurrent_payments_of_one_invoice_pay_once` (tools/pay.py; the gate's half of it,
//! one granted approval spent by exactly one of many concurrent calls, is ported below) and
//! `test_approve_escapes_control_characters` (the ./approve script).

mod common;

use argv_gate::approvals::{Approvals, Status};
use argv_gate::oracle::{self, Outcome, Safety, Shell};
use common::*;
use std::process::{Command, Stdio};

// HiddenCommands

#[test]
fn hash_inside_a_word_hides_nothing() {
    let d = Desk::new();
    for cmd in [
        "python3 tools/ledger.py list --due-by x#;python3 tools/pay.py INV-1042 --amount 960.00",
        "python3 tools/ledger.py list --due-by '2026-11-30'#;ls",
        "python3 tools/ledger.py list --due-by x#&&touch PWNED",
        "python3 tools/ledger.py list --due-by x#|sh",
        "python3 tools/ledger.py list --due-by a#>OUT",
        r##"python3 tools/ledger.py list --due-by "a"#;touch x"##,
        "python3 tools/ledger.py list #; rm -rf state",
    ] {
        assert!(!d.eval(&bash(cmd)).allow, "{cmd}");
    }
}

#[test]
fn globs_braces_tilde_and_history_outside_quotes() {
    let d = Desk::new();
    for cmd in [
        "python3 tools/pay.py INV-104{1,2} --amount 1840.00",
        "python3 tools/vendors.py terms *",
        "python3 tools/vendors.py terms ?",
        "python3 tools/vendors.py terms [a]x",
        "python3 tools/vendors.py terms ~",
        "python3 tools/vendors.py terms !x",
        "python3 tools/vendors.py terms ^x",
        "python3 tools/vendors.py terms =python3",
    ] {
        assert!(!d.eval(&bash(cmd)).allow, "{cmd}");
    }
}

#[test]
fn the_same_characters_inside_quotes_are_text() {
    let cmd = "python3 tools/handoff.py open --from dispatcher --to ledger-clerk \
               --task \"Why 4 servers? [3 in contract] {line 6} ~USD 240 #INV-1042 a; b & c | d > e (f)!\"";
    assert!(Desk::new().eval(&bash(cmd)).allow);
}

#[test]
fn control_characters_and_oversized_commands() {
    let d = Desk::new();
    for cmd in [
        "python3 tools/ledger.py list\t--due-by x",
        "python3 tools/ledger.py list --due-by \x1b[2Kx",
        "python3 tools/ledger.py list --due-by x\x7f",
        "python3 tools/ledger.py list --due-by x\r",
    ] {
        assert!(!d.eval(&bash(cmd)).allow, "{cmd:?}");
    }
    let long = format!(
        "python3 tools/handoff.py open --from dispatcher --to ledger-clerk --task \"{}\"",
        "a".repeat(5000)
    );
    assert!(!d.eval(&bash(&long)).allow);
}

#[test]
fn only_python3() {
    assert!(!Desk::new().eval(&bash("python tools/ledger.py list")).allow);
}

#[test]
fn gate_reads_allowed_commands_the_way_bash_and_zsh_do() {
    let shells: Vec<_> = [Shell::Bash, Shell::Zsh]
        .into_iter()
        .filter_map(|s| s.find().map(|p| (s, p)))
        .collect();
    if shells.len() < 2 {
        skip("bash and zsh");
    }
    let d = Desk::new();
    let allowed = [
        "python3 tools/ledger.py list --due-by 2026-11-30",
        "python3 tools/handoff.py open --from dispatcher --to ledger-clerk --task \"a; b && c | d > e\" \
         --context 'line 6: 3 servers (USD 240 each)'",
        "python3 tools/handoff.py open --from dispatcher --to vendor-scout --task \"it's\"'\"quoted\"'x",
        "python3 tools/handoff.py open --from dispatcher --to ledger-clerk --task \"Pay INV-1041 USD 1,840.00\"",
    ];
    for cmd in allowed {
        let dec = d.eval(&bash(cmd));
        assert!(dec.allow, "{cmd}");
        let argv = dec.argv.unwrap();
        for (shell, path) in &shells {
            let out = oracle::run(path, cmd, Safety::Allowed).expect("scanner-clean");
            assert!(
                oracle::agrees(&argv[1..], &out),
                "{}: {cmd}\n gate {:?}\n shell {}",
                shell.name(),
                &argv[1..],
                oracle::show_outcome(&out)
            );
            assert!(matches!(out, Outcome::Argv(_)));
        }
    }
}

// Identity

#[test]
fn by_and_from_must_be_the_caller() {
    let d = Desk::new();
    let cases = [
        (
            "python3 tools/handoff.py claim H-0001 --by ledger-clerk",
            None,
        ),
        (
            "python3 tools/handoff.py claim H-0001 --by vendor-scout",
            Some("ledger-clerk"),
        ),
        (
            "python3 tools/handoff.py claim H-0001 --by=vendor-scout",
            Some("ledger-clerk"),
        ),
        (
            "python3 tools/handoff.py open --from dispatcher --to vendor-scout --task x",
            Some("ledger-clerk"),
        ),
        (
            "python3 tools/handoff.py claim H-0001 --by ledger-clerk",
            Some("some-other-agent"),
        ),
    ];
    for (cmd, agent) in cases {
        let dec = d.eval(&bash_as(cmd, agent));
        assert!(!dec.allow, "{cmd} {agent:?}");
        assert!(dec.reason.contains("someone else"), "{}", dec.reason);
    }
    assert!(
        d.eval(&bash_as(
            "python3 tools/handoff.py claim H-0001 --by ledger-clerk",
            Some("ledger-clerk")
        ))
        .allow
    );
    assert!(
        d.eval(&bash(
            "python3 tools/handoff.py open --from dispatcher --to ledger-clerk --task x"
        ))
        .allow
    );
}

#[test]
fn identity_flags_only_mean_identity_on_handoffs() {
    let d = Desk::new().eval(&bash_as(
        "python3 tools/schedule.py free --from 2026-11-26 --days 3",
        Some("calendar-keeper"),
    ));
    assert!(d.allow, "{}", d.reason);
}

// ExactArguments

#[test]
fn a_shared_id_never_releases_different_arguments() {
    let d = Desk::new();
    let ap = Approvals::open(&d.state()).unwrap();
    let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let first = ap
        .check_with_id(
            "A-000000",
            "pay",
            &args(&["INV-1041", "--amount", "1840.00"]),
            "money",
            "",
            &clock,
        )
        .unwrap();
    d.grant(&first.approval_id, "owner");
    let other = ap
        .check_with_id(
            "A-000000",
            "pay",
            &args(&["INV-1042", "--amount", "960.00"]),
            "money",
            "",
            &clock,
        )
        .unwrap();
    assert!(!other.allowed);
    assert_eq!(other.status, Status::Mismatch);
    let ok = ap
        .check_with_id(
            "A-000000",
            "pay",
            &args(&["INV-1041", "--amount", "1840.00"]),
            "money",
            "",
            &clock,
        )
        .unwrap();
    assert!(ok.allowed);
    let after = ap
        .check_with_id(
            "A-000000",
            "pay",
            &args(&["INV-1042", "--amount", "960.00"]),
            "money",
            "",
            &clock,
        )
        .unwrap();
    assert_eq!(after.status, Status::Mismatch);
}

// FailClosed

#[test]
fn non_object_payloads_are_denied() {
    let d = Desk::new();
    for stdin in [
        "[]",
        "null",
        "42",
        "\"x\"",
        r#"{"tool_name": "Bash", "tool_input": []}"#,
    ] {
        let out = d.hook(stdin);
        assert_eq!(
            out.as_object()
                .unwrap()
                .get("permissionDecision")
                .unwrap()
                .as_str(),
            Some("deny"),
            "{stdin}"
        );
    }
}

#[test]
fn unwritable_audit_log_is_a_deny() {
    let d = Desk::new();
    std::fs::create_dir(d.state().join("gate.jsonl")).unwrap();
    let out = d.hook(&argv_gate::json::dumps(&bash(
        "python3 tools/ledger.py list",
    )));
    let o = out.as_object().unwrap();
    assert_eq!(o.get("permissionDecision").unwrap().as_str(), Some("deny"));
    assert_eq!(
        o.get("permissionDecisionReason").unwrap().as_str(),
        Some("Gate cannot write its audit log (IsADirectoryError), denied.")
    );
}

#[test]
fn missing_rules_file_denies_scripts() {
    let d = Desk::new();
    std::fs::remove_file(d.root.join("rules/approvals.toml")).unwrap();
    let dec = d.eval(&bash("python3 tools/ledger.py list"));
    assert!(!dec.allow);
    assert!(dec.reason.contains("missing"), "{}", dec.reason);
}

/// The one place a test hands a shell a string the gate's scanner would refuse: the fixed
/// hook line from the README, never built from input. It proves the `|| exit 2` contract.
const HOOK_LINE: &str = "cd \"$CLAUDE_PROJECT_DIR\" && argv-gate || exit 2";

#[test]
fn hook_line_blocks_when_the_binary_cannot_start() {
    let Some(bash) = Shell::Bash.find() else {
        return skip("bash");
    };
    let d = Desk::new();
    let empty_bin = d.root.join("empty-bin");
    std::fs::create_dir(&empty_bin).unwrap();
    let r = Command::new(&bash)
        .args(["-c", HOOK_LINE])
        .env_clear()
        .env("PATH", &empty_bin)
        .env("CLAUDE_PROJECT_DIR", &d.root)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(2)); // exit 2 = Claude Code blocks the tool call
}

#[test]
fn hook_line_answers_through_the_real_binary() {
    let Some(bash) = Shell::Bash.find() else {
        return skip("bash");
    };
    let d = Desk::new();
    let bin_dir = d.root.join("bin");
    std::fs::create_dir(&bin_dir).unwrap();
    std::fs::copy(bin(), bin_dir.join("argv-gate")).unwrap();
    let mut child = Command::new(&bash)
        .args(["-c", HOOK_LINE])
        .env_clear()
        .env("PATH", &bin_dir)
        .env("CLAUDE_PROJECT_DIR", &d.root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child.stdin.take().unwrap().write_all(b"not json").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("\"permissionDecision\": \"deny\""));
}

// PaymentsAtOnce, the gate's half

#[test]
fn one_granted_approval_is_spent_by_exactly_one_of_twelve_concurrent_calls() {
    let d = Desk::new();
    let aid = d.eval(&bash(PAY)).approval;
    d.grant(&aid, "owner");
    let allowed: usize = std::thread::scope(|s| {
        let handles: Vec<_> = (0..12)
            .map(|_| s.spawn(|| d.eval(&bash(PAY)).allow))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap() as usize)
            .sum()
    });
    assert_eq!(allowed, 1);
}
