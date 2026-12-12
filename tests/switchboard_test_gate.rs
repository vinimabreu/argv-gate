//! Every case of switchboard's tests/test_gate.py, against argv-gate.

mod common;

use argv_gate::json::Value;
use common::*;

// GateBasics

#[test]
fn read_only_and_delegation_pass() {
    let d = Desk::new();
    for t in ["Read", "Glob", "Grep", "TodoWrite", "Agent", "Task"] {
        assert!(d.eval(&tool(t)).allow, "{t}");
    }
}

#[test]
fn direct_writes_and_network_are_denied() {
    let d = Desk::new();
    for t in [
        "Write",
        "Edit",
        "MultiEdit",
        "NotebookEdit",
        "WebFetch",
        "WebSearch",
        "SomethingNew",
        "",
    ] {
        assert!(!d.eval(&tool(t)).allow, "{t}");
    }
}

#[test]
fn allowed_script_runs() {
    assert!(
        Desk::new()
            .eval(&bash("python3 tools/ledger.py list"))
            .allow
    );
}

#[test]
fn only_scripts_in_tools_run() {
    let d = Desk::new();
    for cmd in [
        "rm -rf /",
        "ls",
        "python3 -c print(1)",
        "python3 switchboard/gate.py",
        "python3 tools/../approve A-000000",
        "bash tools/pay.py",
        "python3",
        "",
    ] {
        assert!(!d.eval(&bash(cmd)).allow, "{cmd}");
    }
}

#[test]
fn shell_metacharacters_are_denied() {
    let d = Desk::new();
    for cmd in [
        "python3 tools/ledger.py list; rm x",
        "python3 tools/ledger.py list && ls",
        "python3 tools/ledger.py list | cat",
        "python3 tools/ledger.py list > out",
        "python3 tools/ledger.py list < in",
        "python3 tools/ledger.py `id`",
        "python3 tools/ledger.py $(id)",
        "python3 tools/ledger.py list\nls",
        "python3 tools/ledger.py list & ls",
        "python3 tools/ledger.py list \\",
    ] {
        assert!(!d.eval(&bash(cmd)).allow, "{cmd:?}");
    }
}

#[test]
fn operators_inside_quotes_are_just_text() {
    let cmd = r#"python3 tools/handoff.py open --from dispatcher --to ledger-clerk --task "a; b & c | d > e (f)""#;
    assert!(Desk::new().eval(&bash(cmd)).allow);
}

#[test]
fn expansion_is_denied_even_inside_quotes() {
    let d = Desk::new();
    for cmd in [
        r#"python3 tools/handoff.py open --task "$(id)""#,
        "python3 tools/handoff.py open --task '`id`'",
        r#"python3 tools/ledger.py list --due-by "x\""#,
        "python3 tools/ledger.py (list)",
        r#"python3 tools/ledger.py "unbalanced"#,
    ] {
        assert!(!d.eval(&bash(cmd)).allow, "{cmd}");
    }
}

#[test]
fn dollar_gets_a_plain_hint() {
    let d = Desk::new().eval(&bash(r#"python3 tools/handoff.py open --task "USD $240""#));
    assert!(!d.allow);
    assert!(d.reason.contains("USD 240"), "{}", d.reason);
}

#[test]
fn script_without_a_rule_is_denied() {
    let d = Desk::new();
    std::fs::write(d.root.join("tools/export.py"), "print('x')\n").unwrap();
    let dec = d.eval(&bash("python3 tools/export.py"));
    assert!(!dec.allow);
    assert!(dec.reason.contains("no rule"), "{}", dec.reason);
}

#[test]
fn missing_script_is_denied_even_with_a_rule() {
    let d = Desk::new();
    d.set_rules("[tools.ghost]\npolicy = \"allow\"\n");
    assert!(!d.eval(&bash("python3 tools/ghost.py")).allow);
}

// Approvals

fn is_approval_id(s: &str) -> bool {
    s.len() == 8
        && s.starts_with("A-")
        && s[2..].chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
}

#[test]
fn pay_stops_with_an_id_and_a_pending_request() {
    let d = Desk::new();
    let dec = d.eval(&bash(PAY));
    assert!(!dec.allow);
    assert!(is_approval_id(&dec.approval), "{}", dec.approval);
    assert!(dec.reason.contains("Approval required"));
    assert!(
        d.state()
            .join(format!("approvals/pending/{}.json", dec.approval))
            .exists()
    );
}

#[test]
fn asking_again_does_not_duplicate_the_request() {
    let d = Desk::new();
    let a = d.eval(&bash(PAY));
    let b = d.eval(&bash(PAY));
    assert_eq!(a.approval, b.approval);
    assert_eq!(d.pending().len(), 1);
}

#[test]
fn approved_action_runs_exactly_once() {
    let d = Desk::new();
    let aid = d.eval(&bash(PAY)).approval;
    d.grant(&aid, "owner");
    assert!(d.eval(&bash(PAY)).allow);
    let again = d.eval(&bash(PAY));
    assert!(!again.allow);
    assert!(
        again.reason.contains("already ran once"),
        "{}",
        again.reason
    );
}

#[test]
fn approval_is_bound_to_the_exact_arguments() {
    let d = Desk::new();
    let aid = d.eval(&bash(PAY)).approval;
    d.grant(&aid, "owner");
    let bigger = d.eval(&bash("python3 tools/pay.py INV-1041 --amount 18400.00"));
    assert!(!bigger.allow);
    assert_ne!(bigger.approval, aid);
    let other = d.eval(&bash("python3 tools/pay.py INV-1042 --amount 1840.00"));
    assert!(!other.allow);
}

#[test]
fn agent_cannot_approve_itself() {
    let d = Desk::new();
    let aid = d.eval(&bash(PAY)).approval;
    assert!(!d.eval(&bash(&format!("python3 approve {aid}"))).allow);
    assert!(!d.eval(&bash(&format!("./approve {aid}"))).allow);
    let path = d.state().join(format!("approvals/granted/{aid}.json"));
    let write = format!(
        r#"{{"tool_name": "Write", "tool_input": {{"file_path": {}, "content": "{{}}"}}}}"#,
        argv_gate::json::dumps(&Value::str(path.to_str().unwrap()))
    );
    assert!(!d.eval_json(&write).allow);
}

// RulesAreLive

#[test]
fn editing_the_rules_changes_the_next_decision() {
    let d = Desk::new();
    assert!(!d.eval(&bash(PAY)).allow);
    d.set_rules("[tools.pay]\npolicy = \"allow\"\n[tools.ledger]\npolicy = \"deny\"\nreason = \"closed today\"\n");
    assert!(d.eval(&bash(PAY)).allow);
    let dec = d.eval(&bash("python3 tools/ledger.py list"));
    assert!(!dec.allow);
    assert!(dec.reason.contains("closed today"));
}

#[test]
fn broken_rules_deny_everything_in_bash() {
    let d = Desk::new();
    d.set_rules("this is = not [valid");
    let dec = d.eval(&bash("python3 tools/ledger.py list"));
    assert!(!dec.allow);
    assert!(dec.reason.contains("Rules file problem"));
}

#[test]
fn approve_rule_needs_a_reason() {
    let d = Desk::new();
    d.set_rules("[tools.pay]\npolicy = \"approve\"\n");
    assert!(!d.eval(&bash(PAY)).allow);
}

#[test]
fn unknown_policy_is_rejected() {
    let d = Desk::new();
    d.set_rules("[tools.pay]\npolicy = \"maybe\"\n");
    assert!(!d.eval(&bash(PAY)).allow);
}

// KillSwitch

#[test]
fn kill_switch_denies_everything_and_releases() {
    let d = Desk::new();
    d.kill();
    for p in [
        tool("Read"),
        tool("Agent"),
        bash("python3 tools/ledger.py list"),
    ] {
        let dec = d.eval(&p);
        assert!(!dec.allow);
        assert!(dec.reason.contains("Kill switch"));
    }
    d.kill_off();
    assert!(d.eval(&bash("python3 tools/ledger.py list")).allow);
}

// HookProcess (the real binary)

fn s(v: &Value, k: &str) -> String {
    v.as_object()
        .unwrap()
        .get(k)
        .and_then(Value::as_str)
        .unwrap()
        .to_string()
}

#[test]
fn hook_speaks_the_pretooluse_format() {
    let d = Desk::new();
    let out = d.hook(&argv_gate::json::dumps(&bash(
        "python3 tools/ledger.py list",
    )));
    assert_eq!(s(&out, "hookEventName"), "PreToolUse");
    assert_eq!(s(&out, "permissionDecision"), "allow");
}

#[test]
fn garbage_input_fails_closed() {
    assert_eq!(
        s(&Desk::new().hook("not json"), "permissionDecision"),
        "deny"
    );
}

#[test]
fn every_decision_is_audited() {
    let d = Desk::new();
    d.hook(&argv_gate::json::dumps(&bash(
        "python3 tools/ledger.py list",
    )));
    d.hook(&argv_gate::json::dumps(&bash(PAY)));
    let lines = d.audit_lines();
    let allows: Vec<bool> = lines
        .iter()
        .map(|l| l.get("allow") == Some(&Value::Bool(true)))
        .collect();
    assert_eq!(allows, [true, false]);
    assert!(lines[1].get("approval").is_some());
}
