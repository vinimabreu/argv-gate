//! The hook process: payload on stdin, one audit line, the PreToolUse answer on stdout.
//! Mirrors `gate.main()` and `gate._audit()`, including how each kind of failure is denied:
//!
//! - unreadable JSON is an empty payload, decided and audited like any other;
//! - anything the Python gate would have raised is "Gate error, denied: <name>", not audited;
//! - an audit line that cannot be written turns the decision into a deny.

use crate::approvals::Raised;
use crate::fsx;
use crate::gate::{self, Decision};
use crate::json::{self, ErrorKind, Object, Value};
use crate::utc::{self, Clock};
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Where the desk is: `CLAUDE_PROJECT_DIR` when set and not empty, otherwise the current
/// directory (the hook line `cd`s there first).
pub fn project_dir(env_value: Option<&std::ffi::OsStr>, cwd: &Path) -> Result<PathBuf, Raised> {
    let base = match env_value {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => cwd.to_path_buf(),
    };
    let resolved = fsx::resolve(&base)?;
    if resolved.to_str().is_none() {
        return Err(Raised("project path is not valid UTF-8".into()));
    }
    Ok(resolved)
}

/// The audit line, keys in `_audit`'s order, then the fields argv-gate adds.
pub fn audit_line(payload: &Object, d: &Decision, clock: &Clock) -> String {
    let mut line = Object::new();
    line.insert("at", Value::Str(utc::format(clock())));
    line.insert(
        "tool",
        payload.get("tool_name").cloned().unwrap_or(Value::Null),
    );
    let command = match payload.get("tool_input") {
        Some(Value::Object(ti)) => ti.get("command").cloned().unwrap_or(Value::Null),
        _ => Value::Null,
    };
    line.insert("command", command);
    line.insert("agent", Value::Str(gate::caller(payload).name));
    line.insert("allow", Value::Bool(d.allow));
    line.insert("reason", Value::str(&d.reason));
    if !d.approval.is_empty() {
        line.insert("approval", Value::str(&d.approval));
    }
    line.insert(
        "agent_id",
        payload.get("agent_id").cloned().unwrap_or(Value::Null),
    );
    if let Some(argv) = &d.argv {
        line.insert(
            "argv",
            Value::Array(argv.iter().map(|a| Value::str(a)).collect()),
        );
    }
    json::dumps(&Value::Object(line))
}

fn append_audit(root: &Path, line: &str) -> io::Result<()> {
    let state = root.join("state");
    fsx::mkdir_p(&state)?;
    let mut f = OpenOptions::new()
        .append(true)
        .create(true)
        .open(state.join("gate.jsonl"))?;
    f.write_all(format!("{line}\n").as_bytes())
}

/// The JSON `main()` prints, without the trailing newline.
pub fn answer(allow: bool, reason: &str) -> String {
    let mut inner = Object::new();
    inner.insert("hookEventName", Value::str("PreToolUse"));
    inner.insert(
        "permissionDecision",
        Value::str(if allow { "allow" } else { "deny" }),
    );
    inner.insert("permissionDecisionReason", Value::str(reason));
    let mut outer = Object::new();
    outer.insert("hookSpecificOutput", Value::Object(inner));
    json::dumps(&Value::Object(outer))
}

/// Decide one call. Returns the final decision (after the audit step).
pub fn run(stdin: &[u8], root: Result<PathBuf, Raised>, clock: &Clock) -> Decision {
    let gate_error = |name: &str| Decision {
        allow: false,
        reason: format!("Gate error, denied: {name}"),
        approval: String::new(),
        argv: None,
    };
    let root = match root {
        Ok(r) => r,
        Err(Raised(name)) => return gate_error(&name),
    };
    let Ok(text) = std::str::from_utf8(stdin) else {
        return gate_error("UnicodeDecodeError");
    };
    let text = if text.is_empty() { "{}" } else { text };
    let payload = match json::parse(text) {
        Ok(Value::Object(o)) => o,
        Ok(_) => Object::new(),
        Err(e) if e.kind == ErrorKind::IntTooLong => return gate_error("ValueError"),
        Err(_) => Object::new(),
    };
    let decision = match gate::evaluate(&payload, &root, clock) {
        Ok(d) => d,
        Err(Raised(name)) => return gate_error(&name),
    };
    match append_audit(&root, &audit_line(&payload, &decision, clock)) {
        Ok(()) => decision,
        Err(e) => Decision {
            allow: false,
            reason: format!(
                "Gate cannot write its audit log ({}), denied.",
                fsx::exception_name(&e)
            ),
            approval: decision.approval,
            argv: decision.argv,
        },
    }
}

/// The whole hook: read stdin, decide, print. Always exits 0 with an answer on stdout.
pub fn main_hook() -> i32 {
    let mut stdin = Vec::new();
    let read =
        io::Read::read_to_end(&mut io::stdin(), &mut stdin).map_err(|e| fsx::exception_name(&e));
    let decision = std::panic::catch_unwind(|| {
        if let Err(name) = read {
            return Decision {
                allow: false,
                reason: format!("Gate error, denied: {name}"),
                approval: String::new(),
                argv: None,
            };
        }
        let cwd = std::env::current_dir().unwrap_or_default();
        let env = std::env::var_os("CLAUDE_PROJECT_DIR");
        let root = project_dir(env.as_deref(), &cwd);
        run(&stdin, root, &utc::system_clock)
    })
    .unwrap_or_else(|_| Decision {
        allow: false,
        reason: "Gate error, denied: internal error".into(),
        approval: String::new(),
        argv: None,
    });
    let out = answer(decision.allow, &decision.reason);
    let mut stdout = io::stdout().lock();
    let _ = writeln!(stdout, "{out}");
    let _ = stdout.flush();
    0
}
