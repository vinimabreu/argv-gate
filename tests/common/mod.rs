//! Shared test plumbing: throwaway desks, a seeded PRNG, the Python reference, the shells.
#![allow(dead_code)]

pub mod commands;

use argv_gate::approvals;
use argv_gate::fsx::TempDir;
use argv_gate::gate::{self, Decision};
use argv_gate::json::{self, Object, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// switchboard's rules/approvals.toml at commit 41066fb.
pub const SWITCHBOARD_RULES: &str = r#"# Which scripts in tools/ an agent may run.
#
#   allow    runs
#   approve  stops until a human runs ./approve <id> for these exact arguments; then runs once
#   deny     never runs
#
# A script with no entry here is denied. Edit this file and the next call follows it.

[tools.handoff]
policy = "allow"

[tools.ledger]
policy = "allow"

[tools.vendors]
policy = "allow"

[tools.schedule]
policy = "allow"

[tools.pay]
policy = "approve"
reason = "money leaves the account"
"#;

pub const TOOLS: [&str; 6] = ["_boot", "handoff", "ledger", "pay", "schedule", "vendors"];
pub const STUB: &str =
    "# Stub for argv-gate tests. The gate only checks that this file exists; nothing runs it.\n";
pub const PAY: &str = "python3 tools/pay.py INV-1041 --amount 1840.00";
/// 2026-12-12T12:00:00Z, so records are reproducible.
pub const NOW: i64 = 1_797_076_800;

pub fn clock() -> i64 {
    NOW
}

/// A throwaway desk: the switchboard rules, stub scripts, an empty state folder.
pub struct Desk {
    _tmp: TempDir,
    pub root: PathBuf,
}

impl Desk {
    pub fn new() -> Desk {
        let tmp = TempDir::new("desk").expect("temp dir");
        let root = tmp.path().to_path_buf();
        fs::create_dir(root.join("rules")).unwrap();
        fs::write(root.join("rules/approvals.toml"), SWITCHBOARD_RULES).unwrap();
        fs::create_dir(root.join("tools")).unwrap();
        for t in TOOLS {
            fs::write(root.join(format!("tools/{t}.py")), STUB).unwrap();
        }
        fs::create_dir(root.join("state")).unwrap();
        Desk { _tmp: tmp, root }
    }

    pub fn state(&self) -> PathBuf {
        self.root.join("state")
    }

    pub fn set_rules(&self, text: &str) {
        fs::write(self.root.join("rules/approvals.toml"), text).unwrap();
    }

    pub fn eval(&self, payload: &Value) -> Decision {
        let obj = payload.as_object().cloned().unwrap_or_default();
        gate::evaluate(&obj, &self.root, &clock).expect("gate raised")
    }

    pub fn eval_json(&self, payload: &str) -> Decision {
        self.eval(&json::parse(payload).expect("test payload is JSON"))
    }

    /// What `./approve <id>` does: pending -> granted, stamped.
    pub fn grant(&self, aid: &str, by: &str) {
        let a = self.state().join("approvals");
        let src = a.join("pending").join(format!("{aid}.json"));
        let dst = a.join("granted").join(format!("{aid}.json"));
        fs::rename(&src, &dst).expect("pending approval to grant");
        approvals::stamp(
            &dst,
            &[
                ("granted_by", by.to_string()),
                ("granted_at", argv_gate::utc::format(NOW)),
            ],
        )
        .expect("stamp");
    }

    pub fn kill(&self) {
        fs::write(self.state().join("STOP"), "2026-12-12T12:00:00Z\n").unwrap();
    }

    pub fn kill_off(&self) {
        let _ = fs::remove_file(self.state().join("STOP"));
    }

    pub fn pending(&self) -> Vec<String> {
        list_json(&self.state().join("approvals/pending"))
    }

    /// Run the real binary as the hook would.
    pub fn hook(&self, stdin: &str) -> Value {
        let out = run_hook_binary(&self.root, stdin.as_bytes());
        let v = json::parse(out.trim_end()).expect("hook prints JSON");
        v.as_object()
            .unwrap()
            .get("hookSpecificOutput")
            .unwrap()
            .clone()
    }

    pub fn audit_lines(&self) -> Vec<Object> {
        fs::read_to_string(self.state().join("gate.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|l| json::parse(l).unwrap().as_object().unwrap().clone())
            .collect()
    }
}

pub fn list_json(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .map(|it| {
            it.filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.ends_with(".json"))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

pub fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_argv-gate")
}

pub fn run_hook_binary(root: &Path, stdin: &[u8]) -> String {
    let mut child = Command::new(bin())
        .current_dir(root)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("CLAUDE_PROJECT_DIR", root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn argv-gate");
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

pub fn bash(cmd: &str) -> Value {
    bash_as(cmd, None)
}

pub fn bash_as(cmd: &str, agent: Option<&str>) -> Value {
    let mut input = Object::new();
    input.insert("command", Value::str(cmd));
    let mut p = Object::new();
    p.insert("tool_name", Value::str("Bash"));
    p.insert("tool_input", Value::Object(input));
    if let Some(a) = agent {
        p.insert("agent_type", Value::str(a));
    }
    Value::Object(p)
}

pub fn tool(name: &str) -> Value {
    let mut p = Object::new();
    p.insert("tool_name", Value::str(name));
    p.insert("tool_input", Value::Object(Object::new()));
    Value::Object(p)
}

/// The oracles are required in CI (`ARGV_GATE_REQUIRE_ORACLES=1`) and optional locally.
pub fn require_oracles() -> bool {
    std::env::var("ARGV_GATE_REQUIRE_ORACLES").is_ok_and(|v| v == "1")
}

pub fn skip(what: &str) {
    assert!(
        !require_oracles(),
        "ARGV_GATE_REQUIRE_ORACLES=1 but {what} is not available"
    );
    eprintln!("SKIPPED: {what} is not available");
}

/// A python3 with tomllib (3.11+): `ARGV_GATE_PYTHON`, or the first `python3` on PATH.
pub fn python() -> Option<PathBuf> {
    let candidates: Vec<PathBuf> = match std::env::var_os("ARGV_GATE_PYTHON") {
        Some(p) => vec![PathBuf::from(p)],
        None => std::env::var_os("PATH")
            .map(|p| {
                std::env::split_paths(&p)
                    .map(|d| d.join("python3"))
                    .collect()
            })
            .unwrap_or_default(),
    };
    candidates.into_iter().find(|p| {
        p.is_file()
            && Command::new(p)
                .args(["-I", "-c", "import tomllib"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
    })
}

/// Run `code` with `python3 -I -c`, feed `stdin`, return stdout lines.
pub fn py_lines(python: &Path, code: &str, stdin: &str) -> Vec<String> {
    let mut child = Command::new(python)
        .args(["-I", "-c", code])
        .env_clear()
        .env("PYTHONIOENCODING", "utf-8")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn python3");
    let mut sin = child.stdin.take().unwrap();
    let input = stdin.to_string();
    let writer = std::thread::spawn(move || {
        // A Python that dies early shows up in its stderr below, not as a broken pipe here.
        let _ = sin.write_all(input.as_bytes());
    });
    let out = child.wait_with_output().unwrap();
    let _ = writer.join();
    assert!(
        out.status.success(),
        "python failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect()
}

pub fn hex(b: &[u8]) -> String {
    argv_gate::sha256::hex(b)
}

pub fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// splitmix64: small, seedable, and the same on every platform.
#[derive(Clone)]
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    pub fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

pub fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}
