//! Parity with the real Python gate: the same payloads go to `python3 -m switchboard.gate`
//! and to the argv-gate binary, each in its own copy of the same desk. The hook answers must
//! be byte for byte equal, the audit lines equal field by field (argv-gate adds `agent_id`
//! and `argv` at the end), and approval records equal apart from their timestamps.
//!
//! The only accepted differences are the documented ones: the brace message, the two zsh
//! option readings from FINDINGS.md, the text of tomllib's own syntax errors (which changes
//! between Python versions), and the inputs argv-gate refuses on purpose (cases marked
//! `Documented`).
//!
//! switchboard comes from `SWITCHBOARD_DIR` or a sibling checkout (`../switchboard`); CI
//! clones the public repo at the pinned commit. Without it, or without Python 3.11+, the
//! test is skipped (and fails instead when `ARGV_GATE_REQUIRE_ORACLES=1`).

mod common;

use argv_gate::gate::{MAGIC_EQUAL_REASON, RC_QUOTES_REASON};
use argv_gate::json::{self, Value};
use common::*;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PINNED: &str = "41066fb02ec0e9850deb816fdc3ba7c93573b172";

struct Switchboard {
    python: PathBuf,
    dir: PathBuf,
}

fn switchboard() -> Option<Switchboard> {
    let dir = std::env::var_os("SWITCHBOARD_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../switchboard"));
    let python = python();
    match (python, dir.join("switchboard/gate.py").is_file()) {
        (Some(python), true) => Some(Switchboard {
            python,
            dir: fs::canonicalize(dir).unwrap(),
        }),
        _ => {
            skip("switchboard (SWITCHBOARD_DIR) with python3 3.11+");
            None
        }
    }
}

impl Switchboard {
    fn env(&self, cmd: &mut Command, root: &Path) {
        let py_dir = self.python.parent().unwrap().to_path_buf();
        cmd.env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", py_dir.display()))
            .env("CLAUDE_PROJECT_DIR", root)
            .env("PYTHONPATH", &self.dir)
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .env("USER", "parity")
            .current_dir(root);
    }

    /// `python3 -m switchboard.gate`, the hook as switchboard wires it (`-B -P` only keep
    /// bytecode out of the switchboard checkout and the desk off `sys.path`).
    fn gate(&self, root: &Path, stdin: &[u8]) -> String {
        self.gate_env(root, stdin, &[])
    }

    /// [`Switchboard::gate`] with extra environment variables (a locale).
    fn gate_env(&self, root: &Path, stdin: &[u8], extra: &[(&str, &str)]) -> String {
        let mut cmd = Command::new(&self.python);
        cmd.args(["-B", "-P", "-m", "switchboard.gate"]);
        self.env(&mut cmd, root);
        cmd.envs(extra.iter().copied());
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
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

    /// switchboard's own `./approve <id>`, so argv-gate reads records Python wrote.
    fn approve(&self, root: &Path, aid: &str) {
        let mut cmd = Command::new(&self.python);
        cmd.arg("-B").arg(self.dir.join("approve")).arg(aid);
        self.env(&mut cmd, root);
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "approve: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn commit(&self) -> String {
        Command::new("git")
            .args(["-C"])
            .arg(&self.dir)
            .args(["rev-parse", "HEAD"])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Verdict {
    Same,
    BraceHint,
    OptionReading,
    TomlMessage,
    Documented,
}

/// A payload, optional desk setup, and whether a difference is documented for it.
struct Case {
    stdin: Vec<u8>,
    setup: Option<fn(&Path)>,
    /// The answers differ for a documented reason (argv-gate must be the one denying).
    documented: Option<&'static str>,
    /// The answers are identical; only rendered text differs (the audit line's `agent`, the
    /// `requested_by` of an approval record), for this reason.
    text_only: Option<&'static str>,
    /// argv-gate must leave the approvals exactly as the setup left them (Python's records
    /// are not compared: it spends or keeps what argv-gate refuses to read).
    untouched: bool,
}

fn case(stdin: impl Into<Vec<u8>>) -> Case {
    Case {
        stdin: stdin.into(),
        setup: None,
        documented: None,
        text_only: None,
        untouched: false,
    }
}

fn bash_payload(cmd: &str) -> String {
    json::dumps(&bash(cmd))
}

fn timestamps(s: &str) -> String {
    // "2026-12-12T12:00:00Z" -> "<T>"
    let b = s.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        let is_ts = i + 20 <= b.len()
            && b[i + 4] == b'-'
            && b[i + 7] == b'-'
            && b[i + 10] == b'T'
            && b[i + 13] == b':'
            && b[i + 16] == b':'
            && b[i + 19] == b'Z'
            && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
                .iter()
                .all(|k| b[i + k].is_ascii_digit());
        if is_ts {
            out.push_str("<T>");
            i += 20;
        } else {
            let c = s[i..].chars().next().unwrap();
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

fn decision(out: &str) -> (String, String) {
    let v = json::parse(out.trim_end()).unwrap_or_else(|e| panic!("{e:?}: {out}"));
    let h = v
        .as_object()
        .unwrap()
        .get("hookSpecificOutput")
        .unwrap()
        .as_object()
        .unwrap()
        .clone();
    let get = |k: &str| h.get(k).and_then(Value::as_str).unwrap().to_string();
    (get("permissionDecision"), get("permissionDecisionReason"))
}

const BRACE_GENERIC: &str = "'{' outside quotes is not allowed: no chaining, pipes, redirects, globs or comments. Put text in quotes or use plain words.";
const TOML_PREFIX: &str =
    "Rules file problem, everything is denied until it is fixed: rules file is not valid TOML: ";

fn classify(py: &str, rs: &str) -> Option<Verdict> {
    if py == rs {
        return Some(Verdict::Same);
    }
    let ((pd, pr), (rd, rr)) = (decision(py), decision(rs));
    if pd == "deny"
        && rd == "deny"
        && pr == BRACE_GENERIC
        && rr.starts_with("'{' outside quotes is not allowed: the shell would pass ")
    {
        return Some(Verdict::BraceHint);
    }
    if rd == "deny"
        && (rr == RC_QUOTES_REASON || rr == MAGIC_EQUAL_REASON)
        && (pd == "allow" || pr.starts_with("Approval required"))
    {
        return Some(Verdict::OptionReading);
    }
    if pd == "deny" && rd == "deny" && pr.starts_with(TOML_PREFIX) && rr.starts_with(TOML_PREFIX) {
        return Some(Verdict::TomlMessage);
    }
    None
}

fn audit(root: &Path) -> Vec<String> {
    fs::read_to_string(root.join("state/gate.jsonl"))
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

/// The Rust audit line with its added fields removed, re-serialized like `json.dumps`.
fn without_additions(line: &str) -> (String, Vec<String>) {
    let v = json::parse(line).expect("argv-gate writes JSON");
    let obj = v.as_object().unwrap();
    let mut base = json::Object::new();
    let mut added = Vec::new();
    for (k, val) in obj.iter() {
        if k == "agent_id" || k == "argv" {
            added.push(k.clone());
        } else {
            assert!(added.is_empty(), "added fields must come last: {line}");
            base.insert(k, val.clone());
        }
    }
    (json::dumps(&Value::Object(base)), added)
}

fn compare_audit(py_root: &Path, rs_root: &Path, verdict: Verdict, what: &str) {
    compare_audit_fields(
        py_root,
        rs_root,
        verdict,
        what,
        &["tool", "command", "agent"],
    );
}

/// Exact lines for `Verdict::Same`; otherwise the same keys in the same order and these
/// fields equal.
fn compare_audit_fields(
    py_root: &Path,
    rs_root: &Path,
    verdict: Verdict,
    what: &str,
    fields: &[&str],
) {
    let (p, r) = (audit(py_root), audit(rs_root));
    assert_eq!(
        p.len(),
        r.len(),
        "audit line count, {what}\n py {p:?}\n rs {r:?}"
    );
    for (pl, rl) in p.iter().zip(&r) {
        let (base, added) = without_additions(rl);
        assert_eq!(added.first().map(String::as_str), Some("agent_id"), "{rl}");
        let norm = |s: &str, root: &Path| timestamps(&s.replace(root.to_str().unwrap(), "<DESK>"));
        if verdict == Verdict::Same {
            assert_eq!(
                norm(pl, py_root),
                norm(&base, rs_root),
                "audit line, {what}"
            );
        } else {
            // Same keys in the same order; the listed fields equal.
            let pv = json::parse(pl).ok();
            if let Some(pv) = pv {
                let pk: Vec<&String> = pv.as_object().unwrap().iter().map(|(k, _)| k).collect();
                let bv = json::parse(&base).unwrap();
                let bo = bv.as_object().unwrap();
                let rk: Vec<&String> = bo.iter().map(|(k, _)| k).collect();
                let pk_no_approval: Vec<&&String> =
                    pk.iter().filter(|k| k.as_str() != "approval").collect();
                let rk_no_approval: Vec<&&String> =
                    rk.iter().filter(|k| k.as_str() != "approval").collect();
                assert_eq!(pk_no_approval, rk_no_approval, "audit keys, {what}");
                for k in fields {
                    assert_eq!(
                        pv.as_object().unwrap().get(k),
                        bo.get(k),
                        "audit {k}, {what}"
                    );
                }
            }
        }
    }
}

fn records(root: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for sub in ["pending", "granted", "used"] {
        let dir = root.join("state/approvals").join(sub);
        for name in list_json(&dir) {
            let text = fs::read_to_string(dir.join(&name)).unwrap();
            out.push((format!("{sub}/{name}"), timestamps(&text)));
        }
    }
    out
}

/// The approval records with one field taken out of each.
fn records_without(root: &Path, field: &str) -> Vec<(String, String)> {
    records(root)
        .into_iter()
        .map(|(name, text)| {
            let v = json::parse(&text).unwrap();
            let mut o = json::Object::new();
            for (k, val) in v.as_object().unwrap().iter() {
                if k != field {
                    o.insert(k, val.clone());
                }
            }
            (name, json::dumps(&Value::Object(o)))
        })
        .collect()
}

/// A record as switchboard's `./approve` leaves it, under `state/approvals/<sub>/`.
fn write_record(root: &Path, sub: &str, args: &[&str], extra: &str) {
    let aid = argv_gate::approvals::fingerprint(
        "pay",
        &args.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
    );
    let args_json: Vec<String> = args.iter().map(|a| format!("\"{a}\"")).collect();
    let dir = root.join("state/approvals").join(sub);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join(format!("{aid}.json")),
        format!(
            "{{\"id\": \"{aid}\", \"tool\": \"pay\", \"args\": [{}], \"reason\": \"money leaves the account\", \"requested_by\": \"ledger-clerk\", \"requested_at\": \"2026-12-12T12:00:00Z\", \"granted_by\": \"parity\", \"granted_at\": \"2026-12-12T12:01:00Z\"{extra}}}\n",
            args_json.join(", ")
        ),
    )
    .unwrap();
}

fn used_ab(r: &Path) {
    write_record(
        r,
        "used",
        &["ab"],
        ", \"used_at\": \"2026-12-12T12:02:00Z\"",
    );
}

fn granted_ab(r: &Path) {
    write_record(r, "granted", &["ab"], "");
}

const PAY_ARGS: [&str; 3] = ["INV-1041", "--amount", "1840.00"];

fn granted_pay_lone_surrogate(r: &Path) {
    write_record(r, "granted", &PAY_ARGS, ", \"note\": \"\\ud800\"");
}

fn used_pay_deep(r: &Path) {
    let deep = format!(", \"note\": {}{}", "[".repeat(600), "]".repeat(600));
    write_record(r, "used", &PAY_ARGS, &deep);
}

struct Tally {
    same: usize,
    brace: usize,
    option: usize,
    toml: usize,
    documented: Vec<String>,
}

fn run_cases(sb: &Switchboard, cases: &[Case], tally: &mut Tally) {
    for (i, c) in cases.iter().enumerate() {
        let (py, rs) = (Desk::new(), Desk::new());
        if let Some(setup) = c.setup {
            setup(&py.root);
            setup(&rs.root);
        }
        let rs_before = records(&rs.root);
        let po = sb.gate(&py.root, &c.stdin);
        let ro = run_hook_binary(&rs.root, &c.stdin);
        let po_n = po.replace(py.root.to_str().unwrap(), "<DESK>");
        let ro_n = ro.replace(rs.root.to_str().unwrap(), "<DESK>");
        let what = format!("case {i}: {:?}", String::from_utf8_lossy(&c.stdin));
        let verdict = match (classify(&po_n, &ro_n), c.documented) {
            (Some(v), _) => v,
            (None, Some(why)) => {
                // Every documented difference is argv-gate refusing what Python reads.
                assert_eq!(
                    decision(&ro_n).0,
                    "deny",
                    "documented differences fail closed, {what}"
                );
                tally
                    .documented
                    .push(format!("{why}: py {} | rs {}", po_n.trim(), ro_n.trim()));
                Verdict::Documented
            }
            (None, None) => panic!("parity broken, {what}\n python   {po_n}\n argv-gate {ro_n}"),
        };
        match verdict {
            // A text-only case is the same answer, but it is counted once, as documented.
            Verdict::Same if c.text_only.is_some() => {}
            Verdict::Same => tally.same += 1,
            Verdict::BraceHint => tally.brace += 1,
            Verdict::OptionReading => tally.option += 1,
            Verdict::TomlMessage => tally.toml += 1,
            Verdict::Documented => {}
        }
        if let Some(why) = c.text_only {
            assert_eq!(verdict, Verdict::Same, "{what}");
            let agent = |root: &Path| {
                let l = audit(root);
                let v = json::parse(&l[0]).unwrap();
                json::dumps(v.as_object().unwrap().get("agent").unwrap())
            };
            tally.documented.push(format!(
                "{why}: same answer, audit agent py {} | rs {}",
                agent(&py.root),
                agent(&rs.root)
            ));
            compare_audit_fields(
                &py.root,
                &rs.root,
                Verdict::Documented,
                &what,
                &["tool", "command"],
            );
        } else if verdict != Verdict::Documented {
            compare_audit(&py.root, &rs.root, verdict, &what);
        }
        if verdict == Verdict::OptionReading || c.untouched {
            // Python may have opened or spent an approval; argv-gate refused before reading,
            // spending or opening any.
            assert_eq!(
                records(&rs.root),
                rs_before,
                "argv-gate left the approvals as they were, {what}"
            );
        } else if c.text_only.is_some() {
            assert_eq!(
                records_without(&py.root, "requested_by"),
                records_without(&rs.root, "requested_by"),
                "approval records apart from requested_by, {what}"
            );
        } else {
            assert_eq!(
                records(&py.root),
                records(&rs.root),
                "approval records, {what}"
            );
        }
    }
}

fn payload_cases() -> Vec<Case> {
    let mut v: Vec<Case> = Vec::new();
    for t in [
        "Read",
        "Glob",
        "Grep",
        "TodoWrite",
        "Agent",
        "Task",
        "Write",
        "Edit",
        "MultiEdit",
        "NotebookEdit",
        "WebFetch",
        "WebSearch",
        "SomethingNew",
        "",
        "bash",
        "é",
        "中",
    ] {
        v.push(case(json::dumps(&tool(t))));
    }
    for raw in [
        "",
        "{}",
        " ",
        "not json",
        "[]",
        "null",
        "42",
        "\"x\"",
        "true",
        "1.5",
        "{\"tool_name\": null}",
        "{\"tool_name\": 5}",
        "{\"tool_name\": -0}",
        "{\"tool_name\": 1e16}",
        "{\"tool_name\": 1.5e-7}",
        "{\"tool_name\": [1, \"a\", null]}",
        "{\"tool_name\": {\"k\": [true]}}",
        "{\"tool_name\": true}",
        "{\"tool_name\": NaN}",
        "{\"tool_name\": -Infinity}",
        "{\"tool_name\": \"it's\"}",
        "{\"tool_name\": [\"it's\", \"\\\"q\\\"\"]}",
        "{\"tool_name\": \"Write\", \"tool_name\": \"Read\"}",
        "{\"tool_name\": \"Read\", \"tool_input\": []}",
        "{\"tool_name\": \"Read\", \"tool_input\": [1]}",
        "{\"tool_name\": \"Read\", \"tool_input\": \"x\"}",
        "{\"tool_name\": \"Read\", \"tool_input\": 0}",
        "{\"tool_name\": \"Read\", \"tool_input\": 0.0}",
        "{\"tool_name\": \"Read\", \"tool_input\": false}",
        "{\"tool_name\": \"Bash\"}",
        "{\"tool_name\": \"Bash\", \"tool_input\": null}",
        "{\"tool_name\": \"Bash\", \"tool_input\": {}}",
        "{\"tool_name\": \"Bash\", \"tool_input\": {\"command\": null}}",
        "{\"tool_name\": \"Bash\", \"tool_input\": {\"command\": 5}}",
        "{\"tool_name\": \"Bash\", \"tool_input\": {\"command\": true}}",
        "{\"tool_name\": \"Bash\", \"tool_input\": {\"command\": 1.5}}",
        "{\"tool_name\": \"Bash\", \"tool_input\": {\"command\": [\"python3\", \"tools/ledger.py\"]}}",
        "{\"tool_name\": \"Bash\", \"tool_input\": {\"command\": {\"python3\": \"tools/ledger.py\"}}}",
        "{\"tool_name\": \"Bash\", \"tool_input\": {\"command\": [\"$x\"]}}",
        "{\"tool_name\": \"Bash\", \"tool_input\": {\"command\": [\"a\\\\b\"]}}",
        "{\"tool_name\": \"Bash\", \"tool_input\": [\"python3 tools/ledger.py list\"]}",
        "{\"tool_name\": \"Read\", \"x\": [[[[[[[[[[1]]]]]]]]]]}",
        "{\"tool_name\": \"Read\", \"agent_id\": \"a1b2\", \"agent_type\": \"ledger-clerk\"}",
        "{\"tool_name\": \"Read\", \"agent_id\": \"a1b2\"}",
        "{\"tool_name\": \"Read\", \"agent_id\": 0}",
        "{\"tool_name\": \"Read\", \"agent_type\": [\"x\"], \"agent_id\": \"z\"}",
        "{\"tool_name\": \"Read\", \"agent_type\": \"\", \"agent_id\": \"z\"}",
        "{\"tool_name\": \"Read\", \"agent_type\": 0, \"agent_id\": null}",
        "{\"tool_name\": \"Read\", \"agent_type\": {\"a\": 1}}",
        "{\"tool_name\": \"Read\", \"tool_input\": {\"file_path\": \"\\u00e9\\ud83d\\ude00\\u007f\"}}",
    ] {
        v.push(case(raw));
    }
    let mut big = String::from("{\"tool_name\": \"Read\", \"n\": ");
    big.push_str(&"7".repeat(4301));
    big.push('}');
    v.push(case(big));
    v.push(case(format!(
        "{{\"tool_name\": \"Read\", \"n\": -{}}}",
        "7".repeat(4300)
    )));
    v.push(Case {
        documented: Some("lone surrogate escape, refused as unreadable JSON"),
        ..case("{\"tool_name\": \"Read\", \"tool_input\": {\"file_path\": \"\\ud800\"}}")
    });
    let deep = format!(
        "{{\"tool_name\": \"Read\", \"x\": {}{}}}",
        "[".repeat(600),
        "]".repeat(600)
    );
    v.push(Case {
        documented: Some("nesting deeper than 512, refused as unreadable JSON"),
        ..case(deep)
    });
    v.push(case(b"\xef\xbb\xbf{}".to_vec()));
    // Python's repr() escapes U+2028 (not printable); argv-gate has no Unicode tables
    // above U+00FF, so it prints the character itself. Text only, never a decision.
    let unicode = "rendering above U+00FF, argv-gate shows the character where Python escapes it";
    v.push(Case {
        text_only: Some(unicode),
        ..case(r#"{"tool_name": "Read", "agent_type": ["\u2028"]}"#)
    });
    // The same rendering in the requested_by of the pending record the call opens.
    v.push(Case {
        text_only: Some(unicode),
        ..case(
            r#"{"tool_name": "Bash", "agent_type": ["\u2028"], "tool_input": {"command": "python3 tools/pay.py INV-1041 --amount 1840.00"}}"#,
        )
    });
    // Invalid UTF-8 on stdin with no locale set (this harness clears the environment):
    // Python reads it with surrogateescape and goes on; argv-gate refuses to decode it.
    let bad_utf8 = "invalid UTF-8 on stdin with no locale, Python reads it with surrogateescape";
    v.push(Case {
        documented: Some(bad_utf8),
        ..case(b"{\"tool_name\": \"Read\", \"x\": \"\xff\"}".to_vec())
    });
    v.push(Case {
        documented: Some(bad_utf8),
        ..case(
            b"{\"tool_name\": \"Bash\", \"tool_input\": {\"command\": \"python3 tools/ledger.py \xc3\"}}"
                .to_vec(),
        )
    });
    // A zsh option reading on an approve script is refused before the approval lookup, in
    // place of whatever that lookup answers: here switchboard's "already ran once".
    v.push(Case {
        setup: Some(used_ab),
        documented: Some(
            "option reading refused before the approval lookup (Python: already ran once)",
        ),
        ..case(bash_payload("python3 tools/pay.py 'a''b'"))
    });
    // And a granted approval for the argv the gate read is not spent (Python spends it).
    v.push(Case {
        setup: Some(granted_ab),
        ..case(bash_payload("python3 tools/pay.py 'a''b'"))
    });
    // An approval record holding JSON argv-gate does not read: Python spends it or calls it
    // used; argv-gate says the record is unreadable and leaves it in place.
    let unreadable = "approval record with JSON argv-gate does not read";
    v.push(Case {
        setup: Some(granted_pay_lone_surrogate),
        documented: Some(unreadable),
        untouched: true,
        ..case(bash_payload(PAY))
    });
    v.push(Case {
        setup: Some(used_pay_deep),
        documented: Some(unreadable),
        ..case(bash_payload(PAY))
    });
    v.push(Case {
        documented: Some(unicode),
        ..case(r#"{"tool_name": ["\u2028"]}"#)
    });
    v.push(Case {
        documented: Some(unicode),
        ..case(r#"{"tool_name": "Bash", "tool_input": {"command": ["\u2028"]}}"#)
    });
    v.push(Case {
        documented: Some("non-string agent_type above U+00FF never confirms a --by claim"),
        ..case(
            r#"{"tool_name": "Bash", "agent_type": ["\u4e2d"], "tool_input": {"command": "python3 tools/handoff.py claim H-0001 --by \"['\u4e2d']\""}}"#,
        )
    });
    v
}

fn command_cases() -> Vec<Case> {
    let long_ok = format!("python3 tools/ledger.py \"{}\"", "a".repeat(4096 - 26));
    let long_bad = format!("python3 tools/ledger.py \"{}\"", "a".repeat(4096 - 25));
    let long_wide = format!("python3 tools/ledger.py \"{}\"", "é".repeat(4096 - 26));
    let long_spaces = format!("  {}  ", long_ok);
    let mut cmds: Vec<String> = [
        "python3 tools/ledger.py list", "python3 tools/ledger.py list --due-by 2026-11-30", "ls", "",
        "python3", "python3 ", "python3 -c print(1)", "python3 switchboard/gate.py",
        "python3 tools/../approve A-000000", "bash tools/pay.py", "python tools/ledger.py list",
        "python3 tools/Ledger.py", "python3 tools/ledger.pyc", "python3 tools/missing.py",
        "python3 tools/_boot.py", "python3 ./tools/ledger.py", "\"python3\" tools/ledger.py list",
        "py\"thon\"3 tools/ledger.py", "python3 'tools/ledger.py' x", "python3 tools/\"ledger\".py",
        "   python3 tools/ledger.py   ", "python3 tools/ledger.py list; rm x",
        "python3 tools/ledger.py list && ls", "python3 tools/ledger.py list | cat",
        "python3 tools/ledger.py list > out", "python3 tools/ledger.py list < in",
        "python3 tools/ledger.py `id`", "python3 tools/ledger.py $(id)", "python3 tools/ledger.py list\nls",
        "python3 tools/ledger.py list & ls", "python3 tools/ledger.py list \\",
        "python3 tools/ledger.py list\t--due-by x", "python3 tools/ledger.py x\r",
        "python3 tools/ledger.py x\u{1b}[2K", "python3 tools/ledger.py x\u{7f}", "python3 tools/ledger.py \u{0}",
        "python3 tools/ledger.py \"$HOME\"", "python3 tools/ledger.py 'a b' \"c d\" '' \"\"",
        "python3 tools/ledger.py \"it's\"'\"quoted\"'x", "python3 tools/ledger.py (list)",
        "python3 tools/ledger.py \"unbalanced", "python3 tools/ledger.py 'open", "python3 tools/ledger.py x#y",
        "python3 tools/ledger.py #c", "python3 tools/vendors.py terms *", "python3 tools/vendors.py terms ?",
        "python3 tools/vendors.py terms [a]x", "python3 tools/vendors.py terms ~",
        "python3 tools/vendors.py terms !x", "python3 tools/vendors.py terms ^x", "python3 tools/vendors.py }",
        "python3 tools/vendors.py terms =python3", "python3 tools/vendors.py \"=x\"", "python3 tools/vendors.py k=v",
        "=python3 tools/ledger.py", "python3 tools/vendors.py é 中文 \u{1f642} \u{a0} \u{2028}",
        "python3 tools/pay.py INV-104{1,2} --amount 1840.00", "python3 tools/pay.py INV-{1041..1043}",
        "python3 tools/vendors.py {a..c}", "python3 tools/vendors.py {}", "python3 tools/vendors.py {a}",
        "python3 tools/vendors.py {01..03}", "python3 tools/vendors.py {1,2}{3,4}",
        "python3 tools/vendors.py {1,2};ls", "python3 tools/ledger.py a==ls", "python3 tools/ledger.py a=:=ls",
        "python3 tools/ledger.py 'a''b'", "python3 tools/ledger.py ''''", "python3 tools/ledger.py x''y",
        "python3 tools/pay.py INV-1041 --amount '1840''.00'", "python3 tools/ledger.py --due-by==ls",
        "python3 tools/handoff.py open --from dispatcher --to ledger-clerk --task \"a; b & c | d > e (f)\"",
        "python3 tools/handoff.py open --from dispatcher --to ledger-clerk --task \"Why 4 servers? [3 in contract] {line 6} ~USD 240 #INV-1042 a; b & c | d > e (f)!\"",
        "python3 tools/handoff.py open --task \"USD $240\"", "python3 tools/handoff.py claim H-0001 --by",
        "python3 tools/handoff.py claim H-0001 --by dispatcher", "python3 tools/handoff.py claim H-0001 --by=",
        "python3 tools/handoff.py claim H-0001 --by ledger-clerk", "python3 tools/handoff.py claim --by=x --by y",
        "python3 tools/handoff.py open --from --by", "python3 tools/schedule.py free --from 2026-11-26 --days 3",
        "python3 tools/handoff.py open --from=dispatcher --to x", "python3 tools/handoff.py open --fromage x",
        "python3 tools/pay.py INV-1041 --amount 1840.00",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    cmds.extend([long_ok, long_bad, long_wide, long_spaces]);
    let mut v: Vec<Case> = cmds.iter().map(|c| case(bash_payload(c))).collect();
    for (cmd, agent) in [
        (
            "python3 tools/handoff.py claim H-0001 --by ledger-clerk",
            "ledger-clerk",
        ),
        (
            "python3 tools/handoff.py claim H-0001 --by vendor-scout",
            "ledger-clerk",
        ),
        (
            "python3 tools/handoff.py claim H-0001 --by=vendor-scout",
            "ledger-clerk",
        ),
        (
            "python3 tools/handoff.py open --from dispatcher --to vendor-scout --task x",
            "ledger-clerk",
        ),
        ("python3 tools/handoff.py claim H-0001 --by 'it''s'", "it's"),
        ("python3 tools/handoff.py claim H-0001 --by é", "é"),
        ("python3 tools/handoff.py claim H-0001 --by 中", "中"),
        (
            "python3 tools/schedule.py free --from 2026-11-26 --days 3",
            "calendar-keeper",
        ),
        (
            "python3 tools/pay.py INV-1041 --amount 1840.00",
            "ledger-clerk",
        ),
    ] {
        v.push(case(json::dumps(&bash_as(cmd, Some(agent)))));
    }
    for raw in [
        r#"{"tool_name": "Bash", "agent_type": ["ledger-clerk"], "tool_input": {"command": "python3 tools/handoff.py claim H --by \"['ledger-clerk']\""}}"#,
        r#"{"tool_name": "Bash", "agent_type": 5, "tool_input": {"command": "python3 tools/handoff.py claim H --by 5"}}"#,
        r#"{"tool_name": "Bash", "agent_type": true, "tool_input": {"command": "python3 tools/handoff.py claim H --by True"}}"#,
        r#"{"tool_name": "Bash", "agent_type": "", "agent_id": "x9", "tool_input": {"command": "python3 tools/handoff.py claim H --by unknown-subagent"}}"#,
        r#"{"tool_name": "Bash", "agent_id": "x9", "tool_input": {"command": "python3 tools/handoff.py claim H --by dispatcher"}}"#,
        r#"{"tool_name": "Bash", "agent_type": {"a": "b"}, "tool_input": {"command": "python3 tools/handoff.py claim H --by x"}}"#,
    ] {
        v.push(case(raw));
    }
    v
}

/// Prepares both desks the same way before a case runs.
type Setup = fn(&Path);

fn write_rules(text: &'static str) -> impl Fn(&Path) {
    move |root: &Path| fs::write(root.join("rules/approvals.toml"), text).unwrap()
}

fn rules_cases() -> Vec<Case> {
    let mut v = Vec::new();
    let setups: Vec<(Setup, Option<&'static str>)> = vec![
        (
            |r| fs::remove_file(r.join("rules/approvals.toml")).unwrap(),
            None,
        ),
        (|r| write_rules("")(r), None),
        (|r| write_rules("[tools]\n")(r), None),
        (|r| write_rules("tools = \"x\"\n")(r), None),
        (|r| write_rules("[tools]\nledger = \"allow\"\n")(r), None),
        (|r| write_rules("[tools.ledger]\n")(r), None),
        (
            |r| write_rules("[tools.ledger]\npolicy = \"maybe\"\n")(r),
            None,
        ),
        (|r| write_rules("[tools.ledger]\npolicy = 1\n")(r), None),
        (|r| write_rules("[tools.ledger]\npolicy = true\n")(r), None),
        (
            |r| write_rules("[tools.ledger]\npolicy = \"it's\"\n")(r),
            None,
        ),
        (
            |r| write_rules("[tools.ledger]\npolicy = \"approve\"\n")(r),
            None,
        ),
        (
            |r| write_rules("[tools.ledger]\npolicy = \"approve\"\nreason = \"  \\t \"\n")(r),
            None,
        ),
        (
            |r| {
                write_rules("[tools.ledger]\npolicy = \"approve\"\nreason = \"\\u3000\\u001c\"\n")(
                    r,
                )
            },
            None,
        ),
        (
            |r| write_rules("[tools.ledger]\npolicy = \"approve\"\nreason = 5\n")(r),
            None,
        ),
        (
            |r| write_rules("[tools.ledger]\npolicy = \"deny\"\n")(r),
            None,
        ),
        (
            |r| write_rules("[tools.ledger]\npolicy = \"deny\"\nreason = \"  closed today \"\n")(r),
            None,
        ),
        (
            |r| write_rules("[tools.ledger]\npolicy = \"deny\"\nreason = false\n")(r),
            None,
        ),
        (|r| write_rules("[tools.ledger.policy]\nx = 1\n")(r), None),
        (
            |r| write_rules("[tools.pay]\npolicy = \"x\"\n[tools.ledger]\npolicy = \"allow\"\n")(r),
            None,
        ),
        (
            |r| write_rules("[tools.ledger]\npolicy = \"allow\"\n[tools.pay]\npolicy = \"x\"\n")(r),
            None,
        ),
        (
            |r| write_rules("[tools.\"ledger\"]\npolicy = 'allow' # ok\n")(r),
            None,
        ),
        (
            |r| write_rules("[ tools . ledger ]\npolicy=\"allow\"\r\n")(r),
            None,
        ),
        (
            |r| write_rules("[tools.ledger]\r\npolicy = \"allow\"\r\n")(r),
            None,
        ),
        (
            |r| write_rules("[tools.ledger]\rpolicy = \"allow\"\r")(r),
            None,
        ),
        (|r| write_rules("this is = not [valid")(r), None),
        (
            |r| write_rules("[tools.ledger]\n[tools.ledger]\npolicy = \"allow\"\n")(r),
            None,
        ),
        (
            |r| write_rules("[tools.ledger]\npolicy = \"allow\"\npolicy = \"deny\"\n")(r),
            None,
        ),
        (
            |r| write_rules("\u{feff}[tools.ledger]\npolicy = \"allow\"\n")(r),
            None,
        ),
        (
            |r| write_rules("[tools.ledger]\npolicy = \"allow\" x\n")(r),
            None,
        ),
        (
            |r| write_rules("tools.ledger.policy = \"allow\"\n")(r),
            None,
        ),
        (
            |r| {
                fs::write(
                    r.join("rules/approvals.toml"),
                    b"[tools.ledger]\npolicy = \"\xff\"\n",
                )
                .unwrap()
            },
            None,
        ),
        (
            |r| {
                fs::remove_file(r.join("rules/approvals.toml")).unwrap();
                fs::create_dir(r.join("rules/approvals.toml")).unwrap();
            },
            None,
        ),
        (
            |r| {
                fs::remove_dir_all(r.join("rules")).unwrap();
                fs::write(r.join("rules"), "x").unwrap();
            },
            None,
        ),
        (
            |r| write_rules("[tools.ledger]\npolicy = \"\\u2028\"\n")(r),
            Some("rules error that reprs a value above U+00FF: same deny, the character unescaped"),
        ),
        (
            |r| write_rules("[tools.\"\\u2028\"]\n[tools.\"\\u2028\"]\n")(r),
            Some("tomllib error that reprs a key above U+00FF: same deny, the character unescaped"),
        ),
        (
            |r| write_rules("[tools.ledger]\npolicy = \"allow\"\nnote = [1, 2]\n")(r),
            Some("TOML outside the subset argv-gate reads (an array), so every script is denied"),
        ),
        (
            |r| write_rules("[tools.ledger]\npolicy = \"allow\"\nsince = 2026-12-12\n")(r),
            Some("TOML outside the subset argv-gate reads (a date), so every script is denied"),
        ),
    ];
    for (setup, documented) in setups {
        for cmd in [
            "python3 tools/ledger.py list",
            "python3 tools/pay.py INV-1 --amount 1.00",
            "ls",
        ] {
            v.push(Case {
                setup: Some(setup),
                documented,
                ..case(bash_payload(cmd))
            });
        }
    }
    let fs_setups: Vec<fn(&Path)> = vec![
        |r| {
            fs::remove_dir_all(r.join("state")).unwrap();
            fs::write(r.join("state"), "x").unwrap();
        },
        |r| fs::create_dir(r.join("state/STOP")).unwrap(),
        |r| std::os::unix::fs::symlink(r.join("nowhere"), r.join("state/STOP")).unwrap(),
        |r| fs::create_dir(r.join("state/gate.jsonl")).unwrap(),
        |r| {
            fs::remove_file(r.join("tools/ledger.py")).unwrap();
            fs::create_dir(r.join("tools/ledger.py")).unwrap();
        },
        |r| {
            fs::remove_file(r.join("tools/ledger.py")).unwrap();
            std::os::unix::fs::symlink(r.join("tools/vendors.py"), r.join("tools/ledger.py"))
                .unwrap();
        },
        |r| {
            fs::remove_file(r.join("tools/ledger.py")).unwrap();
            std::os::unix::fs::symlink(r.join("nowhere"), r.join("tools/ledger.py")).unwrap();
        },
        |r| fs::remove_dir_all(r.join("state")).unwrap(),
        |r| {
            fs::create_dir_all(r.join("state/approvals")).unwrap();
            fs::write(r.join("state/approvals/pending"), "x").unwrap();
        },
    ];
    for setup in fs_setups {
        for p in [
            bash_payload("python3 tools/ledger.py list"),
            bash_payload("python3 tools/pay.py INV-1 --amount 1.00"),
            json::dumps(&tool("Read")),
        ] {
            v.push(Case {
                setup: Some(setup),
                ..case(p)
            });
        }
    }
    v
}

fn new_tally() -> Tally {
    Tally {
        same: 0,
        brace: 0,
        option: 0,
        toml: 0,
        documented: Vec::new(),
    }
}

fn report(name: &str, t: &Tally) {
    eprintln!(
        "parity {name}: {} identical, {} brace message, {} zsh option readings (FINDINGS.md), {} tomllib error text, {} documented",
        t.same,
        t.brace,
        t.option,
        t.toml,
        t.documented.len()
    );
    for d in &t.documented {
        eprintln!("  documented: {d}");
    }
}

fn parallel(sb: &Switchboard, cases: Vec<Case>) -> Tally {
    let workers = std::thread::available_parallelism()
        .map_or(4, |n| n.get())
        .min(10);
    let tallies: Vec<Tally> = std::thread::scope(|s| {
        let cases = &cases;
        (0..workers)
            .map(|w| {
                s.spawn(move || {
                    let mine: Vec<&Case> = cases.iter().skip(w).step_by(workers).collect();
                    let mut t = new_tally();
                    for c in mine {
                        run_cases(sb, std::slice::from_ref(c), &mut t);
                    }
                    t
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect()
    });
    let mut t = new_tally();
    for x in tallies {
        t.same += x.same;
        t.brace += x.brace;
        t.option += x.option;
        t.toml += x.toml;
        t.documented.extend(x.documented);
    }
    t
}

#[test]
fn hook_answers_audit_lines_and_records_match_the_python_gate() {
    let Some(sb) = switchboard() else { return };
    eprintln!(
        "switchboard at {} (commit {}, pinned {PINNED})",
        sb.dir.display(),
        sb.commit()
    );
    let mut all: Vec<Case> = payload_cases();
    all.extend(command_cases());
    all.extend(rules_cases());
    let n = all.len();
    let t = parallel(&sb, all);
    report(&format!("hand-written corpus ({n} payloads)"), &t);
    // Lone surrogate, nesting past 512, five renderings above U+00FF (agent text, requested_by,
    // tool name, command, a --by claim), two invalid UTF-8 payloads, one option reading in
    // place of an approval answer, two unreadable approval records, and three rules files:
    // two outside the TOML subset, one whose error reprs a value above U+00FF. Each rules file
    // is seen by the ledger and the pay command (`ls` is refused before the rules are read):
    // 2 + 5 + 2 + 1 + 2 + 3 * 2 = 18. The duplicate table whose key holds U+2028 is counted
    // under "tomllib error text": both deny with the TOML prefix.
    assert_eq!(
        t.documented.len(),
        18,
        "every documented difference is expected"
    );
}

#[test]
fn generated_commands_match_the_python_gate() {
    let Some(sb) = switchboard() else { return };
    let n = env_u64("ARGV_GATE_PARITY_N", 400) as usize;
    let mut rng = Rng(env_u64("ARGV_GATE_FUZZ_SEED", 20_261_212) ^ 0x9a7);
    let cases: Vec<Case> = (0..n)
        .map(|_| case(bash_payload(&common::commands::generate(&mut rng))))
        .collect();
    let t = parallel(&sb, cases);
    report(&format!("generated corpus ({n} commands)"), &t);
    assert!(t.documented.is_empty());
}

#[test]
fn approval_lifecycle_matches_the_python_gate() {
    let Some(sb) = switchboard() else { return };
    let (py, rs) = (Desk::new(), Desk::new());
    let pay = bash_payload(PAY);
    let steps: Vec<String> = vec![
        pay.clone(),
        pay.clone(),
        "GRANT".into(),
        pay.clone(),
        pay.clone(),
        bash_payload("python3 tools/pay.py INV-1041 --amount 18400.00"),
        json::dumps(&bash_as(PAY, Some("ledger-clerk"))),
        "FORGE".into(),
        bash_payload("python3 tools/pay.py INV-1042 --amount 960.00"),
    ];
    let mut aid = String::new();
    for (i, step) in steps.iter().enumerate() {
        match step.as_str() {
            "GRANT" => {
                sb.approve(&py.root, &aid);
                sb.approve(&rs.root, &aid);
            }
            "FORGE" => {
                // A used record under the id of INV-1042 that names other arguments.
                let id = argv_gate::approvals::fingerprint(
                    "pay",
                    &["INV-1042".into(), "--amount".into(), "960.00".into()],
                );
                for d in [&py, &rs] {
                    fs::write(
                        d.root.join(format!("state/approvals/used/{id}.json")),
                        "{\"id\": \"x\", \"tool\": \"pay\", \"args\": [\"other\"]}\n",
                    )
                    .unwrap();
                }
            }
            payload => {
                let po = sb.gate(&py.root, payload.as_bytes());
                let ro = run_hook_binary(&rs.root, payload.as_bytes());
                assert_eq!(po, ro, "step {i}");
                if i == 0 {
                    aid = list_json(&py.root.join("state/approvals/pending"))[0]
                        .trim_end_matches(".json")
                        .to_string();
                }
            }
        }
        assert_eq!(
            records(&py.root),
            records(&rs.root),
            "records after step {i}"
        );
    }
    compare_audit(&py.root, &rs.root, Verdict::Same, "lifecycle");
    eprintln!(
        "parity approval lifecycle: {} steps identical, records equal after every step",
        steps.len()
    );
}

#[test]
fn one_desk_shared_by_both_gates() {
    let Some(sb) = switchboard() else { return };
    let d = Desk::new();
    let pay = bash_payload(PAY);
    let asked = sb.gate(&d.root, pay.as_bytes());
    assert!(asked.contains("Approval required"));
    let aid = list_json(&d.root.join("state/approvals/pending"))[0]
        .trim_end_matches(".json")
        .to_string();
    // argv-gate sees the request Python made, and does not duplicate it.
    assert_eq!(run_hook_binary(&d.root, pay.as_bytes()), asked);
    sb.approve(&d.root, &aid);
    // argv-gate spends the approval Python's ./approve granted; Python then sees it used.
    let spent = run_hook_binary(&d.root, pay.as_bytes());
    assert!(spent.contains("used now and gone"), "{spent}");
    let again = sb.gate(&d.root, pay.as_bytes());
    assert!(again.contains("already ran once"), "{again}");
    assert_eq!(run_hook_binary(&d.root, pay.as_bytes()), again);
    let lines = audit(&d.root);
    assert_eq!(lines.len(), 5);
    for l in &lines {
        assert!(json::parse(l).is_ok(), "{l}");
    }
    let used = fs::read_to_string(d.root.join(format!("state/approvals/used/{aid}.json"))).unwrap();
    assert!(
        used.contains("\"used_at\"") && used.contains("\"granted_by\": \"parity\""),
        "{used}"
    );
    eprintln!(
        "shared desk: Python asked, Python approved, argv-gate spent it, both refuse the repeat"
    );
}

/// Every input in FINDINGS.md's two tables: switchboard's gate allows it, argv-gate refuses
/// it with the reason for that option. The inputs zsh leaves alone stay allowed by both,
/// except the ones argv-gate's wider `=` rule refuses on purpose.
#[test]
fn findings_inputs_against_both_gates() {
    let Some(sb) = switchboard() else { return };
    let rc = argv_gate::gate::RC_QUOTES_REASON;
    let eq = argv_gate::gate::MAGIC_EQUAL_REASON;
    let allowed = "tools/ledger.py is allowed";
    let rows: &[(&str, Option<&str>)] = &[
        ("python3 tools/ledger.py 'a''b'", Some(rc)),
        ("python3 tools/ledger.py ''''", Some(rc)),
        ("python3 tools/ledger.py x'''y'", Some(rc)),
        ("python3 tools/ledger.py''''", Some(rc)),
        ("python3 tools/ledger.py a==ls", Some(eq)),
        ("python3 tools/ledger.py --by==ls", Some(eq)),
        ("python3 tools/ledger.py a=:=ls", Some(eq)),
        ("python3 tools/ledger.py a:==ls", Some(eq)),
        (r#"python3 tools/ledger.py a=""=ls"#, Some(eq)),
        ("python3 tools/ledger.py a==b", Some(eq)),
        // Wider than zsh on purpose: any unquoted `==`.
        ("python3 tools/ledger.py a=b==ls", Some(eq)),
        (r#"python3 tools/ledger.py a="x"==ls"#, Some(eq)),
        // A quoted ':' separates too: found by the exhaustive short-word search.
        (r#"python3 tools/ledger.py a=":"=ls"#, Some(eq)),
        ("python3 tools/ledger.py a=':'=ls", Some(eq)),
        (r#"python3 tools/ledger.py a="x:"=ls"#, Some(eq)),
        // zsh leaves these alone, and both gates allow them.
        ("python3 tools/ledger.py a=x=ls", None),
        (r#"python3 tools/ledger.py "a="=ls"#, None),
        (r#"python3 tools/ledger.py a"="=ls"#, None),
        ("python3 tools/ledger.py a='='ls", None),
        (r#"python3 tools/ledger.py a="=ls""#, None),
    ];
    for (cmd, refused) in rows {
        let (py, rs) = (Desk::new(), Desk::new());
        let payload = bash_payload(cmd);
        let (pd, pr) = decision(&sb.gate(&py.root, payload.as_bytes()));
        let (rd, rr) = decision(&run_hook_binary(&rs.root, payload.as_bytes()));
        assert_eq!(
            (pd.as_str(), pr.as_str()),
            ("allow", allowed),
            "switchboard on {cmd}"
        );
        match refused {
            Some(reason) => assert_eq!((rd.as_str(), rr.as_str()), ("deny", *reason), "{cmd}"),
            None => assert_eq!((rd.as_str(), rr.as_str()), ("allow", allowed), "{cmd}"),
        }
    }
    eprintln!(
        "findings: {} inputs, switchboard allows every one, argv-gate as documented",
        rows.len()
    );
}

/// Under a UTF-8 locale Python decodes stdin strictly, and both gates give the same answer
/// to invalid UTF-8, unless Python's UTF-8 mode is on: it is the default from Python 3.15
/// (PEP 686), and then stdin decodes with surrogateescape under any locale, so Python reads
/// the bytes and argv-gate refuses them. The test asks that Python which case applies.
/// Runs where `locale -a` lists en_US.UTF-8 (macOS does; a Linux runner may not, and then
/// this says so and stops).
#[test]
fn invalid_utf8_under_a_utf8_locale_matches() {
    let Some(sb) = switchboard() else { return };
    let listed = Command::new("locale")
        .arg("-a")
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .any(|l| l == "en_US.UTF-8")
        })
        .unwrap_or(false);
    if !listed {
        eprintln!("en_US.UTF-8 is not installed here; the locale case is not run");
        return;
    }
    let utf8_mode = {
        let probe = Desk::new();
        let mut cmd = Command::new(&sb.python);
        cmd.args(["-c", "import sys; print(sys.flags.utf8_mode)"]);
        sb.env(&mut cmd, &probe.root);
        cmd.env("LC_ALL", "en_US.UTF-8");
        let out = cmd.output().unwrap();
        String::from_utf8_lossy(&out.stdout).trim() == "1"
    };
    for stdin in [
        b"{\"tool_name\": \"Read\", \"x\": \"\xff\"}".to_vec(),
        b"{\"tool_name\": \"Bash\", \"tool_input\": {\"command\": \"python3 tools/ledger.py \xc3\"}}"
            .to_vec(),
    ] {
        let (py, rs) = (Desk::new(), Desk::new());
        let po = sb.gate_env(&py.root, &stdin, &[("LC_ALL", "en_US.UTF-8")]);
        let ro = run_hook_binary(&rs.root, &stdin);
        assert_eq!(decision(&ro).1, "Gate error, denied: UnicodeDecodeError");
        if utf8_mode {
            assert_eq!(decision(&po).0, "allow", "{po}");
        } else {
            assert_eq!(po, ro);
        }
    }
    if utf8_mode {
        eprintln!(
            "invalid UTF-8 under LC_ALL=en_US.UTF-8: Python's UTF-8 mode is on, Python reads it, argv-gate denies (documented)"
        );
    } else {
        eprintln!("invalid UTF-8 under LC_ALL=en_US.UTF-8: both gates deny with the same answer");
    }
}
