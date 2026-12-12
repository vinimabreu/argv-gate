//! `argv-gate`              hook mode: PreToolUse payload on stdin, decision on stdout
//! `argv-gate replay FILE`  send a gate.jsonl back through bash and zsh

use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "usage: argv-gate                 (PreToolUse hook: payload on stdin)
       argv-gate replay <gate.jsonl>
       argv-gate --version";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.as_slice() {
        [] => argv_gate::hook::main_hook(),
        [cmd, path] if cmd == "replay" => argv_gate::replay::main_replay(Path::new(path)),
        [flag] if flag == "--version" => {
            println!("argv-gate {}", env!("CARGO_PKG_VERSION"));
            0
        }
        _ => {
            eprintln!("{USAGE}");
            2
        }
    };
    ExitCode::from(code as u8)
}
