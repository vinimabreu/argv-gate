//! The gate against the real shells.
//!
//! A seeded generator builds `python3 tools/<script>.py <args>` commands weighted toward
//! quotes, braces, tilde, globs, `=`, `#`, `!`, `^`, spaces and non-ASCII text. Every one the
//! gate ALLOWS goes through bash and zsh with `python3` replaced by `printf '%s\0'`; the argv
//! the shell prints must equal the argv the gate read. Refused commands never reach a shell.
//!
//! `ARGV_GATE_FUZZ_N` (allowed commands per run, default 3000) and `ARGV_GATE_FUZZ_SEED`
//! change the run. A divergence fails the test with a minimized repro.

mod common;

use argv_gate::oracle::{self, Outcome, Safety, Shell};
use common::commands::generate;
use common::*;
use std::path::{Path, PathBuf};

/// The default seed. Any other run is reproducible from the seed it prints.
pub const DEFAULT_SEED: u64 = 20_261_212;

fn shells_or_skip() -> Option<Vec<(Shell, PathBuf)>> {
    let shells: Vec<_> = [Shell::Bash, Shell::Zsh]
        .into_iter()
        .filter_map(|s| s.find().map(|p| (s, p)))
        .collect();
    if shells.len() < 2 {
        skip("bash and zsh in /bin or /usr/bin");
        return None;
    }
    Some(shells)
}

fn version(shell: &PathBuf) -> String {
    let out = std::process::Command::new(shell)
        .arg("--version")
        .env_clear()
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    out.lines().next().unwrap_or("").to_string()
}

/// The desk the generated commands run against: switchboard's rules and scripts.
fn allowed_argv(desk: &Desk, cmd: &str) -> Option<Vec<String>> {
    let d = desk.eval(&bash(cmd));
    if d.allow { d.argv } else { None }
}

struct Divergence {
    shell: &'static str,
    command: String,
    gate: Vec<String>,
    shell_saw: Outcome,
}

fn diverges(
    desk: &Desk,
    shell: &Path,
    options: &[&str],
    cmd: &str,
) -> Option<(Vec<String>, Outcome)> {
    let argv = allowed_argv(desk, cmd)?;
    // The oracle checks the command again before any shell sees it.
    let out = oracle::run_with_options(shell, options, cmd, Safety::Allowed).ok()?;
    if oracle::agrees(&argv[1..], &out) {
        None
    } else {
        Some((argv, out))
    }
}

/// Greedy one-character deletion while the gate still allows it and the shell still disagrees.
/// Every candidate goes through the gate and the oracle's own check before a shell sees it.
fn minimize(desk: &Desk, shell: &Path, options: &[&str], cmd: &str) -> String {
    let mut best = cmd.to_string();
    let mut budget = 2000;
    'outer: loop {
        // Try dropping one character, then two adjacent ones (a quote pair like '' or "").
        let bounds: Vec<usize> = best
            .char_indices()
            .map(|(i, _)| i)
            .chain([best.len()])
            .collect();
        for width in [1, 2] {
            for k in (0..bounds.len().saturating_sub(width)).rev() {
                if budget == 0 {
                    break 'outer;
                }
                budget -= 1;
                let candidate = format!("{}{}", &best[..bounds[k]], &best[bounds[k + width]..]);
                if diverges(desk, shell, options, &candidate).is_some() {
                    best = candidate;
                    continue 'outer;
                }
            }
        }
        break;
    }
    best
}

/// Run the generated corpus through the shells; returns (generated, allowed, divergences).
fn run_corpus(
    seed: u64,
    n_allowed: usize,
    shells: &[(Shell, PathBuf)],
    options: &[&str],
) -> (usize, Vec<String>, Vec<Divergence>) {
    let desk = Desk::new();
    let mut rng = Rng(seed);
    let mut generated = 0;
    let mut allowed: Vec<(String, Vec<String>)> = Vec::new();
    while allowed.len() < n_allowed {
        let cmd = generate(&mut rng);
        generated += 1;
        if let Some(argv) = allowed_argv(&desk, &cmd) {
            allowed.push((cmd, argv));
        }
        assert!(
            generated < n_allowed * 50 + 1000,
            "generator stopped producing allowed commands"
        );
    }
    let workers = std::thread::available_parallelism()
        .map_or(4, |n| n.get())
        .min(12);
    let divergences: Vec<Divergence> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|w| {
                let allowed = &allowed;
                s.spawn(move || {
                    let mut found = Vec::new();
                    for (cmd, argv) in allowed.iter().skip(w).step_by(workers) {
                        for (shell, path) in shells {
                            let out = oracle::run_with_options(path, options, cmd, Safety::Allowed)
                                .expect("an allowed command passes the oracle's check");
                            if !oracle::agrees(&argv[1..], &out) {
                                found.push(Divergence {
                                    shell: shell.name(),
                                    command: cmd.clone(),
                                    gate: argv.clone(),
                                    shell_saw: out,
                                });
                            }
                        }
                    }
                    found
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    });
    let mut reports = Vec::new();
    for d in &divergences {
        let path = &shells.iter().find(|(s, _)| s.name() == d.shell).unwrap().1;
        let small = minimize(&desk, path, options, &d.command);
        let (gate_small, shell_small) = diverges(&desk, path, options, &small)
            .map(|(g, o)| (g, oracle::show_outcome(&o)))
            .unwrap_or_default();
        reports.push(format!(
            "{} {}: {:?}\n  gate read  {:?}\n  shell gave {}\n  minimized  {:?}\n  gate read  {:?}\n  shell gave {}",
            d.shell,
            options.join(" "),
            d.command,
            &d.gate[1..],
            oracle::show_outcome(&d.shell_saw),
            small,
            gate_small.get(1..).unwrap_or(&[]),
            shell_small
        ));
    }
    (generated, reports, divergences)
}

#[test]
fn allowed_commands_read_the_same_in_bash_and_zsh() {
    let Some(shells) = shells_or_skip() else {
        return;
    };
    let seed = env_u64("ARGV_GATE_FUZZ_SEED", DEFAULT_SEED);
    let n = env_u64("ARGV_GATE_FUZZ_N", 3000) as usize;
    let started = std::time::Instant::now();
    let (generated, reports, _) = run_corpus(seed, n, &shells, &[]);
    eprintln!(
        "shell differential: seed {seed}, {generated} generated, {n} allowed and run in each of {} ({:.1}s), {} divergences",
        shells
            .iter()
            .map(|(_, p)| version(p))
            .collect::<Vec<_>>()
            .join(" | "),
        started.elapsed().as_secs_f64(),
        reports.len()
    );
    assert!(
        reports.is_empty(),
        "the shell read allowed commands differently:\n{}",
        reports.join("\n")
    );
}

/// Shell options that change how a plain quoted word reads. The gate does not control the
/// options of the shell that runs a command (Claude Code 2.1.346 turns these two off in its
/// Bash tool shell; another runner may not), so each one is probed. `ARGV_GATE_PROBE`
/// replaces the list for a wider sweep: entries separated by `;`, each a shell name and its
/// options, for example `zsh -o EXTENDED_GLOB;bash -O extglob`.
const PROBE: &str = "zsh -o RC_QUOTES;zsh -o MAGIC_EQUAL_SUBST";

#[test]
fn allowed_commands_read_the_same_under_options_that_change_quoting() {
    let Some(shells) = shells_or_skip() else {
        return;
    };
    let seed = env_u64("ARGV_GATE_FUZZ_SEED", DEFAULT_SEED) ^ 0x0b7;
    let n = env_u64("ARGV_GATE_PROBE_N", 800) as usize;
    let list = std::env::var("ARGV_GATE_PROBE").unwrap_or_else(|_| PROBE.to_string());
    let mut all = Vec::new();
    for entry in list.split(';').map(str::trim).filter(|e| !e.is_empty()) {
        let mut words = entry.split_whitespace();
        let name = words.next().unwrap();
        let options: Vec<&str> = words.collect();
        let shell: Vec<(Shell, PathBuf)> = shells
            .iter()
            .filter(|(s, _)| s.name() == name)
            .cloned()
            .collect();
        assert_eq!(shell.len(), 1, "unknown shell in probe entry {entry:?}");
        let (generated, reports, _) = run_corpus(seed, n, &shell, &options);
        eprintln!(
            "{entry}: seed {seed}, {generated} generated, {n} allowed and run, {} divergences",
            reports.len()
        );
        all.extend(reports);
    }
    assert!(
        all.is_empty(),
        "allowed commands read differently:\n{}",
        all.join("\n")
    );
}

/// Tokens for the exhaustive search over short words: `=`, `:`, `x` and `ls` unquoted, in
/// single quotes and in double quotes, the quoted pairs `x:` and `:x`, empty quotes, and an
/// unquoted `=ls`. Two single-quoted tokens side by side give the RC_QUOTES shapes (`''''`,
/// `'x''x'`). The random generator never produced a quoted `:` after an `=`; this search
/// found that family, and covers it now.
const SHORT_WORD_TOKENS: [&str; 19] = [
    "=", ":", "x", "ls", "=ls", "'='", "':'", "'x'", "'ls'", "'x:'", "':x'", "''", "\"=\"",
    "\":\"", "\"x\"", "\"ls\"", "\"x:\"", "\":x\"", "\"\"",
];

/// The shells and options every short word runs under.
const SHORT_WORD_RUNS: [(Shell, &[&str]); 4] = [
    (Shell::Bash, &[]),
    (Shell::Zsh, &[]),
    (Shell::Zsh, &["-o", "RC_QUOTES"]),
    (Shell::Zsh, &["-o", "MAGIC_EQUAL_SUBST"]),
];

#[test]
fn every_short_word_reads_the_same_in_every_shell_and_option() {
    if shells_or_skip().is_none() {
        return;
    }
    let max_tokens = env_u64("ARGV_GATE_SHORT_WORD_TOKENS", 4) as u32;
    let desk = Desk::new();
    let base = "python3 tools/ledger.py";
    // Every word of 1 to max_tokens tokens that the gate allows on its own.
    let mut words: Vec<String> = Vec::new();
    let mut generated = 0usize;
    let n = SHORT_WORD_TOKENS.len();
    for len in 1..=max_tokens {
        for mut k in 0..n.pow(len) {
            let mut word = String::new();
            for _ in 0..len {
                word.push_str(SHORT_WORD_TOKENS[k % n]);
                k /= n;
            }
            generated += 1;
            if allowed_argv(&desk, &format!("{base} {word}")).is_some() {
                words.push(word);
            }
        }
    }
    // What the MAGIC_EQUAL_SUBST refusal asks for, "put that part in quotes", applied to the
    // refused words: each must be allowed, and is checked below like the rest.
    let short_allowed = words.len();
    for word in [
        "a='=ls'",
        "'a==ls'",
        "--by='=ls'",
        "a=\":=ls\"",
        "a=':=ls'",
        "a=:'=ls'",
        "a=\"x:=ls\"",
    ] {
        assert!(
            allowed_argv(&desk, &format!("{base} {word}")).is_some(),
            "the quoted form is refused: {word}"
        );
        words.push(word.to_string());
    }
    // Allowed words run 64 to a command (each word is its own argument, and both options act
    // on one argument at a time). A batch that disagrees is rerun one word at a time.
    let batches: Vec<&[String]> = words.chunks(64).collect();
    let runs: Vec<(String, PathBuf, &[&str])> = SHORT_WORD_RUNS
        .iter()
        .map(|(s, o)| {
            let label = if o.is_empty() {
                s.name().to_string()
            } else {
                format!("{} {}", s.name(), o.join(" "))
            };
            (label, s.find().unwrap(), *o)
        })
        .collect();
    let workers = std::thread::available_parallelism()
        .map_or(4, |n| n.get())
        .min(12);
    let reports: Vec<String> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|w| {
                let (batches, runs, desk) = (&batches, &runs, &desk);
                s.spawn(move || {
                    let mut found = Vec::new();
                    for batch in batches.iter().skip(w).step_by(workers) {
                        let cmd = format!("{base} {}", batch.join(" "));
                        let argv = allowed_argv(desk, &cmd).expect("a batch of allowed words");
                        for (label, path, options) in runs {
                            let out =
                                oracle::run_with_options(path, options, &cmd, Safety::Allowed)
                                    .expect("an allowed command passes the oracle's check");
                            if oracle::agrees(&argv[1..], &out) {
                                continue;
                            }
                            for word in batch.iter() {
                                let one = format!("{base} {word}");
                                if let Some((gate, out)) = diverges(desk, path, options, &one) {
                                    found.push(format!(
                                        "{label}: {word}  gate read {:?}  shell gave {}",
                                        &gate[2..],
                                        oracle::show_outcome(&out)
                                    ));
                                }
                            }
                        }
                    }
                    found
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    });
    eprintln!(
        "short words: {generated} words of 1 to {max_tokens} tokens over {n}, {short_allowed} allowed, plus {} quoted rewrites of refused ones, run in {}: {} divergences",
        words.len() - short_allowed,
        runs.iter()
            .map(|(l, _, _)| l.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        reports.len()
    );
    assert!(
        reports.is_empty(),
        "allowed words read differently:\n{}",
        reports.join("\n")
    );
}
