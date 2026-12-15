# argv-gate

**switchboard's tool-call gate as one Rust binary: a drop-in on the same rules and state files, and a test suite that runs the commands it allows through real bash and zsh to check it reads them the way they do.**

![CI](https://github.com/vinimabreu/argv-gate/actions/workflows/ci.yml/badge.svg)
![rust](https://img.shields.io/badge/rust-std%20only-orange)
![crates](https://img.shields.io/badge/crates-none-brightgreen)
![license](https://img.shields.io/badge/license-MIT-lightgrey)

![A brace command refused with both readings named, the shell differential at 0 divergences, two zsh option readings refused, argv-gate replay on a session log, and the startup numbers](assets/argv-gate.gif)

Every number and line of output in that animation was captured from this repository: the release binary's answers to hook payloads and `argv-gate replay` on the log they wrote, `cargo test` (the shell differential at its default 3,000 commands and at `ARGV_GATE_FUZZ_N=50000`), `src/oracle.rs` for how zsh reads the two option cases, and [bench/RESULTS.md](bench/RESULTS.md) for startup. The option list for Claude Code 2.1.346 was read from its Bash tool's own process. Video: [assets/argv-gate.mp4](assets/argv-gate.mp4).

[switchboard](https://github.com/vinimabreu/switchboard) decides every Claude Code tool call in code, for the dispatcher and every subagent, through a PreToolUse hook. Its gate is Python, so every tool call starts an interpreter. argv-gate is that gate rebuilt as a single binary. It reads the same `rules/approvals.toml`, writes the same `state/` files and gives the same answers, character for character, apart from the differences listed below. Each of those is a refusal, extra information, a difference in how a value or an error message is printed, or, with `CLAUDE_PROJECT_DIR` unset, which directory counts as the desk. switchboard's `./approve` and `./kill` keep working on a desk that argv-gate guards.

The gate's whole job is to know what argv a command becomes. argv-gate allows a Bash command only when it can say exactly which arguments the script will receive, and logs that argv. The test suite runs generated commands the gate allows through real bash and zsh and compares the argvs, and `argv-gate replay` does the same for a session's log. That test found two cases, in switchboard's gate too, where a zsh option changes the reading: [FINDINGS.md](FINDINGS.md).

## Why Rust, and why std only

- **Startup.** A hook runs before every tool call. The binary answers in about 2.7 ms against 26 ms for the Python gate on the same machine (measured below), and it does not depend on which `python3` happens to be on the PATH Claude Code uses.
- **No dependencies.** The gate is the permission authority, so its supply chain is part of what it guards. Cargo.toml has no `[dependencies]` and no `[dev-dependencies]`, and there is no `build.rs`. The JSON reader and writer, the TOML subset reader, SHA-256, the POSIX `shlex` splitter and UTC formatting are written here, each with its own tests and a differential test against Python's own `json`, `tomllib`, `hashlib`, `shlex` and `datetime`.
- **Fail closed.** Anything the parsers do not understand is a deny. TOML outside the subset, a JSON string with a lone surrogate, nesting deeper than 512 levels: argv-gate refuses them rather than risk reading them differently from Python.

## Drop-in

```bash
git clone https://github.com/vinimabreu/argv-gate && cd argv-gate
cargo build --release
install target/release/argv-gate /usr/local/bin/    # any directory on the PATH Claude Code uses
```

In the desk's `.claude/settings.json`, replace the Python command with:

```json
"command": "cd \"$CLAUDE_PROJECT_DIR\" && argv-gate || exit 2"
```

The contract is the same as switchboard's: the binary always exits 0 with its decision as JSON, and if it cannot start at all, `|| exit 2` makes Claude Code block the call.

## How it fits together

```mermaid
flowchart LR
    CC[Claude Code<br/>dispatcher and subagents] -- PreToolUse payload --> G{{argv-gate}}
    G -- reads --> R[rules/approvals.toml]
    G -- checks --> S[state/STOP]
    G -- pending, granted, used --> A[(state/approvals)]
    G -- one line per call,<br/>with agent_id and argv --> L[(state/gate.jsonl)]
    P[person] -- ./approve --> A
    L -- argv-gate replay --> O[bash and zsh,<br/>printf oracle]
```

| Piece | File | What it does |
|---|---|---|
| Hook | `src/hook.rs` | Reads the payload, decides, appends the audit line, prints the answer. A failure to write the audit line is a deny. |
| Decisions | `src/gate.rs` | switchboard's checks in switchboard's order, with its reason strings. |
| Brace message | `src/brace.rs` | When an unquoted `{` is the only problem, the refusal names what the shell would have passed. |
| Rules | `src/rules.rs`, `src/toml.rs` | The same validation and error messages as `rules.py`, on a TOML 1.0 subset that follows `tomllib` (Python 3.11 to 3.14) statement by statement. |
| Approvals | `src/approvals.rs` | Same fingerprint, same JSON files written with a temp file and an atomic rename, spent by an atomic rename from `granted/` to `used/`. |
| Shell oracle | `src/oracle.rs` | Runs a command in bash or zsh with `python3` swapped for `printf '%s\0'`, so the shell prints the argv it built and nothing else runs. |
| Replay | `src/replay.rs` | `argv-gate replay state/gate.jsonl`. |

### What the gate decides

The same table as switchboard's, plus two rows.

| Call | Decision |
|---|---|
| `state/STOP` exists | deny, everything |
| `Read`, `Glob`, `Grep`, `TodoWrite` | allow |
| `Agent` / `Task` (delegation) | allow |
| `Bash`: exactly `python3 tools/<name>.py <args>` | look up `rules/approvals.toml` |
| `Bash` with `$`, a backtick, a backslash or a control character anywhere | deny |
| `Bash` with `; & \| < > ( ) * ? [ ] { } ~ # ! ^` outside quotes | deny |
| `Bash` longer than 4,096 characters | deny |
| An argument that starts with `=` | deny (zsh replaces `=name` with a path) |
| **New:** two single-quoted strings back to back, `'a''b'` | deny (zsh with `RC_QUOTES` reads `a'b`) |
| **New:** an unquoted `=` right after another `=`, or after a `:` that follows an earlier `=` in the same word (`--by==ls`, `a=:=ls`; `a:=b` stays allowed) | deny (zsh with `MAGIC_EQUAL_SUBST` expands it) |
| `tools/handoff.py` with `--by` or `--from` naming someone other than the caller | deny |
| An approval id that matches but was granted for other arguments | deny |
| `Write`, `Edit`, web tools, anything else | deny |
| A rules file that is missing, invalid, or outside the TOML subset | deny every script until it is fixed |
| The gate fails, or cannot write its audit log | deny |
| The binary cannot start | `\|\| exit 2`, and Claude Code blocks the call |

## The differential method

A command is allowed only when the gate can name its argv. The shell differential test checks that claim against the shells themselves:

1. A seeded generator (splitmix64, no crates) builds `python3 tools/<script>.py ...` commands full of quotes, Unicode, `=`, `:`, and every special character inside and outside quotes.
2. Each command goes through the real gate. Only the ones it **allows** go further, so a shell only ever receives a string with no `$`, backtick, backslash or control character anywhere and no special character outside quotes.
3. The leading `python3` is replaced with `printf '%s\0'`, and the command runs in `bash -c` and `zsh -c` from an empty temp directory, with the environment cleared to `PATH=/usr/bin:/bin` and a `HOME` that does not exist. The shell prints the argv it built; no script runs.
4. Both argvs must equal the one the gate logged. On a difference the test deletes one character, or two adjacent ones, at a time while the command still differs (up to 2,000 tries), and prints the smaller command it ends with.

The seed is fixed (`20261212`), so a failure reproduces. `ARGV_GATE_FUZZ_N` and `ARGV_GATE_FUZZ_SEED` change the run. A second test repeats this with one zsh or bash option set at a time (`ARGV_GATE_PROBE`), because the gate decides on the command text and does not control the options of the shell that later runs it.

Results so far (FINDINGS.md has all of them): with default options, 0 divergences in 150,000 allowed commands per shell across three seeds, on bash 3.2.57 and zsh 5.9 locally and again on bash 5.3.9 and zsh 5.9 on GitHub's Linux runner. Under single options, two zsh options changed the reading of allowed commands (`RC_QUOTES` 119 of 800, `MAGIC_EQUAL_SUBST` 45 of 800). switchboard's gate allows the same commands. Neither reading reaches a command run through Claude Code's Bash tool on version 2.1.346: the tool sources the shell snapshot and then runs `setopt NO_EXTENDED_GLOB NO_BARE_GLOB_QUAL NO_BRACE_CCL NO_MAGIC_EQUAL_SUBST NO_RC_QUOTES NO_EQUALS`, which turns both options off (FINDINGS.md, "What reaches Claude Code's Bash tool"). Both are real in a zsh with the option on, so argv-gate refuses both as defense in depth; after the change, 0 divergences under each option at N=20,000, and 0 across 43 zsh and 10 bash options at N=600 each. The first version of that check missed one shape of the `MAGIC_EQUAL_SUBST` reading, a quoted `:` (`a=":"=ls`), because the random generator never wrote one after an `=`. An audit before release found it with an exhaustive search over short words. That search is now a test: every word of up to four tokens over 19, in bash, zsh and zsh with each option, with 0 divergences in the 71,229 words the gate allows (and 0 in 1,189,773 at five tokens, with `ARGV_GATE_SHORT_WORD_TOKENS=5`).

## Parity with switchboard

`tests/parity_switchboard.rs` sends the same payloads to `python3 -m switchboard.gate` and to the binary, each in its own copy of the same desk. Hook answers must match byte for byte (with the desk path normalized), audit lines field by field (argv-gate's two extra fields removed), and approval records apart from their timestamps. The cases listed under "Documented differences" are the only exceptions, and each one is checked: argv-gate denies, or only rendered text differs (the reason, the audit `agent`, a record's `requested_by`), or argv-gate leaves an approval record untouched where Python spends it. The inputs in FINDINGS.md's tables go through both gates in their own test. It also runs one desk shared by both: the Python gate opens the approval, switchboard's own `./approve` grants it, argv-gate spends it, and both gates then refuse the repeat.

Last local run, against switchboard at commit `41066fb`:

```
parity hand-written corpus (324 payloads): 294 identical, 3 brace message, 7 zsh option readings (FINDINGS.md), 2 tomllib error text, 18 documented
parity generated corpus (400 commands): 355 identical, 0 brace message, 45 zsh option readings (FINDINGS.md), 0 tomllib error text, 0 documented
parity approval lifecycle: 9 steps identical, records equal after every step
shared desk: Python asked, Python approved, argv-gate spent it, both refuse the repeat
findings: 20 inputs, switchboard allows every one, argv-gate as documented
invalid UTF-8 under LC_ALL=en_US.UTF-8: both gates deny with the same answer
```

### Documented differences

| Input | switchboard | argv-gate |
|---|---|---|
| Any call | audit line with `at, tool, command, agent, allow, reason[, approval]` | the same keys in the same order, then `agent_id` (from the payload, or `null`) and, when the command was split, `argv` |
| `python3 tools/pay.py INV-104{1,2}` | deny, generic message | deny, and the message says the shell would pass `INV-1041 and INV-1042` while the gate read one argument. Comma lists and `a..b` number and letter ranges only; anything else gets the generic message |
| `'a''b'`, `--by==ls`, `a=:=ls`, `a=":"=ls` for an `allow` or `approve` script | allow, or for an `approve` script whatever the approval lookup answers: allow when granted, "Approval required", "already ran once", "was approved for different arguments", or a Gate error | deny (FINDINGS.md). The check runs after the rules lookup and before the approval lookup, so it never spends or opens an approval; the audit line has no `approval` field |
| Rules file with arrays, inline tables, floats, dates, multi-line strings | read | deny every script: "rules file uses TOML that argv-gate does not read: ..." |
| JSON payload with a lone surrogate escape, or nested deeper than 512 | read | treated as unreadable, so the call is denied |
| Invalid TOML, on a Python other than 3.14 | that `tomllib`'s error text | the error text of Python 3.14's `tomllib`, which another version may word differently (both deny with the same prefix) |
| A non-string `tool_name`, `agent_type` or `command`, or a rules-file key or value, that Python would print with `repr()` and that holds a character above U+00FF | `repr()` escapes the characters it considers unprintable (U+2028 becomes `\u2028`) | prints the character itself, since it carries no Unicode tables above U+00FF. Only text changes (a reason, the audit `agent` field, the `requested_by` of a pending approval record), never a decision, and such an `agent_type` never confirms a `--by`/`--from` claim |
| A project path that is not valid UTF-8 (possible on Linux; macOS refuses such names) | works | "Gate error, denied: project path is not valid UTF-8". Not exercised by the parity test, since it runs on macOS |
| A rules file using the `\xHH` or `\e` string escapes of TOML 1.1.0, which Python 3.15's `tomllib` reads (seen on the macOS CI runner with 3.15.2) | reads it | deny every script: `rules file is not valid TOML: Unescaped '\' in a string (at line N, column M)`, the TOML 1.0 answer of `tomllib` 3.11 to 3.14. TOML 1.1's other changes, inline tables across lines and times without seconds, fall under the earlier row on inline tables and dates |
| A rules-file key of more than 1,000 parts, on a Python whose `tomllib` reads it (3.14.4, on the Linux CI runner, does; 3.14.7 raises `RecursionError`) | reads it and goes on to the rules checks | "Gate error, denied: RecursionError", the answer of the newer `tomllib` |
| Invalid UTF-8 on stdin, with no locale, `LANG=C` or `LC_ALL=C.UTF-8` (checked on macOS with Python 3.14), or under any locale on a Python with UTF-8 mode on, the default from Python 3.15 (seen on the macOS CI runner with 3.15.2) | reads it with surrogateescape and decides as usual (`{"tool_name": "Read", "x": "\xff"}` is allowed and audited) | "Gate error, denied: UnicodeDecodeError", with no audit line. Under `pt_BR.UTF-8` or `en_US.UTF-8` with UTF-8 mode off, Python answers the same |
| An approval record holding a lone surrogate escape or nesting deeper than 512 | reads it: a granted one is spent (allow), a used one is "already ran once" | "The approval record for A-... holds JSON argv-gate does not read (...). Do not retry. Report it.", and the record stays where it is |
| `CLAUDE_PROJECT_DIR` unset | the switchboard checkout | the current directory (the hook line `cd`s there first) |
| An internal panic | (no equivalent) | "Gate error, denied: internal error" |

## Replay

`argv-gate replay state/gate.jsonl` sends a session's log back through bash and zsh with the same oracle. Nothing in the log is trusted: every command is checked again before a shell sees it.

- **Allowed lines:** does each shell build the argv the gate logged? Exit status 1 if not.
- **Refused lines whose only problem is `{ } * ? [ ] ~` outside quotes, or a leading `=`:** does a shell build the same argv the gate read? Then the refusal was stricter than it needed to be in that shell. Only expansions argv-gate can bound are replayed. A word with an unquoted `{` or `}` goes to a shell only when every brace group in it is a flat comma list (`{1,2}`, no nested group) or a plain range (`{1..9}` or `{a..e}`: integers with no leading zero and at most six digits, or single letters of one case), with 2 to 1,000 values per group, no quotes and no other special character in the word, and no value that is empty or starts with `=`; the words those groups build, counted from their exact expansion, may not pass 4,096 for the whole command. A glob in a word with a `/`, a glob after a leading `=`, and a `~` followed by a name are not replayed either. All of those lines are counted as not replayable.
- **Refused for a zsh option reading:** replayed in zsh with that option set, to confirm it reads differently.
- **Everything else** (chaining, substitution, control characters) is counted as not replayable and never runs.

Real output, on a test desk where a small capture script sent six hand-written hook payloads to the binary (two agent names, six commands):

```
replay state/gate.jsonl  (shells: bash, zsh)
  6 lines, 6 Bash commands, 0 unreadable
  allowed, replayed: 1   shell argv differs from the gate's: 0
  refused for { } * ? [ ] ~ or a leading =, replayed: 2   the shell reads it differently: 1   stricter than needed: 1
    line 3 (bash): "python3 tools/vendors.py terms 'INV-1042' [3]" reads as ["tools/vendors.py", "terms", "INV-1042", "[3]"]
  refused for a zsh option reading, replayed with that option: 1   it reads differently: 1   it does not: 0
  not replayable (never executed): 1
  refused for policy, approvals or the script name, not replayed: 1
```

Line 3 shows what "stricter than needed" means: bash would have passed `[3]` unchanged, because nothing in the empty directory matches it. zsh is not listed, so it read the command differently, and in a directory where a file named `3` exists bash would too. Two of the audit lines from that log:

```
{"at": "2026-12-12T16:47:14Z", "tool": "Bash", "command": "python3 tools/pay.py INV-104{1,2} --amount 1840.00", "agent": "ledger-clerk", "allow": false, "reason": "'{' outside quotes is not allowed: the shell would pass INV-1041 and INV-1042; the gate read one argument, INV-104{1,2}; run one command per value if that is what you meant.", "agent_id": "a1f0c2"}
{"at": "2026-12-12T16:47:14Z", "tool": "Bash", "command": "python3 tools/pay.py INV-1041 --amount 1840.00", "agent": "ledger-clerk", "allow": false, "reason": "Approval required: A-29b39a (money leaves the account). Do not retry. Record it with `python3 tools/handoff.py wait <handoff> --approval A-29b39a --by <you>` and report back. A person approves with ./approve A-29b39a.", "approval": "A-29b39a", "agent_id": "a1f0c2", "argv": ["python3", "tools/pay.py", "INV-1041", "--amount", "1840.00"]}
```

## Startup

`bench/startup.sh` builds the release binary, runs both gates on the same allowed Bash payload in interleaved order, checks that they gave the same answer and wrote every audit line, and writes [bench/RESULTS.md](bench/RESULTS.md). The last run, 300 calls each, on an Apple M5 Max with macOS 27.2.1 and Python 3.14.7 (bytecode compiled ahead):

| command | median | p10 | p90 |
|---|---|---|---|
| `/usr/bin/true` (process spawn only) | 1.96 ms | 1.72 ms | 2.25 ms |
| switchboard: `python3 -m switchboard.gate` | 26.54 ms | 26.09 ms | 27.22 ms |
| argv-gate (release binary) | 2.74 ms | 2.45 ms | 3.00 ms |

The gap to the spawn-only row, about 0.78 ms at the median, is argv-gate's own work; the rest is what starting any process costs. Across the runs made on this machine during development, with the binary rebuilt as fixes landed and other work running alongside, the median ratio stayed between 9.2x and 10.0x. The release binary is 554 KB and links only the system C library (`libSystem` on macOS).

## Limits

- **Tested, not proven.** The differential covers each shell with its default options at large N, and single zsh and bash options at smaller N. Zero divergences in a seeded corpus is evidence, not a proof. Combinations of options, other shell versions (bash 3.2 and 5.3 and zsh 5.9 ran, locally and in CI), and aliases, functions or a changed `PATH` in the shell that runs the command are not modelled. If that shell defines `python3` as an alias or a function, it runs instead of Python whatever the gate decides.
- **The gate guards sessions that load the project's settings**, as with switchboard. A session started without them has no gate.
- **Identity comes from Claude Code.** `agent_type` in the payload says which specialist is calling.
- **An approval is spent when the gate lets the call through**, even if the script then fails.
- **The TOML reader is a subset.** It covers what a rules file needs (tables, dotted keys, one-line strings, booleans, decimal integers) and denies everything else, so a rules file that switchboard reads can lock argv-gate's desk.
- **Not a static binary in the strict sense.** It links the system C library dynamically (checked with `otool -L` on macOS); there is no other runtime.
- **Rust version.** Built and tested with Rust 1.100.1 only. Edition 2024 needs 1.85 or newer; no older toolchain was tried, so no minimum is declared.
- **Two CI runners, as they are today.** The suite passes on GitHub's Linux runner (bash 5.3, zsh 5.9, Python 3.14.4) and macOS runner (bash 3.2, zsh 5.9, Python 3.15.2), with switchboard at the pinned commit. Their first run found three Python differences one Mac could not show, all on the deny side and now in the table above: the key of more than 1,000 parts, UTF-8 mode, and the TOML 1.1 escapes. Runner images change, so a later run may meet another Python.

## Tests

91 tests, std only, no network. `cargo test --release` on the Mac above (the target paths cut from the `Running` lines):

```
     Running unittests src/lib.rs
test result: ok. 31 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
     Running unittests src/main.rs
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
     Running tests/parity_switchboard.rs
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.29s
     Running tests/python_reference.rs
test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.12s
     Running tests/replay.rs
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.48s
     Running tests/shell_differential.rs
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 6.64s
     Running tests/switchboard_test_gate.rs
test result: ok. 23 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s
     Running tests/switchboard_test_hardening.rs
test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s
```

What they print (`-- --nocapture`):

```
sha256: 600 inputs agree with hashlib
shlex: 6000 inputs agree (3214 split, 2786 errors)
toml (Python 3.14.7): 5003 docs; 1068 read the same as tomllib, 3315 invalid for both (same message, compared exactly), 603 outside the subset (137 of those valid for tomllib)
json: 4008 docs; 2206 read the same as Python (2170 with str() compared), 1398 rejected by both, 377 refused here on purpose (lone surrogate or depth > 512)
repr: 2131 of 4000 strings rendered exactly and equal to Python
shell differential: seed 20261212, 6492 generated, 3000 allowed and run in each of GNU bash, version 3.2.57(1)-release (arm64-apple-darwin26) | zsh 5.9 (arm64-apple-darwin26.0) (2.7s), 0 divergences
zsh -o RC_QUOTES: seed 20261355, 1751 generated, 800 allowed and run, 0 divergences
zsh -o MAGIC_EQUAL_SUBST: seed 20261355, 1751 generated, 800 allowed and run, 0 divergences
short words: 137560 words of 1 to 4 tokens over 19, 71229 allowed, plus 7 quoted rewrites of refused ones, run in bash, zsh, zsh -o RC_QUOTES, zsh -o MAGIC_EQUAL_SUBST: 0 divergences
brace message: 411 commands, 316 with both readings named and confirmed in bash and zsh, 95 with the generic message
```

- **switchboard's own cases**, ported one by one from `test_gate.py` and `test_hardening.py`: default deny, the closed command vocabulary, symbols inside and outside quotes, expansion and control characters, oversized commands, broken rules, the kill switch, identity, exact arguments, 12 concurrent consumers of one approval with exactly one allowed, an unwritable audit log, and the hook line with no binary on the PATH. Four cases test switchboard's scripts rather than its gate and are listed as not ported at the top of the hardening file.
- **Python references:** every hand-written parser against the module it replaces, on seeded inputs, through `python3 -I`.
- **Shells, parity and replay:** as described above.

The oracles (python3 3.11+, bash, zsh, a switchboard checkout via `SWITCHBOARD_DIR` or `../switchboard`) are optional locally, and a test that cannot find one says so and skips. CI sets `ARGV_GATE_REQUIRE_ORACLES=1`, so a missing oracle fails the run there. A manual run of the `ci` workflow (Run workflow) takes `fuzz_seed` and `fuzz_n`, which set `ARGV_GATE_FUZZ_SEED` and `ARGV_GATE_FUZZ_N` on both runners.

Environment variables the tests read, all optional:

| variable | default | what it changes |
|---|---|---|
| `SWITCHBOARD_DIR` | `../switchboard` | the switchboard checkout the parity tests run |
| `ARGV_GATE_REQUIRE_ORACLES` | unset | `1` makes a missing oracle a failure instead of a skip |
| `ARGV_GATE_PYTHON` | the first `python3` on `PATH` with `tomllib` | the Python the reference tests and switchboard's gate run on |
| `ARGV_GATE_FUZZ_N` | 3000 | allowed commands in the shell differential |
| `ARGV_GATE_FUZZ_SEED` | 20261212 | the seed; the probe, the parity corpus and the brace test derive theirs from it |
| `ARGV_GATE_PROBE` | `zsh -o RC_QUOTES;zsh -o MAGIC_EQUAL_SUBST` | the shell options the probe sets, one entry at a time |
| `ARGV_GATE_PROBE_N` | 800 | allowed commands per probe entry |
| `ARGV_GATE_SHORT_WORD_TOKENS` | 4 | the longest word, in tokens, of the exhaustive short-word search |
| `ARGV_GATE_PARITY_N` | 400 | generated commands sent to both gates |
| `ARGV_GATE_BRACE_N` | 400 | generated brace commands whose message is checked in bash and zsh |

---

Vinicius Pereira · [vinimabreu.dev](https://vinimabreu.dev) · [github.com/vinimabreu](https://github.com/vinimabreu)
