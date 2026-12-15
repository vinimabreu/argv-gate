# Findings

What the differential tests found while argv-gate was built. Each entry gives the input,
what bash and zsh pass, what the gate read, and why. Every shell reading below was produced
by the oracle setup the tests use: `python3` replaced by `printf '%s\0'`, an empty temp dir as
the working directory, the environment cleared to `PATH=/usr/bin:/bin` and a `HOME` that does
not exist.

Shells: GNU bash 3.2.57(1)-release (arm64-apple-darwin26) and zsh 5.9 (arm64-apple-darwin26.0) on this
Mac. The default-options runs below were repeated on GitHub's Linux runner, with GNU bash
5.3.9(1)-release (x86_64-pc-linux-gnu) and zsh 5.9 (x86_64-ubuntu-linux-gnu).

## With default shell options: no divergence

Every command the gate allows was run through bash and zsh, and the argv each shell built
was compared with the argv the gate read and logged.

| seed | commands generated | allowed, run in each shell | divergences, this Mac (bash 3.2.57) | divergences, Linux CI (bash 5.3.9) |
|---|---|---|---|---|
| 20261212 (the default) | 107,654 | 50,000 | 0 | 0 |
| 1 | 108,494 | 50,000 | 0 | 0 |
| 2 | 107,499 | 50,000 | 0 | 0 |

The Linux column is a manual run of the CI with `fuzz_seed` set to each seed and
`fuzz_n=50000` (runs 49141854894, 49141857601 and 49141860235, 2026-12-13). Each seed
generated the same number of commands there as on the Mac, so it is the same corpus: the
generator and the gate's decisions do not depend on the system, only the shells reading the
commands do. Each seed took 45 to 65 s on that runner. The macOS runner (bash 3.2.57, zsh 5.9)
ran the same three seeds in the same runs, also with 0 divergences.

These runs are with the fix below in place. Before it, the same three seeds also gave 0
divergences at N=50,000 (87,168, 87,751 and 86,853 generated): the two findings below only
appear when a zsh option is set. `cargo test` runs the default seed with N=3,000. Set `ARGV_GATE_FUZZ_N` and
`ARGV_GATE_FUZZ_SEED` to repeat the runs above.

## With a zsh option set: two divergences

The probe test runs the same corpus with one shell option set at a time (seed 20261355,
which is the default seed XOR 0x0b7). Two zsh options changed the reading of commands the
gate allows. Whether either one reaches a command run through Claude Code's Bash tool is a
separate question, answered in "What reaches Claude Code's Bash tool" below: on the version
checked, neither does.

Both exist in switchboard's Python gate too: it splits with `shlex` and only refuses
arguments that start with `=`. Every input in the two tables below, as an argument to
`python3 tools/ledger.py`, goes to switchboard's gate (commit `41066fb`) in
`tests/parity_switchboard.rs` (`findings_inputs_against_both_gates`), which checks that it
answers `allow` with "tools/ledger.py is allowed". switchboard itself was not changed.

### 1. `RC_QUOTES`: two single-quoted strings back to back

With `RC_QUOTES` set, `''` inside single quotes is a literal quote.

| argument in the command | the gate read (and logged) | bash, zsh default | zsh -o RC_QUOTES |
|---|---|---|---|
| `'a''b'` | `ab` | `ab` | `a'b` |
| `''''` | (empty) | (empty) | `'` |
| `x'''y'` | `xy` | `xy` | `x'y` |
| `tools/ledger.py''''` | `tools/ledger.py` | `tools/ledger.py` | `tools/ledger.py'` |

Before the fix: 119 of 800 allowed commands read differently (92 of 600 in the wider sweep).

### 2. `MAGIC_EQUAL_SUBST`: `=` after `=` or `:`

With `MAGIC_EQUAL_SUBST` set, zsh applies `=name` expansion (replace with the command's path)
in the parts of a word after its first unquoted `=` and after each later `:`, quoted or not.
The `=` that starts the part must be unquoted. Empty quotes in between do not stop it.

| argument in the command | the gate read (and logged) | bash, zsh default | zsh -o MAGIC_EQUAL_SUBST |
|---|---|---|---|
| `a==ls` | `a==ls` | `a==ls` | `a=/bin/ls` |
| `--by==ls` | `--by==ls` | `--by==ls` | `--by=/bin/ls` |
| `a=:=ls` | `a=:=ls` | `a=:=ls` | `a=:/bin/ls` |
| `a:==ls` | `a:==ls` | `a:==ls` | `a:/bin/ls` |
| `a=""=ls` | `a==ls` | `a==ls` | `a=/bin/ls` |
| `a==b` | `a==b` | `a==b` | (shell error: `b not found`) |
| `a=":"=ls` | `a=:=ls` | `a=:=ls` | `a=:/bin/ls` |
| `a=':'=ls` | `a=:=ls` | `a=:=ls` | `a=:/bin/ls` |
| `a="x:"=ls` | `a=x:=ls` | `a=x:=ls` | `a=x:/bin/ls` |

Not expanded, and still allowed: `a=x=ls`, `"a="=ls`, `a"="=ls`, `a='='ls`, `a="=ls"`.

Before the fix: 45 of 800 allowed commands read differently (26 of 600 in the wider sweep).

The three rows with a quoted `:` came later, and the first version of the fix missed them:
it counted only an unquoted `:`, so argv-gate allowed them, as switchboard does. The random
generator never produced a quoted `:` after an `=`, so the probe above passed. An audit
before release found the family with an exhaustive search over short words, and
`every_short_word_reads_the_same_in_every_shell_and_option` in `tests/shell_differential.rs`
now runs that search on every `cargo test`: every word of one to four tokens over 19 tokens
(`=`, `:`, `x` and `ls` bare, in single quotes and in double quotes, `x:` and `:x` in either
quotes, both empty quotes, and a bare `=ls`), 137,560 words. Each word the gate allows runs
in bash, zsh, `zsh -o RC_QUOTES` and `zsh -o MAGIC_EQUAL_SUBST`. With the first version of
the fix it found 104 words that zsh read differently, every one with a quoted `:`; with the
fix in place, 0 of 71,229, and 0 of 1,189,773 allowed words when the search goes to five
tokens (`ARGV_GATE_SHORT_WORD_TOKENS=5`, 2,613,659 words). The same test checks that the quoted forms the refusal asks for
(`a='=ls'`, `a=":=ls"`, `a=':=ls'`, `a=:'=ls'` and three more) are allowed and read as
written in all four.

### What reaches Claude Code's Bash tool

Checked in Claude Code 2.1.346 (zsh 5.9, macOS) with `ps -ww -o args= -p $$` run through the
Bash tool. The tool starts `/bin/zsh -c` with a script that sources the shell snapshot and
then runs

```
\builtin setopt NO_EXTENDED_GLOB NO_BARE_GLOB_QUAL NO_BRACE_CCL NO_MAGIC_EQUAL_SUBST NO_RC_QUOTES NO_EQUALS
```

before it evals the command. So whatever the snapshot sets, those six options are off when
the command runs, and on that version neither reading reaches a command the gate allowed.
Both options the differential found are among those six.

Both readings are still real in a zsh where the option is on: another runner, a hook or a
command run by hand, a harness version that does not reset the options. The gate decides on
the command text and does not control the shell that later runs it, so argv-gate keeps both
refusals as defense in depth.

### Why it matters

No extra command runs in either case: `RC_QUOTES` only changes quoting, and `=ls` is a path
lookup, not an execution. What breaks is the promise that the argv the gate logged, and that
a person approved through its fingerprint, is the argv the script receives. With these
options the script gets a different argument from the one the record names.

### The fix

`gate::option_dependent` refuses both readings, with their own reasons:

- `Two single-quoted strings back to back ('a''b') read as a'b in zsh with RC_QUOTES. Write them as one quoted string.`
- `An '=' outside quotes right after another '=', or after a ':' that follows an earlier '=' in the same word, is not allowed: zsh with MAGIC_EQUAL_SUBST would expand it. Put that part in quotes.`

The `=` rule is wider than zsh on purpose: it refuses any unquoted `==`. So `a=b==ls`,
`a="x"==ls` and `a=b:x==ls` are refused, although zsh with `MAGIC_EQUAL_SUBST` passes them
unchanged (checked with the oracle above). The inputs that zsh leaves alone because a quoted
`=` stops the expansion stay allowed, and so does a `:` with no earlier `=` (`a:=b`). A `:`
counts whether it is quoted or not, as it does in zsh.

Where it runs: after the rules lookup, only for scripts whose rule is `allow` or `approve`,
and before the approval lookup, so it never spends a granted approval or opens a pending one
for a command it refuses. Every earlier reason (a stopped desk, the scanner, an identity
mismatch, a rules problem) and the reason for a `deny` script stay the same as Python's. For
an `approve` script the refusal takes the place of whatever the approval lookup would have
answered: an allow when a person granted it, "Approval required", "already ran once", "was
approved for different arguments", or a Gate error from the approvals directory. All of
those but the first are denials in switchboard too, so there the only change is the reason,
and the audit line carries no `approval` field. `tests/parity_switchboard.rs` has one case
with a used record (switchboard: "already ran once") and one with a granted record that
switchboard spends and argv-gate leaves in place.

After the fix, with N=20,000 allowed commands per option at seed 20261355: 0 divergences
under `RC_QUOTES` and 0 under `MAGIC_EQUAL_SUBST`.

## The wider option sweep

N=600 allowed commands per option, seed 20261355, after the fix: 0 divergences for each.

- zsh, one option at a time: `RC_QUOTES`, `MAGIC_EQUAL_SUBST`, `EXTENDED_GLOB`, `KSH_GLOB`,
  `SH_GLOB`, `BRACE_CCL`, `IGNORE_BRACES`, `IGNORE_CLOSE_BRACES`, `GLOB_SUBST`,
  `SH_WORD_SPLIT`, `NO_EQUALS`, `CSH_JUNKIE_QUOTES`, `KSH_ARRAYS`, `RC_EXPAND_PARAM`,
  `NULL_GLOB`, `NO_NOMATCH`, `GLOB_DOTS`, `NO_MULTIBYTE`, `POSIX_STRINGS`, `POSIX_BUILTINS`,
  `SH_FILE_EXPANSION`, `GLOB_ASSIGN`, `INTERACTIVE_COMMENTS`, `POSIX_IDENTIFIERS`,
  `CSH_NULL_GLOB`, `BARE_GLOB_QUAL`, `MARK_DIRS`, `NUMERIC_GLOB_SORT`, `NO_CASE_GLOB`,
  `CASE_MATCH`, `NO_BANG_HIST`, `HIST_SUBST_PATTERN`, `CDABLE_VARS`, `AUTO_NAME_DIRS`,
  `KSH_TYPESET`, `MULTIOS`, `NO_UNSET`, `WARN_CREATE_GLOBAL`, `POSIX_ALIASES`, `SH_NULLCMD`,
  `NO_SHORT_LOOPS`, `KSH_OPTION_PRINT`, `SH_OPTION_LETTERS` (43).
- bash 3.2: `-O extglob`, `-O nullglob`, `-O failglob`, `-O dotglob`, `-O nocaseglob`, `-H`,
  `-o posix`, `-O expand_aliases`, `-O shift_verbose`, `-O xpg_echo` (10). `globstar` does
  not exist in bash 3.2 and was not tested.

Run it again with `ARGV_GATE_PROBE="zsh -o NAME;bash -O name"` and `ARGV_GATE_PROBE_N`.

Not covered: option combinations, other shell versions (CI runs bash 5 on Linux), and
anything else the running shell may carry (aliases, functions, a changed `PATH`). See the
limits in the README.

## Found in argv-gate's own brace message, and fixed

The brace message (README, "Documented differences") spells out what the shell would pass,
for a single flat comma list or a plain range; any other brace gets the generic message.
The replay test checks each named list against bash and zsh, and it caught one wrong
message: for `{a,42,,a,=}0` the message listed `=0` as a value, but zsh reads `=0` as a
lookup for a command named `0`, which fails (`zsh:1: 0 not found`). The decision was a refusal either
way; only the explanation was wrong. A value that starts with `=` now gets the generic
message. Since then, 20,011 brace commands: 14,679 with both readings named and confirmed in
bash and zsh, 5,332 with the generic message, 0 wrong. Reproduce with
`ARGV_GATE_BRACE_N=20000 cargo test --release --test replay brace -- --nocapture` (the 11
hand-written commands plus 20,000 generated ones at the default seed; `ARGV_GATE_FUZZ_SEED`
changes the seed, and `cargo test` alone runs 400).
