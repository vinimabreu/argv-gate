//! The shell oracle: what argv would bash or zsh really pass for a command?
//!
//! The command's leading `python3` word is replaced with `printf '%s\0'`, so the shell prints
//! every argument it built, NUL-separated, and runs nothing. Even so, only two kinds of
//! command ever reach a shell, and the checks live here, next to the only code that spawns:
//!
//! - [`Safety::Allowed`]: what the gate's scanner allows. No `$`, backtick, backslash or
//!   control character anywhere, and none of `;&|<>()*?[]{}~#!^` outside quotes.
//! - [`Safety::Replayable`]: the same, except that `{ } * ? [ ] ~` may appear outside
//!   quotes. These expand (braces, globs, tilde) but never execute anything, and each word
//!   must still be bounded:
//!   - a word with an unquoted `{` or `}` is replayed only when every brace group in it is
//!     a flat comma list or a plain `a..b` range that [`brace::expand_word`] expands exactly,
//!     with no quotes and no other special character in the word; the words it builds,
//!     counted from that expansion, may not pass [`MAX_BRACE_WORDS`] for the whole command;
//!   - a glob in a word with a `/`, a glob after a leading `=`, and a `~` followed by a name
//!     are never replayed (see [`unbounded_word`]).
//!
//! In both cases the first word must be `python3` written without specials, and the run
//! happens in a fresh empty directory with an empty environment apart from
//! `PATH=/usr/bin:/bin` and a `HOME` that points at a path that does not exist, under a
//! timeout and an output cap.

use crate::brace;
use crate::fsx::TempDir;
use crate::gate::{self, Special};
use crate::shlex;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const TIMEOUT: Duration = Duration::from_secs(5);
pub const OUTPUT_CAP: usize = 1 << 20;
/// Characters a refused command may carry outside quotes and still be replayed.
pub const REPLAYABLE: &str = "{}*?[]~";
/// Most words brace expansion may build from one replayed command.
pub const MAX_BRACE_WORDS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Safety {
    Allowed,
    Replayable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shell {
    Bash,
    Zsh,
}

impl Shell {
    pub fn name(self) -> &'static str {
        match self {
            Shell::Bash => "bash",
            Shell::Zsh => "zsh",
        }
    }

    /// The system shell, looked up only in `/bin` and `/usr/bin`.
    pub fn find(self) -> Option<PathBuf> {
        ["/bin", "/usr/bin"]
            .iter()
            .map(|d| Path::new(d).join(self.name()))
            .find(|p| p.is_file())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The arguments the shell passed to `printf`, raw bytes.
    Argv(Vec<Vec<u8>>),
    /// The shell refused to run it (zsh "no matches found", a parse error...).
    ShellError {
        status: Option<i32>,
        stderr: String,
    },
    TimedOut,
    OutputTooLarge,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotSafe(pub String);

/// Why a command may not go to a shell under `safety`, or the byte offset where its first
/// word ends (the part `printf '%s\0'` replaces).
pub fn check(command: &str, safety: Safety) -> Result<usize, NotSafe> {
    if command.chars().count() > gate::MAX_COMMAND {
        return Err(NotSafe("longer than 4096 characters".into()));
    }
    if let Some(c) = gate::first_expanding(command) {
        return Err(NotSafe(format!("contains {c:?}")));
    }
    let mut quote: Option<char> = None;
    for ch in command.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None if ch == '\'' || ch == '"' => quote = Some(ch),
            None if gate::UNQUOTED.contains(ch)
                && (safety == Safety::Allowed || !REPLAYABLE.contains(ch)) =>
            {
                return Err(NotSafe(format!("{ch:?} outside quotes")));
            }
            None => {}
        }
    }
    if quote.is_some() {
        return Err(NotSafe("unbalanced quotes".into()));
    }
    let tokens = shlex::split_tokens(command).map_err(|_| NotSafe("does not split".into()))?;
    let first = tokens.first().ok_or_else(|| NotSafe("empty".into()))?;
    if first.value != "python3"
        || gate::unquoted_special(&command[first.start..first.end]).is_some()
        || !command[..first.start].trim_matches(' ').is_empty()
    {
        return Err(NotSafe("the first word is not python3".into()));
    }
    if safety == Safety::Replayable {
        if let Some(why) = unbounded_word(command) {
            return Err(NotSafe(why.into()));
        }
        brace_words(command).map_err(|why| NotSafe(why.into()))?;
    }
    Ok(first.end)
}

/// A word whose expansion is not bounded by the empty directory, or `None`. Brace words
/// are checked separately, by [`brace_words`].
///
/// - An unquoted glob character in a word that holds a `/`: `/**/*` or `'/etc'/*` searches
///   outside the empty working directory.
/// - An unquoted glob after a leading unquoted `=`: zsh reads the rest of the word as a
///   command name and looks it up in `PATH`, outside the empty directory. (The oracle shows
///   the lookup with the glob quoted: `=ls'*'` fails with `zsh:1: ls* not found`. The
///   unquoted form is never run, by this rule.)
/// - An unquoted `~` followed by anything but `/` or the end of the word: `~root`, `~+`.
pub fn unbounded_word(command: &str) -> Option<&'static str> {
    let chars: Vec<char> = command.chars().collect();
    let mut quote: Option<char> = None;
    let (mut has_glob, mut has_slash, mut leading_equals) = (false, false, false);
    let mut at_word_start = true;
    let verdict = |g: bool, s: bool, e: bool| {
        if g && s {
            Some("a glob in a word with a '/' is not bounded by the empty directory")
        } else if g && e {
            Some("a glob after a leading '=' is a command lookup in PATH")
        } else {
            None
        }
    };
    for (i, &ch) in chars.iter().enumerate() {
        if ch == '/' {
            has_slash = true;
        }
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None => match ch {
                '\'' | '"' => quote = Some(ch),
                ' ' => {
                    if let Some(why) = verdict(has_glob, has_slash, leading_equals) {
                        return Some(why);
                    }
                    (has_glob, has_slash, leading_equals) = (false, false, false);
                    at_word_start = true;
                    continue;
                }
                '*' | '?' | '[' | ']' => has_glob = true,
                '=' if at_word_start => leading_equals = true,
                '~' if !matches!(chars.get(i + 1), None | Some(' ') | Some('/')) => {
                    return Some("'~' followed by a name expands to another directory");
                }
                _ => {}
            },
        }
        at_word_start = false;
    }
    verdict(has_glob, has_slash, leading_equals)
}

/// How many words brace expansion builds from `command`, counted from the exact expansion of
/// each word with an unquoted `{` or `}` ([`brace::expand_word`]). `Err` when one of those
/// words is not a form that function expands exactly, or when the total passes
/// [`MAX_BRACE_WORDS`].
pub fn brace_words(command: &str) -> Result<usize, &'static str> {
    let mut total = 0usize;
    let mut quote: Option<char> = None;
    let mut word = String::new();
    let mut braced = false;
    for ch in command.chars().chain([' ']) {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None if ch == '\'' || ch == '"' => quote = Some(ch),
            None if ch == ' ' => {
                if braced {
                    let room = MAX_BRACE_WORDS - total;
                    total += brace::expand_word(&word, room)?.len();
                }
                word.clear();
                braced = false;
                continue;
            }
            None if ch == '{' || ch == '}' => braced = true,
            None => {}
        }
        word.push(ch);
    }
    Ok(total)
}

/// Run `command` through `shell` with the printf oracle, after [`check`].
pub fn run(shell: &Path, command: &str, safety: Safety) -> Result<Outcome, NotSafe> {
    run_with_options(shell, &[], command, safety)
}

/// [`run`] with shell options placed before `-c` (for example `["-o", "RC_QUOTES"]`).
/// The options are fixed strings chosen by the caller, never part of the command.
pub fn run_with_options(
    shell: &Path,
    options: &[&str],
    command: &str,
    safety: Safety,
) -> Result<Outcome, NotSafe> {
    let first_end = check(command, safety)?;
    let prepared = format!("printf '%s\\0'{}", &command[first_end..]);
    Ok(spawn(shell, options, &prepared))
}

fn spawn(shell: &Path, options: &[&str], prepared: &str) -> Outcome {
    let Ok(tmp) = TempDir::new("oracle") else {
        return Outcome::ShellError {
            status: None,
            stderr: "could not create a temp dir".into(),
        };
    };
    let cwd = tmp.path().join("cwd");
    if std::fs::create_dir(&cwd).is_err() {
        return Outcome::ShellError {
            status: None,
            stderr: "could not create a temp dir".into(),
        };
    }
    let home = tmp.path().join("home-that-does-not-exist");
    let child = Command::new(shell)
        .args(options)
        .arg("-c")
        .arg(prepared)
        .current_dir(&cwd)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &home)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            return Outcome::ShellError {
                status: None,
                stderr: e.to_string(),
            };
        }
    };
    let mut out = child.stdout.take().expect("piped");
    let mut err = child.stderr.take().expect("piped");
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut out).take(OUTPUT_CAP as u64 + 1).read_to_end(&mut buf);
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut err).take(64 * 1024).read_to_end(&mut buf);
        buf
    });
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if started.elapsed() > TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(1)),
            Err(_) => break None,
        }
    };
    let stdout = reader.join().unwrap_or_default();
    let stderr = String::from_utf8_lossy(&err_reader.join().unwrap_or_default()).into_owned();
    let Some(status) = status else {
        return Outcome::TimedOut;
    };
    if stdout.len() > OUTPUT_CAP {
        return Outcome::OutputTooLarge;
    }
    if !status.success() {
        return Outcome::ShellError {
            status: status.code(),
            stderr,
        };
    }
    match parse_nul_list(&stdout) {
        Some(argv) => Outcome::Argv(argv),
        None => Outcome::ShellError {
            status: status.code(),
            stderr: format!("output not NUL-terminated: {stdout:?}"),
        },
    }
}

/// `a\0b\0` -> `[a, b]`; anything not ending in NUL is not printf's output.
pub fn parse_nul_list(out: &[u8]) -> Option<Vec<Vec<u8>>> {
    if out.is_empty() {
        return Some(Vec::new());
    }
    if *out.last()? != 0 {
        return None;
    }
    Some(
        out[..out.len() - 1]
            .split(|b| *b == 0)
            .map(<[u8]>::to_vec)
            .collect(),
    )
}

/// Is the gate's split command (without `python3`) what the shell passed?
pub fn agrees(gate_args: &[String], outcome: &Outcome) -> bool {
    match outcome {
        Outcome::Argv(argv) => {
            argv.len() == gate_args.len()
                && argv.iter().zip(gate_args).all(|(s, g)| s == g.as_bytes())
        }
        _ => false,
    }
}

/// Bytes shown for a person: valid UTF-8 as a Rust string literal, the rest escaped.
pub fn show(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => format!("{s:?}"),
        Err(_) => format!("{:?}", String::from_utf8_lossy(bytes)),
    }
}

pub fn show_outcome(o: &Outcome) -> String {
    match o {
        Outcome::Argv(a) => format!(
            "[{}]",
            a.iter().map(|x| show(x)).collect::<Vec<_>>().join(", ")
        ),
        Outcome::ShellError { status, stderr } => {
            format!("shell error (status {status:?}): {}", stderr.trim())
        }
        Outcome::TimedOut => "timed out".into(),
        Outcome::OutputTooLarge => "output over the cap".into(),
    }
}

/// Is this refusal from the scanner, and only for characters a shell can expand without
/// running anything? Used by replay to sort refused lines.
pub fn scanner_refusal_is_replayable(command: &str) -> bool {
    match gate::unquoted_special(command.trim_matches(' ')) {
        Some((Special::Char(_), _)) => check(command, Safety::Replayable).is_ok(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_scanner_clean_python3_commands_pass() {
        assert!(check("python3 tools/x.py 'a; b' \"c|d\"", Safety::Allowed).is_ok());
        assert_eq!(check("  \"python3\" x", Safety::Allowed), Ok(11));
        for bad in [
            "rm -rf x",
            "python3 x; ls",
            "python3 $(id)",
            "python3 `id`",
            "python3 x\\y",
            "python3 x\ny",
            "python3 'x",
            "ls *",
            "{python3,ls} x",
            "python3' 'x y",
            "python3 x | sh",
            "python3 x > f",
            "python3 x #c",
            "python3 !x",
            "python3 ^x",
        ] {
            assert!(check(bad, Safety::Allowed).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn replayable_allows_only_expansion_characters() {
        for ok in [
            "python3 x {1,2}",
            "python3 x *",
            "python3 x ~",
            "python3 x ~/a",
            "python3 x [a]?",
            "python3 x {1,2} 'a b'",
            "python3 x /a/{b,c}",
            "python3 x =ls",
        ] {
            assert!(check(ok, Safety::Replayable).is_ok(), "{ok}");
        }
        for bad in [
            "python3 x {1,2};ls",
            "python3 x (a)",
            "python3 x #",
            "python3 x !",
            "python3 x ^",
            "python3 x $HOME",
            "rm -rf *",
            "python3 x {1..100000}",
            "python3 {1..99}{1..99}",
            // A quoted space or '}' in a brace body: an earlier estimator counted 1, the shell
            // builds 27^6 words. Quotes in a brace word are never replayed.
            "python3 x {' ',a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q,r,s,t,u,v,w,x,y,z}{' ',a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q,r,s,t,u,v,w,x,y,z}{' ',a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q,r,s,t,u,v,w,x,y,z}{' ',a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q,r,s,t,u,v,w,x,y,z}{' ',a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q,r,s,t,u,v,w,x,y,z}{' ',a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q,r,s,t,u,v,w,x,y,z}",
            "python3 x {'}',a,b}",
            "python3 x {\"a b\",c}",
            "python3 x \"q\"{1,2}",
            // Brace words replay only exact forms. The old estimator scored the first one 1;
            // the shells built 6,561 words. The next two are ranges with leading zeros, then
            // a nested group, a group that is not a list or a range, a stray '}', a group
            // with a glob, and 60 groups of 27 values.
            "python3 x {1..1..,a,b,c,d,e,f,g,h}{1..1..,a,b,c,d,e,f,g,h}{1..1..,a,b,c,d,e,f,g,h}{1..1..,a,b,c,d,e,f,g,h}",
            "python3 x {1..00000000000000000009999999}",
            "python3 x {1..00000000000000000000012}",
            "python3 x {a,{b},c,d}",
            "python3 x {}",
            "python3 x {a}",
            "python3 x a}",
            "python3 x {a,b",
            "python3 x {1..9..2}",
            "python3 x {a,b}*",
            "python3 x {a,b}~",
            "python3 x {=ls,a}",
            &format!(
                "python3 x {}",
                format!(
                    "{{{}}}",
                    ('a'..='z')
                        .chain(['A'])
                        .map(String::from)
                        .collect::<Vec<_>>()
                        .join(",")
                )
                .repeat(60)
            ),
            // Globs that reach outside the empty directory.
            "python3 x /**/*",
            "python3 x '/etc'/*",
            "python3 x a/*",
            "python3 x {/,a}*",
            "python3 x ~/a*",
            "python3 x =ls*",
            // A tilde followed by a name.
            "python3 x ~root",
            "python3 x ~root/*",
            "python3 x ~+",
            "python3 x a=~root",
            "python3 x ~'root'",
        ] {
            assert!(check(bad, Safety::Replayable).is_err(), "{bad}");
        }
    }

    #[test]
    fn brace_words_count_the_exact_expansion() {
        assert_eq!(
            brace_words("python3 x INV-104{1,2} --amount 1840.00"),
            Ok(2)
        );
        assert_eq!(brace_words("python3 x {1,2}{3,4} {a..c} '{q}'"), Ok(7));
        assert_eq!(brace_words("python3 x {1..64}{1..64}"), Ok(4096));
        assert!(brace_words("python3 x {1..64}{1..64} {a,b}").is_err());
        assert!(brace_words("python3 x {1..65}{1..64}").is_err());
        assert_eq!(brace_words("python3 x 'a b' c"), Ok(0));
    }

    #[test]
    fn nul_lists() {
        assert_eq!(
            parse_nul_list(b"a\0\0b\0"),
            Some(vec![b"a".to_vec(), vec![], b"b".to_vec()])
        );
        assert_eq!(parse_nul_list(b"a"), None);
    }
}
