//! argv-gate: a deny-by-default PreToolUse gate for Claude Code, std only.
//!
//! The hook reads the tool call on stdin and answers allow or deny. A `Bash` call runs only
//! when it is exactly `python3 tools/<name>.py <args>` with nothing the shell would expand,
//! and only as `rules/approvals.toml` says. It reads and writes a switchboard desk as is.

pub mod approvals;
pub mod brace;
pub mod fsx;
pub mod gate;
pub mod hook;
pub mod json;
pub mod oracle;
pub mod pyfmt;
pub mod replay;
pub mod rules;
pub mod sha256;
pub mod shlex;
pub mod toml;
pub mod utc;
