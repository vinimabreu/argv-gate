//! `rules/approvals.toml`: for every script in `tools/`, `allow`, `approve` (with the reason
//! a person reads) or `deny`. A script with no rule is denied. Read fresh on every call.

use crate::fsx;
use crate::pyfmt;
use crate::toml::{self, Value};
use std::fs;
use std::io;
use std::path::Path;

pub const POLICIES_REPR: &str = "('allow', 'approve', 'deny')";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub tool: String,
    pub policy: String,
    pub reason: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum LoadError {
    /// `RulesError(message)`: the gate denies every script and says why.
    Rules(String),
    /// Anything else Python would raise while loading; the hook reports its name.
    Raised(String),
}

/// `rules.load(path)`.
pub fn load(path: &Path) -> Result<Vec<Rule>, LoadError> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound && e.raw_os_error() == Some(2) => {
            return Err(LoadError::Rules(format!(
                "rules file missing: {}",
                path.display()
            )));
        }
        Err(e) => return Err(LoadError::Raised(fsx::exception_name(&e).into())),
    };
    let text =
        String::from_utf8(bytes).map_err(|_| LoadError::Raised("UnicodeDecodeError".into()))?;
    // read_text() opens in universal-newline mode.
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    let raw = match toml::loads(&text) {
        Ok(t) => t,
        Err(toml::Error::Invalid { message }) => {
            return Err(LoadError::Rules(format!(
                "rules file is not valid TOML: {message}"
            )));
        }
        Err(toml::Error::Unsupported { message }) => {
            return Err(LoadError::Rules(format!(
                "rules file uses TOML that argv-gate does not read: {message}"
            )));
        }
        Err(toml::Error::Recursion) => return Err(LoadError::Raised("RecursionError".into())),
        Err(toml::Error::IntTooLong) => return Err(LoadError::Raised("ValueError".into())),
    };
    validate(&raw)
}

/// The checks `rules.load` makes after parsing, in its order and with its messages.
pub fn validate(raw: &toml::Table) -> Result<Vec<Rule>, LoadError> {
    let tools = match raw.get("tools") {
        Some(Value::Table(t)) if !t.is_empty() => t,
        _ => {
            return Err(LoadError::Rules(
                "rules file has no [tools.<name>] tables".into(),
            ));
        }
    };
    let mut out = Vec::new();
    for (name, body) in tools.iter() {
        let Value::Table(body) = body else {
            return Err(LoadError::Rules(format!("[tools.{name}] must be a table")));
        };
        let policy = match body.get("policy") {
            Some(Value::Str(p)) if p == "allow" || p == "approve" || p == "deny" => p.clone(),
            other => {
                let got = other.map_or_else(|| "None".to_string(), toml::repr);
                return Err(LoadError::Rules(format!(
                    "[tools.{name}] policy must be one of {POLICIES_REPR}, got {got}"
                )));
            }
        };
        let reason = body
            .get("reason")
            .map_or_else(String::new, |v| pyfmt::strip(&toml::str(v)).to_string());
        if policy == "approve" && reason.is_empty() {
            return Err(LoadError::Rules(format!(
                "[tools.{name}] needs a reason: the human approving it reads that line"
            )));
        }
        out.push(Rule {
            tool: name.clone(),
            policy,
            reason,
        });
    }
    Ok(out)
}

/// `rules.decide`: unknown tools are denied, never allowed by default.
pub fn decide(rules: &[Rule], tool: &str) -> Rule {
    rules
        .iter()
        .find(|r| r.tool == tool)
        .cloned()
        .unwrap_or_else(|| Rule {
            tool: tool.to_string(),
            policy: "deny".into(),
            reason: "no rule for this tool".into(),
        })
}
