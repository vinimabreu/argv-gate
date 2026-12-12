//! Single-use approvals bound to the exact action, on disk exactly as switchboard keeps them.
//!
//! ```text
//! state/approvals/pending/A-xxxxxx.json   asked for, waiting for a person
//! state/approvals/granted/A-xxxxxx.json   a person said yes, not used yet
//! state/approvals/used/A-xxxxxx.json      ran once; a repeat is refused
//! ```
//!
//! The id is a short fingerprint of the tool and every argument. The record itself holds the
//! full tool and arguments, and the gate compares those too, so two calls that share an id
//! never release each other. A granted approval is spent by one atomic rename.

use crate::fsx;
use crate::json::{self, Object, Value};
use crate::sha256::{self, Sha256};
use crate::utc::{self, Clock};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const PENDING: &str = "pending";
pub const GRANTED: &str = "granted";
pub const USED: &str = "used";

/// `A-` and the first 6 hex digits of SHA-256 over `[tool, *args]`, each part UTF-8 with a
/// 4-byte big-endian length prefix (so `["ab", "c"]` and `["a", "bc"]` never collide).
pub fn fingerprint(tool: &str, args: &[String]) -> String {
    let mut h = Sha256::new();
    for part in std::iter::once(tool).chain(args.iter().map(String::as_str)) {
        let b = part.as_bytes();
        h.update(&(b.len() as u32).to_be_bytes());
        h.update(b);
    }
    let hex = sha256::hex(&h.finish());
    format!("A-{}", &hex[..6])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Consumed,
    Requested,
    AlreadyUsed,
    StillPending,
    Mismatch,
    /// The record holds JSON this reader refuses on purpose (a lone surrogate escape, or
    /// nesting deeper than 512). Python reads it; argv-gate denies and leaves it in place.
    Unreadable,
}

/// What `_same` finds in a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Same {
    Yes,
    No,
    Unreadable,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Consumed => "consumed",
            Status::Requested => "requested",
            Status::AlreadyUsed => "already-used",
            Status::StillPending => "still-pending",
            Status::Mismatch => "mismatch",
            Status::Unreadable => "unreadable",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub allowed: bool,
    pub approval_id: String,
    pub status: Status,
}

/// Something the Python gate would have raised out of `Approvals.check`; the hook turns it
/// into "Gate error, denied: <name>".
#[derive(Debug, PartialEq, Eq)]
pub struct Raised(pub String);

impl From<io::Error> for Raised {
    fn from(e: io::Error) -> Self {
        Raised(fsx::exception_name(&e).to_string())
    }
}

pub struct Approvals {
    root: PathBuf,
}

impl Approvals {
    /// `Approvals(state)`: creates the three folders when missing.
    pub fn open(state: &Path) -> Result<Approvals, Raised> {
        let root = state.join("approvals");
        for sub in [PENDING, GRANTED, USED] {
            fsx::mkdir_p(&root.join(sub))?;
        }
        Ok(Approvals { root })
    }

    pub fn path(&self, where_: &str, approval_id: &str) -> PathBuf {
        self.root.join(where_).join(format!("{approval_id}.json"))
    }

    /// `_same`: does the record hold exactly this tool and these arguments?
    fn same(&self, path: &Path, tool: &str, args: &[String]) -> Result<Same, Raised> {
        let Ok(bytes) = fs::read(path) else {
            return Ok(Same::No); // OSError
        };
        let text = String::from_utf8(bytes).map_err(|_| Raised("UnicodeDecodeError".into()))?;
        let data = match json::parse(&text) {
            Ok(v) => v,
            Err(e) if e.kind == json::ErrorKind::IntTooLong => {
                return Err(Raised("ValueError".into()));
            }
            // Valid JSON that this reader refuses on purpose: Python would read it.
            Err(e)
                if matches!(
                    e.kind,
                    json::ErrorKind::LoneSurrogate | json::ErrorKind::TooDeep
                ) =>
            {
                return Ok(Same::Unreadable);
            }
            // JSONDecodeError: never a match, as in Python.
            Err(_) => return Ok(Same::No),
        };
        let Value::Object(obj) = data else {
            return Err(Raised("AttributeError".into())); // data.get on a non-dict
        };
        let tool_ok = obj.get("tool").and_then(Value::as_str) == Some(tool);
        let args_ok = match obj.get("args") {
            Some(Value::Array(items)) => {
                items.len() == args.len()
                    && items
                        .iter()
                        .zip(args)
                        .all(|(v, a)| v.as_str() == Some(a.as_str()))
            }
            _ => false,
        };
        Ok(if tool_ok && args_ok {
            Same::Yes
        } else {
            Same::No
        })
    }

    /// `Approvals.check`.
    pub fn check(
        &self,
        tool: &str,
        args: &[String],
        reason: &str,
        requested_by: &str,
        clock: &Clock,
    ) -> Result<Outcome, Raised> {
        self.check_with_id(
            &fingerprint(tool, args),
            tool,
            args,
            reason,
            requested_by,
            clock,
        )
    }

    /// `check` with the id given, the seam the shared-id test uses.
    pub fn check_with_id(
        &self,
        aid: &str,
        tool: &str,
        args: &[String],
        reason: &str,
        requested_by: &str,
        clock: &Clock,
    ) -> Result<Outcome, Raised> {
        let out = |allowed, status| Outcome {
            allowed,
            approval_id: aid.to_string(),
            status,
        };
        let used = self.path(USED, aid);
        if used.exists() {
            let status = match self.same(&used, tool, args)? {
                Same::Yes => Status::AlreadyUsed,
                Same::No => Status::Mismatch,
                Same::Unreadable => Status::Unreadable,
            };
            return Ok(out(false, status));
        }
        let granted = self.path(GRANTED, aid);
        if granted.exists() {
            match self.same(&granted, tool, args)? {
                Same::Yes => {}
                Same::No => return Ok(out(false, Status::Mismatch)),
                Same::Unreadable => return Ok(out(false, Status::Unreadable)),
            }
            match fs::rename(&granted, &used) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Ok(out(false, Status::AlreadyUsed));
                }
                Err(e) => return Err(e.into()),
            }
            stamp(&used, &[("used_at", utc::format(clock()))])?;
            return Ok(out(true, Status::Consumed));
        }
        let pending = self.path(PENDING, aid);
        if pending.exists() {
            let status = match self.same(&pending, tool, args)? {
                Same::Yes => Status::StillPending,
                Same::No => Status::Mismatch,
                Same::Unreadable => Status::Unreadable,
            };
            return Ok(out(false, status));
        }
        let mut data = Object::new();
        data.insert("id", Value::str(aid));
        data.insert("tool", Value::str(tool));
        data.insert(
            "args",
            Value::Array(args.iter().map(|a| Value::str(a)).collect()),
        );
        data.insert("reason", Value::str(reason));
        data.insert("requested_by", Value::str(requested_by));
        data.insert("requested_at", Value::Str(utc::format(clock())));
        write_record(&pending, &Value::Object(data))?;
        Ok(out(false, Status::Requested))
    }
}

/// `_write_json`: `json.dumps(data, indent=2) + "\n"` through a `.tmp` file and a rename.
pub fn write_record(path: &Path, data: &Value) -> io::Result<()> {
    fsx::write_replace(path, &(json::dumps_indent2(data) + "\n"))
}

/// `_stamp`: read the record, set the fields (in place when present), write it back.
pub fn stamp(path: &Path, fields: &[(&str, String)]) -> Result<Object, Raised> {
    let bytes = fs::read(path)?;
    let text = String::from_utf8(bytes).map_err(|_| Raised("UnicodeDecodeError".into()))?;
    let data = match json::parse(&text) {
        Ok(v) => v,
        Err(e) if e.kind == json::ErrorKind::IntTooLong => return Err(Raised("ValueError".into())),
        Err(_) => return Err(Raised("JSONDecodeError".into())),
    };
    let Value::Object(mut obj) = data else {
        return Err(Raised("AttributeError".into()));
    };
    for (k, v) in fields {
        obj.insert(k, Value::str(v));
    }
    write_record(path, &Value::Object(obj.clone()))?;
    Ok(obj)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_length_prefixed() {
        let a = fingerprint("pay", &["ab".into(), "c".into()]);
        let b = fingerprint("pay", &["a".into(), "bc".into()]);
        assert_ne!(a, b);
        assert!(a.starts_with("A-") && a.len() == 8);
    }
}
