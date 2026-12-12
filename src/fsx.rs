//! Filesystem helpers that behave like the `pathlib` and `os` calls in the Python gate,
//! and the names Python gives to OS errors (they show up in reason strings).

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

/// The `OSError` subclass Python raises for this error, by errno (PEP 3151).
pub fn exception_name(e: &io::Error) -> &'static str {
    #[cfg(target_os = "linux")]
    const OS: [(i32, &str); 8] = [
        (11, "BlockingIOError"),
        (114, "BlockingIOError"),
        (115, "BlockingIOError"),
        (103, "ConnectionAbortedError"),
        (111, "ConnectionRefusedError"),
        (104, "ConnectionResetError"),
        (108, "BrokenPipeError"),
        (110, "TimeoutError"),
    ];
    #[cfg(not(target_os = "linux"))]
    const OS: [(i32, &str); 8] = [
        (35, "BlockingIOError"),
        (37, "BlockingIOError"),
        (36, "BlockingIOError"),
        (53, "ConnectionAbortedError"),
        (61, "ConnectionRefusedError"),
        (54, "ConnectionResetError"),
        (58, "BrokenPipeError"),
        (60, "TimeoutError"),
    ];
    let Some(code) = e.raw_os_error() else {
        return "OSError";
    };
    match code {
        1 | 13 => "PermissionError",
        2 => "FileNotFoundError",
        3 => "ProcessLookupError",
        4 => "InterruptedError",
        10 => "ChildProcessError",
        17 => "FileExistsError",
        20 => "NotADirectoryError",
        21 => "IsADirectoryError",
        32 => "BrokenPipeError",
        _ => OS
            .iter()
            .find(|(c, _)| *c == code)
            .map_or("OSError", |(_, n)| *n),
    }
}

/// `Path.mkdir(parents=True, exist_ok=True)`.
pub fn mkdir_p(path: &Path) -> io::Result<()> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let parent = match path.parent() {
                Some(p) if p != path && !p.as_os_str().is_empty() => p,
                _ => return Err(e),
            };
            mkdir_p(parent)?;
            match fs::create_dir(path) {
                Ok(()) => Ok(()),
                Err(_) if path.is_dir() => Ok(()),
                Err(e) => Err(e),
            }
        }
        Err(_) if path.is_dir() => Ok(()),
        Err(e) => Err(e),
    }
}

/// `Path(p).resolve()` (non-strict): symlinks resolved as far as the path exists.
pub fn resolve(path: &Path) -> io::Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    if let Ok(p) = fs::canonicalize(&absolute) {
        return Ok(p);
    }
    // Walk up to the deepest ancestor that exists, then append the rest lexically.
    let mut existing = absolute.clone();
    let mut rest: Vec<Component> = Vec::new();
    let comps: Vec<Component> = absolute.components().collect();
    let mut cut = comps.len();
    while cut > 0 {
        existing = comps[..cut].iter().collect();
        if let Ok(p) = fs::canonicalize(&existing) {
            existing = p;
            break;
        }
        cut -= 1;
    }
    rest.extend_from_slice(&comps[cut..]);
    let mut out = existing;
    for c in rest {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    Ok(out)
}

/// `_write_json`: write `path.with_suffix(".tmp")`, then `os.replace` it over `path`.
pub fn write_replace(path: &Path, text: &str) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, text.as_bytes())?;
    fs::rename(&tmp, path)
}

/// A fresh empty directory under the system temp dir, removed on drop.
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(label: &str) -> io::Result<TempDir> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        for _ in 0..1000 {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!(
                "argv-gate-{label}-{}-{nanos:x}-{n}",
                std::process::id()
            ));
            match fs::create_dir(&candidate) {
                Ok(()) => {
                    return Ok(TempDir {
                        path: fs::canonicalize(&candidate)?,
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::other("could not create a temp dir"))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mkdir_p_is_idempotent_and_refuses_files() {
        let t = TempDir::new("fsx").unwrap();
        let deep = t.path().join("a/b/c");
        mkdir_p(&deep).unwrap();
        mkdir_p(&deep).unwrap();
        let file = t.path().join("f");
        fs::write(&file, "x").unwrap();
        let e = mkdir_p(&file).unwrap_err();
        assert_eq!(exception_name(&e), "FileExistsError");
        let e = mkdir_p(&file.join("sub")).unwrap_err();
        assert_eq!(exception_name(&e), "NotADirectoryError");
    }

    #[test]
    fn resolve_handles_missing_tails() {
        let t = TempDir::new("fsx").unwrap();
        let p = resolve(&t.path().join("nope/../x/y")).unwrap();
        assert_eq!(p, t.path().join("x/y"));
    }
}
