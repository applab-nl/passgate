// SPDX-License-Identifier: GPL-3.0-or-later
//! Backup and atomic rewrite of the env file.

use crate::exit::Failure;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// A validated env file and the backup path `commit` will create.
#[derive(Debug)]
pub struct Target {
    /// Canonical path of the env file.
    pub path: PathBuf,
    /// `<file>.pgate-backup`, next to the file.
    pub backup: PathBuf,
}

/// Checks everything that can be checked before the prompt.
pub fn preflight(file: &Path) -> Result<Target, Failure> {
    let meta = std::fs::symlink_metadata(file)
        .map_err(|e| Failure::bad_request(format!("cannot read {}: {e}", file.display())))?;
    if meta.file_type().is_symlink() {
        return Err(Failure::bad_request(format!("{} is a symlink; pass the real file", file.display())));
    }
    if !meta.is_file() {
        return Err(Failure::bad_request(format!("{} is not a regular file", file.display())));
    }
    let path =
        std::fs::canonicalize(file).map_err(|e| Failure::error(format!("cannot resolve {}: {e}", file.display())))?;
    let (dir, name) = match (path.parent(), path.file_name()) {
        (Some(d), Some(n)) => (d.to_owned(), n.to_owned()),
        _ => return Err(Failure::bad_request(format!("{} has no file name", path.display()))),
    };
    let mut backup_name = name;
    backup_name.push(".pgate-backup");
    let backup = dir.join(&backup_name);
    if std::fs::symlink_metadata(&backup).is_ok() {
        return Err(Failure::bad_request(format!("{} already exists; move it away first", backup.display())));
    }
    if in_git_work_tree(&dir)? && !git_ignores(&dir, &backup) {
        return Err(Failure::bad_request(format!(
            "add \"{}\" (or \"*.pgate-backup\") to .gitignore, and if it is tracked, untrack it with git rm --cached",
            backup_name.to_string_lossy()
        )));
    }
    Ok(Target { path, backup })
}

/// A git command for `dir` that cannot run commands from the repo's own config.
/// The user's global config stays: a global `core.excludesFile` is a real ignore source.
fn git(dir: &Path) -> Command {
    let mut c = Command::new("git");
    c.args(["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"])
        .arg("-C")
        .arg(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("LC_ALL", "C")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .stdin(Stdio::null());
    c
}

/// True when `dir` is inside a git work tree. Missing `git` or "not a git
/// repository" count as outside; any other git failure refuses (fail closed).
fn in_git_work_tree(dir: &Path) -> Result<bool, Failure> {
    let Ok(out) = git(dir).args(["rev-parse", "--is-inside-work-tree"]).output() else {
        return Ok(false);
    };
    if out.status.success() {
        return Ok(out.stdout.starts_with(b"true"));
    }
    if String::from_utf8_lossy(&out.stderr).contains("not a git repository") {
        return Ok(false);
    }
    Err(Failure::bad_request(format!(
        "cannot tell whether {} is in a git work tree (git {}); fix the repository and retry",
        dir.display(),
        out.status
    )))
}

fn git_ignores(dir: &Path, path: &Path) -> bool {
    git(dir)
        .args(["check-ignore", "-q"])
        .arg(path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Re-reads the file and refuses if it no longer holds `original`, the bytes
/// read before the prompt: a rewrite would drop whatever changed meanwhile.
pub fn ensure_unchanged(t: &Target, original: &[u8]) -> Result<(), Failure> {
    let now = Zeroizing::new(
        std::fs::read(&t.path)
            .map_err(|e| Failure::error(format!("cannot re-read {} ({e}); it was not rewritten", t.path.display())))?,
    );
    if now.as_slice() != original {
        return Err(Failure::error(format!(
            "{} changed while waiting for approval; it was not rewritten",
            t.path.display()
        )));
    }
    Ok(())
}

/// Writes the backup, then atomically replaces the file with `rewritten`.
///
/// If the rename fails the backup is kept and the original is untouched.
pub fn commit(t: &Target, original: &[u8], rewritten: &[u8]) -> Result<(), Failure> {
    write_new(&t.backup, original).map_err(|e| Failure::error(format!("cannot write {}: {e}", t.backup.display())))?;
    let dir = t.path.parent().ok_or_else(|| Failure::error("env file has no parent directory"))?;
    let tmp = dir.join(format!(".pgate-tmp-{}-{:x}", std::process::id(), nanos()));
    // write_new removes its own partial file; only a created temp needs cleanup here.
    let result = write_new(&tmp, rewritten).and_then(|()| {
        std::fs::rename(&tmp, &t.path).inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
    });
    if let Err(e) = result {
        return Err(Failure::error(format!(
            "cannot rewrite {} ({e}); the original is unchanged and the backup is at {}",
            t.path.display(),
            t.backup.display()
        )));
    }
    // Persist the rename; failure here cannot undo it, so it is best effort.
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// Creates `path` exclusively with mode 0600, writes `bytes` and fsyncs.
/// If a write fails after the file was created, the partial file is removed.
/// A failed `open` (for example `AlreadyExists`) never removes anything.
fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    if written.is_err() {
        let _ = std::fs::remove_file(path);
    }
    written
}

fn nanos() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::process::Command;

    fn git_available() -> bool {
        Command::new("git").arg("--version").output().is_ok()
    }

    fn git_init(dir: &Path) {
        let ok = Command::new("git").arg("-C").arg(dir).args(["init", "-q"]).status().unwrap().success();
        assert!(ok);
        // Isolate from a developer's global excludes.
        let empty = dir.join(".git").join("empty-excludes");
        std::fs::write(&empty, b"").unwrap();
        let ok = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["config", "core.excludesFile"])
            .arg(&empty)
            .status()
            .unwrap()
            .success();
        assert!(ok);
    }

    fn env_file(dir: &Path) -> PathBuf {
        let p = dir.join(".env");
        std::fs::write(&p, b"A=1\n").unwrap();
        p
    }

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn preflight_refuses_symlink() {
        let d = tempfile::tempdir().unwrap();
        let real = env_file(d.path());
        let link = d.path().join("link.env");
        symlink(&real, &link).unwrap();
        let err = preflight(&link).unwrap_err();
        assert!(err.message.contains("symlink"), "{}", err.message);
    }

    #[test]
    fn preflight_refuses_existing_backup() {
        let d = tempfile::tempdir().unwrap();
        let f = env_file(d.path());
        std::fs::write(d.path().join(".env.pgate-backup"), b"old").unwrap();
        let err = preflight(&f).unwrap_err();
        assert!(err.message.contains("already exists"), "{}", err.message);
    }

    #[test]
    fn preflight_refuses_unignored_backup_in_git() {
        if !git_available() {
            eprintln!("git missing: skipping");
            return;
        }
        let d = tempfile::tempdir().unwrap();
        git_init(d.path());
        let f = env_file(d.path());
        let err = preflight(&f).unwrap_err();
        assert!(err.message.contains(".gitignore"), "{}", err.message);
        assert!(err.message.contains(".env.pgate-backup"), "{}", err.message);
    }

    #[test]
    fn preflight_accepts_ignored_backup() {
        if !git_available() {
            eprintln!("git missing: skipping");
            return;
        }
        let d = tempfile::tempdir().unwrap();
        git_init(d.path());
        std::fs::write(d.path().join(".gitignore"), "*.pgate-backup\n").unwrap();
        let f = env_file(d.path());
        let t = preflight(&f).unwrap();
        assert_eq!(t.backup.file_name().unwrap(), ".env.pgate-backup");
    }

    #[test]
    fn preflight_refuses_when_git_fails_for_other_reasons() {
        if !git_available() {
            eprintln!("git missing: skipping");
            return;
        }
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join(".git"), b"garbage").unwrap();
        let f = env_file(d.path());
        let err = preflight(&f).unwrap_err();
        assert!(err.message.contains("git work tree"), "{}", err.message);
    }

    #[test]
    fn write_new_never_removes_existing_file() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x");
        std::fs::write(&p, b"keep").unwrap();
        assert!(write_new(&p, b"new").is_err());
        assert_eq!(std::fs::read(&p).unwrap(), b"keep");
    }

    #[test]
    fn preflight_refuses_tracked_backup_even_if_ignored() {
        if !git_available() {
            eprintln!("git missing: skipping");
            return;
        }
        let d = tempfile::tempdir().unwrap();
        git_init(d.path());
        std::fs::write(d.path().join(".gitignore"), "*.pgate-backup\n").unwrap();
        let f = env_file(d.path());
        let backup = d.path().join(".env.pgate-backup");
        std::fs::write(&backup, b"old").unwrap();
        let run = |args: &[&str]| {
            let ok = Command::new("git")
                .arg("-C")
                .arg(d.path())
                .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"])
                .args(args)
                .output()
                .unwrap()
                .status
                .success();
            assert!(ok, "git {args:?}");
        };
        run(&["add", "-f", ".env.pgate-backup"]);
        run(&["commit", "-q", "-m", "tracked backup"]);
        std::fs::remove_file(&backup).unwrap();
        let err = preflight(&f).unwrap_err();
        assert!(err.message.contains(".gitignore"), "{}", err.message);
        assert!(err.message.contains("git rm --cached"), "{}", err.message);
    }

    #[test]
    fn preflight_accepts_outside_git() {
        let d = tempfile::tempdir().unwrap();
        let f = env_file(d.path());
        let t = preflight(&f).unwrap();
        assert_eq!(t.path, std::fs::canonicalize(&f).unwrap());
        assert_eq!(t.backup.parent(), t.path.parent());
    }

    #[test]
    fn ensure_unchanged_refuses_a_file_changed_since_it_was_read() {
        let d = tempfile::tempdir().unwrap();
        let f = env_file(d.path());
        let t = preflight(&f).unwrap();
        ensure_unchanged(&t, b"A=1\n").unwrap();
        std::fs::write(&f, b"A=2\n").unwrap();
        let err = ensure_unchanged(&t, b"A=1\n").unwrap_err();
        assert!(err.message.contains("changed while waiting for approval"), "{}", err.message);
        assert!(err.message.contains("it was not rewritten"), "{}", err.message);
        assert!(!err.message.contains("A="), "{}", err.message);
        assert!(!t.backup.exists());
        assert_eq!(std::fs::read(&f).unwrap(), b"A=2\n");
    }

    #[test]
    fn commit_writes_backup_and_rewrites_atomically() {
        let d = tempfile::tempdir().unwrap();
        let f = env_file(d.path());
        let t = preflight(&f).unwrap();
        commit(&t, b"A=1\n", b"A=pass://v/i/f\n").unwrap();
        assert_eq!(std::fs::read(&t.backup).unwrap(), b"A=1\n");
        assert_eq!(std::fs::read(&t.path).unwrap(), b"A=pass://v/i/f\n");
        assert_eq!(mode(&t.backup), 0o600);
        assert_eq!(mode(&t.path), 0o600);
        let names: Vec<_> = std::fs::read_dir(d.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names.len(), 2, "no temp file left: {names:?}");
    }

    #[test]
    fn commit_keeps_backup_and_original_when_rename_fails() {
        let d = tempfile::tempdir().unwrap();
        let f = env_file(d.path());
        let mut t = preflight(&f).unwrap();
        // Rename onto a non-empty directory fails.
        let dir_target = d.path().join("sub");
        std::fs::create_dir(&dir_target).unwrap();
        std::fs::write(dir_target.join("x"), b"x").unwrap();
        t.path = dir_target;
        assert!(commit(&t, b"A=1\n", b"B=2\n").is_err());
        assert_eq!(std::fs::read(&t.backup).unwrap(), b"A=1\n");
        assert_eq!(std::fs::read(&f).unwrap(), b"A=1\n");
        let names: Vec<_> = std::fs::read_dir(d.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names.len(), 3, "temp file removed: {names:?}");
    }
}
