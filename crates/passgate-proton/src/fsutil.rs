// SPDX-License-Identifier: GPL-3.0-or-later
//! Private file helpers: directory 0700, files 0600, atomic writes, no
//! symlinks (HANDOVER section 11).

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Files the adapter (or the upstream library through our `FsStorage`)
/// writes into the base directory. All are removed on logout.
pub const LOCAL_FILES: &[&str] = &[
    crate::session_storage::SESSION_FILE,
    crate::DATABASE_FILE,
    "passgate.db-wal",
    "passgate.db-shm",
    "passgate.db-journal",
    "passphrases.enc",
    "user_keys.enc",
    "pat_key",
];

fn refuse_symlink(path: &Path) -> io::Error {
    io::Error::other(format!("refusing symlink: {}", path.display()))
}

/// Creates `dir` with mode 0700 if missing; refuses a symlink or a
/// non-directory; tightens the mode of an existing directory to 0700.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_symlink() => Err(refuse_symlink(dir)),
        Ok(m) if !m.is_dir() => Err(io::Error::other(format!("not a directory: {}", dir.display()))),
        Ok(m) => {
            if m.permissions().mode() & 0o777 != 0o700 {
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => DirBuilder::new().recursive(true).mode(0o700).create(dir),
        Err(e) => Err(e),
    }
}

/// Reads a regular file; `None` if it does not exist. Refuses symlinks.
pub fn read_regular(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(refuse_symlink(path)),
        Ok(m) if !m.is_file() => Err(io::Error::other(format!("not a regular file: {}", path.display()))),
        Ok(_) => {
            let mut f = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path)?;
            let mut buf = Vec::new();
            io::Read::read_to_end(&mut f, &mut buf)?;
            Ok(Some(buf))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Whether `path` is a regular file (not a symlink).
pub fn is_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file())
}

fn temp_path(path: &Path) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    let name = path.file_name().map_or_else(|| "file".into(), |n| n.to_string_lossy().into_owned());
    path.with_file_name(format!(".{name}.tmp.{}.{n}.{nanos}", std::process::id()))
}

/// Writes `data` to `path` atomically: a fresh 0600 temp file in the same
/// directory (never following symlinks), fsync, rename over the target,
/// fsync of the directory. Refuses a symlink at `path`.
pub fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let dir = path.parent().ok_or_else(|| io::Error::other("path has no parent"))?;
    ensure_private_dir(dir)?;
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(refuse_symlink(path));
    }
    let tmp = temp_path(path);
    let result = (|| {
        let mut f =
            OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        fs::File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Removes a file (or a symlink itself, never its target); missing is fine.
pub fn remove_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Removes every file in [`LOCAL_FILES`] from `base_dir`; returns the first
/// error after trying all of them.
pub fn wipe_local_files(base_dir: &Path) -> io::Result<()> {
    let mut first = Ok(());
    for f in LOCAL_FILES {
        if let Err(e) = remove_if_exists(&base_dir.join(f))
            && first.is_ok()
        {
            first = Err(e);
        }
    }
    first
}
