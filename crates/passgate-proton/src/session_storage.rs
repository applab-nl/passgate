// SPDX-License-Identifier: GPL-3.0-or-later
//! [`pass::SessionStorage`] over a single file.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use async_trait::async_trait;

use crate::fsutil;

/// File name of the stored session inside the base directory.
pub const SESSION_FILE: &str = "session.bin";

/// Stores the upstream session blob in `<base_dir>/session.bin`.
///
/// INV-2: the blob is stored as-is because `pass` already encrypts it with
/// the local key (AES-256-GCM, `PassSessionStore::serialize`) before calling
/// [`pass::SessionStorage::save`]; this type only ever sees ciphertext.
/// Files are written atomically (temp file, fsync, rename), the directory is
/// 0700, the file 0600, and symlinks are refused. Only the daemon touches
/// the file, so there is no cross-process lock.
#[derive(Clone, Debug)]
pub struct FileSessionStorage {
    path: PathBuf,
}

impl FileSessionStorage {
    /// Storage for `<base_dir>/session.bin`.
    pub fn new(base_dir: &Path) -> Self {
        Self { path: base_dir.join(SESSION_FILE) }
    }

    /// The file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether the session file exists (does not need the key).
    pub fn exists_now(&self) -> bool {
        fsutil::is_regular_file(&self.path)
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> std::io::Result<T> + Send + 'static) -> Result<T> {
    Ok(tokio::task::spawn_blocking(f).await.context("session storage task failed")??)
}

#[async_trait]
impl pass::SessionStorage for FileSessionStorage {
    async fn load(&self) -> Result<Option<Vec<u8>>> {
        let p = self.path.clone();
        blocking(move || fsutil::read_regular(&p)).await.context("error reading session")
    }

    async fn save(&self, data: &[u8]) -> Result<()> {
        let p = self.path.clone();
        let data = data.to_vec();
        blocking(move || fsutil::write_atomic(&p, &data)).await.context("error writing session")
    }

    async fn exists(&self) -> bool {
        self.exists_now()
    }

    async fn delete(&self) -> Result<()> {
        let p = self.path.clone();
        blocking(move || fsutil::remove_if_exists(&p)).await.context("error deleting session")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pass::SessionStorage as _;
    use std::os::unix::fs::PermissionsExt;

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).expect("meta").permissions().mode() & 0o777
    }

    #[tokio::test]
    async fn save_load_roundtrip_with_private_modes() {
        let tmp = tempfile::tempdir().expect("tmp");
        let base = tmp.path().join("state");
        let s = FileSessionStorage::new(&base);
        assert!(!s.exists().await);
        assert_eq!(s.load().await.expect("load"), None);
        s.save(b"ciphertext-1").await.expect("save");
        assert!(s.exists().await);
        assert_eq!(mode(&base), 0o700);
        assert_eq!(mode(s.path()), 0o600);
        s.save(b"ciphertext-2").await.expect("overwrite");
        assert_eq!(s.load().await.expect("load").as_deref(), Some(&b"ciphertext-2"[..]));
        s.delete().await.expect("delete");
        assert!(!s.exists().await);
        s.delete().await.expect("delete twice is fine");
    }

    #[tokio::test]
    async fn save_is_atomic_and_leaves_no_temp_files() {
        let tmp = tempfile::tempdir().expect("tmp");
        let s = FileSessionStorage::new(tmp.path());
        for i in 0..5u8 {
            s.save(&[i; 64]).await.expect("save");
        }
        let names: Vec<String> = std::fs::read_dir(tmp.path())
            .expect("ls")
            .map(|e| e.expect("e").file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec![SESSION_FILE.to_owned()]);
    }

    #[tokio::test]
    async fn existing_dir_is_tightened_to_0700() {
        let tmp = tempfile::tempdir().expect("tmp");
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o755)).expect("chmod");
        FileSessionStorage::new(tmp.path()).save(b"x").await.expect("save");
        assert_eq!(mode(tmp.path()), 0o700);
    }

    #[tokio::test]
    async fn refuses_symlinked_session_file() {
        let tmp = tempfile::tempdir().expect("tmp");
        let target = tmp.path().join("elsewhere");
        std::fs::write(&target, b"victim").expect("write");
        let s = FileSessionStorage::new(tmp.path());
        std::os::unix::fs::symlink(&target, s.path()).expect("symlink");
        assert!(s.load().await.is_err());
        assert!(s.save(b"new").await.is_err());
        assert!(!s.exists().await);
        assert_eq!(std::fs::read(&target).expect("read"), b"victim");
    }

    #[tokio::test]
    async fn refuses_symlinked_base_dir() {
        let tmp = tempfile::tempdir().expect("tmp");
        let real = tmp.path().join("real");
        std::fs::create_dir(&real).expect("mkdir");
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        assert!(FileSessionStorage::new(&link).save(b"x").await.is_err());
        assert!(!real.join(SESSION_FILE).exists());
    }

    #[test]
    fn no_cross_process_lock() {
        let s = FileSessionStorage::new(Path::new("/nonexistent"));
        assert!(s.cross_process_lock().is_none());
    }
}
