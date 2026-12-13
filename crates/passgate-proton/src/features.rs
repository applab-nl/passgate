// SPDX-License-Identifier: GPL-3.0-or-later
//! The [`pass::ClientFeatures`] aggregate for Passgate.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context as _, Result};
use async_trait::async_trait;
use pass::domain::{
    AccountCrypto, DataStorage, FsStorage, LocalKeyProvider, NoopTelemetryHandler, PgpCrypto, TelemetryHandler,
};
use pass::pgp::{NativePgpCrypto, ProtonAccountCrypto};
use pass_db::DatabaseManager;
use pass_fs::RealFsStorage;

use crate::fsutil;
use crate::storage::{DbDataStorage, UserIdCell};

/// Upstream ports wired for Passgate: upstream PGP/account crypto, the
/// real file system under the base directory (files `passphrases.enc`,
/// `user_keys.enc`, `pat_key`, all encrypted by `pass` with the local key),
/// the `SQLCipher` database keyed with the local key, and no telemetry (D11:
/// a no-op handler; Passgate never calls `send_telemetry_events`).
pub struct PassgateFeatures {
    base_dir: PathBuf,
    key_provider: Arc<dyn LocalKeyProvider>,
    fs: Arc<RealFsStorage>,
    data: Arc<dyn DataStorage>,
    user_id: UserIdCell,
    invalidated: AtomicBool,
}

impl PassgateFeatures {
    /// Opens (creating if needed) `<base_dir>/passgate.db` with the key
    /// from `key_provider`. Fails when the key is not available.
    pub async fn open(base_dir: &Path, key_provider: Arc<dyn LocalKeyProvider>) -> Result<Self> {
        fsutil::ensure_private_dir(base_dir).context("error preparing the data directory")?;
        let key = key_provider.get_key().await?;
        let db_path = base_dir.join(crate::DATABASE_FILE);
        let db = DatabaseManager::new_with_path(db_path.to_string_lossy().into_owned(), key)
            .await
            .context("error opening the local database")?;
        // The directory is 0700 already; tighten the file too (best effort,
        // it may not exist until the first write).
        let _ = std::fs::set_permissions(&db_path, std::os::unix::fs::PermissionsExt::from_mode(0o600));
        let user_id = UserIdCell::default();
        Ok(Self {
            base_dir: base_dir.to_owned(),
            key_provider,
            fs: Arc::new(RealFsStorage::new(base_dir.to_owned())),
            data: Arc::new(DbDataStorage::new(db, user_id.clone())),
            user_id,
            invalidated: AtomicBool::new(false),
        })
    }

    /// Sets the user the cached keys belong to (after login/session load).
    pub async fn set_user_id(&self, user_id: Option<String>) {
        *self.user_id.write().await = user_id;
    }

    /// Whether the library reported that the server invalidated the session.
    pub fn session_invalidated(&self) -> bool {
        self.invalidated.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl pass::ClientFeatures for PassgateFeatures {
    async fn get_local_key_provider(&self) -> Result<Arc<dyn LocalKeyProvider>> {
        Ok(self.key_provider.clone())
    }
    async fn get_account_crypto(&self) -> Arc<dyn AccountCrypto> {
        Arc::new(ProtonAccountCrypto)
    }
    async fn get_fs(&self) -> Arc<dyn FsStorage> {
        self.fs.clone()
    }
    async fn get_pgp_crypto(&self) -> Arc<dyn PgpCrypto> {
        Arc::new(NativePgpCrypto)
    }
    async fn get_telemetry_handler(&self) -> Arc<dyn TelemetryHandler> {
        Arc::new(NoopTelemetryHandler)
    }
    async fn get_data_storage(&self) -> Result<Arc<dyn DataStorage>> {
        Ok(self.data.clone())
    }

    /// The server ended the session: mark it and wipe the local session
    /// files so `status` reports logged out.
    async fn on_session_invalidated(&self) -> Result<()> {
        self.invalidated.store(true, Ordering::SeqCst);
        let base = self.base_dir.clone();
        tokio::task::spawn_blocking(move || fsutil::wipe_local_files(&base))
            .await
            .context("cleanup task failed")?
            .context("error wiping local session files")
    }
}
