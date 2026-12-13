// SPDX-License-Identifier: GPL-3.0-or-later
//! `DataStorage` wrappers over the `pass-db` models (the same pattern as
//! pass-cli's `storage/*.rs`, written for Passgate). Everything is keyed by
//! the user id set after login or session load; without a user id reads
//! return nothing and writes are skipped.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow};
use async_trait::async_trait;
use pass::OrganizationInfo;
use pass::domain::{
    CoreEventStorage, CursorEntry, DataStorage, DecryptedFolderKey, DecryptedShareKey, FolderId, FolderKeyStorage,
    OrganizationPolicyEntry, OrganizationPolicyStorage, ShareId, ShareKeyStorage,
};
use pass_db::{CoreEventCursorModel, DatabaseManager, FolderKeyModel, OrganizationPolicyModel, ShareKeyModel};
use tokio::sync::RwLock;

/// Cached organization policies older than this are ignored.
const ORGANIZATION_POLICY_TTL_SECS: i64 = 3600;

/// The current user id, shared by all wrappers.
pub type UserIdCell = Arc<RwLock<Option<String>>>;

/// The four storages over one encrypted database.
pub struct DbDataStorage {
    db: DatabaseManager,
    user_id: UserIdCell,
}

impl DbDataStorage {
    /// Wraps `db`; `user_id` is shared with the owner (set after login).
    pub fn new(db: DatabaseManager, user_id: UserIdCell) -> Self {
        Self { db, user_id }
    }

    fn part(&self) -> Arc<DbPart> {
        Arc::new(DbPart { db: self.db.clone(), user_id: self.user_id.clone() })
    }
}

#[async_trait]
impl DataStorage for DbDataStorage {
    async fn get_share_key_storage(&self) -> Arc<dyn ShareKeyStorage> {
        self.part()
    }
    async fn get_folder_key_storage(&self) -> Arc<dyn FolderKeyStorage> {
        self.part()
    }
    async fn get_core_event_storage(&self) -> Arc<dyn CoreEventStorage> {
        self.part()
    }
    async fn get_organization_policy_storage(&self) -> Arc<dyn OrganizationPolicyStorage> {
        self.part()
    }
}

/// One handle implementing every storage trait.
struct DbPart {
    db: DatabaseManager,
    user_id: UserIdCell,
}

impl DbPart {
    async fn user(&self) -> Option<String> {
        self.user_id.read().await.clone()
    }
}

fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[async_trait]
impl ShareKeyStorage for DbPart {
    async fn get_share_keys(&self, share_id: &ShareId) -> Result<Option<Vec<DecryptedShareKey>>> {
        let Some(user) = self.user().await else { return Ok(None) };
        let models = ShareKeyModel::get_by_share_id(&self.db, &user, share_id.value()).await?;
        if models.is_empty() {
            return Ok(None);
        }
        Ok(Some(models.into_iter().map(|m| DecryptedShareKey::new(m.key_rotation, m.share_key)).collect()))
    }

    async fn store_share_keys(&self, share_id: &ShareId, share_keys: Vec<DecryptedShareKey>) -> Result<()> {
        let Some(user) = self.user().await else {
            tracing::warn!("no user id set, skipping share key storage");
            return Ok(());
        };
        for key in share_keys {
            ShareKeyModel::insert(&self.db, &user, share_id.value(), key.key_rotation, key.key().to_vec()).await?;
        }
        Ok(())
    }
}

#[async_trait]
impl FolderKeyStorage for DbPart {
    async fn get_folder_keys(
        &self,
        share_id: &ShareId,
        folder_id: &FolderId,
    ) -> Result<Option<Vec<DecryptedFolderKey>>> {
        let Some(user) = self.user().await else { return Ok(None) };
        let models = FolderKeyModel::get_by_folder_id(&self.db, &user, share_id.value(), folder_id.value()).await?;
        if models.is_empty() {
            return Ok(None);
        }
        Ok(Some(models.into_iter().map(|m| DecryptedFolderKey::new(m.key_rotation, m.folder_key)).collect()))
    }

    async fn store_folder_keys(
        &self,
        share_id: &ShareId,
        folder_id: &FolderId,
        folder_keys: Vec<DecryptedFolderKey>,
    ) -> Result<()> {
        let Some(user) = self.user().await else {
            tracing::warn!("no user id set, skipping folder key storage");
            return Ok(());
        };
        for key in folder_keys {
            FolderKeyModel::insert(
                &self.db,
                &user,
                share_id.value(),
                folder_id.value(),
                key.key_rotation,
                key.key().to_vec(),
            )
            .await?;
        }
        Ok(())
    }
}

#[async_trait]
impl CoreEventStorage for DbPart {
    async fn get_cursor(&self) -> Result<Option<CursorEntry>> {
        let Some(user) = self.user().await else { return Ok(None) };
        Ok(CoreEventCursorModel::get(&self.db, &user)
            .await?
            .map(|m| CursorEntry { event_id: m.event_id, updated_at: m.updated_at }))
    }

    async fn set_cursor(&self, event_id: &str) -> Result<()> {
        let Some(user) = self.user().await else {
            tracing::warn!("no user id set, skipping core event cursor storage");
            return Ok(());
        };
        CoreEventCursorModel::upsert(&self.db, &user, event_id).await
    }
}

#[async_trait]
impl OrganizationPolicyStorage for DbPart {
    async fn get_policy(&self) -> Result<Option<OrganizationPolicyEntry>> {
        let Some(user) = self.user().await else { return Ok(None) };
        let Some(m) = OrganizationPolicyModel::get(&self.db, &user).await? else { return Ok(None) };
        if now_secs() - m.updated_at >= ORGANIZATION_POLICY_TTL_SECS {
            return Ok(None);
        }
        let policy: OrganizationInfo =
            serde_json::from_str(&m.policy_json).map_err(|_| anyhow!("error parsing cached organization policy"))?;
        Ok(Some(OrganizationPolicyEntry { policy, updated_at: m.updated_at }))
    }

    async fn set_policy(&self, policy: &OrganizationInfo) -> Result<()> {
        let Some(user) = self.user().await else {
            return Err(anyhow!("no user id set, cannot store organization policy"));
        };
        OrganizationPolicyModel::upsert(&self.db, &user, policy).await
    }
}
