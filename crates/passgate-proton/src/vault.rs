// SPDX-License-Identifier: GPL-3.0-or-later
//! [`ProtonVault`]: the [`VaultPort`] over the upstream `PassClient`.

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use parking_lot::RwLock;
use pass::auth::{Authenticator, ClientConfig, TokioContext, TokioExecutor, TokioOs, TokioRuntime};
use pass::custom::{CustomFieldContentPayload, CustomFieldPayload, CustomItemCreatePayload};
use pass::domain::{ExtraFieldKind, Item as UpstreamItem, LocalKeyProvider, Vault, update_field_with_kind};
use pass::login::LoginItemCreatePayload;
use pass::note::NoteItemCreatePayload;
use pass::{FirstTimeSetupKey, PassClient, PassSessionStore, SessionStorage};
use passgate_backend_api::{Item, KeyCell, LoginUi, NewItemSpec, VaultError, VaultPort, VaultStatus};
use passgate_domain::ItemKind;
use passgate_domain::naming::UPSTREAM_APP_NAME;
use passgate_domain::refs::ItemRef;
use passgate_proto::{FieldChange, ItemSummary, VaultInfo};
use tokio::sync::Mutex;

use crate::error::upstream;
use crate::features::PassgateFeatures;
use crate::fields::{current_totp, kind_name, map_item};
use crate::fsutil;
use crate::key_provider::CellKeyProvider;
use crate::login::{Relay, drive};
use crate::matching::{is_active, select_item, select_vault};
use crate::session_storage::FileSessionStorage;

type Client = PassClient<TokioContext>;
type Store = Arc<RwLock<PassSessionStore>>;

/// Handles that hold key material; cached only while unlocked.
#[derive(Clone)]
struct Handles {
    client: Client,
    store: Store,
    features: Arc<PassgateFeatures>,
}

/// Proton Pass behind the [`VaultPort`].
///
/// The database, the HTTP client, the session store and the `PassClient`
/// are built lazily, only while the [`KeyCell`] holds the key, and are
/// dropped by [`VaultPort::on_lock`]. Every data method checks the cell
/// first and fails with [`VaultError::Locked`] when it is empty (INV-1).
/// The upstream in-memory cache is cleared at the start of each operation,
/// so every request sees the server state (changes from other clients).
pub struct ProtonVault {
    base_dir: PathBuf,
    key: KeyCell,
    session: FileSessionStorage,
    cache: Mutex<Option<Handles>>,
}

async fn flush(store: &Store) {
    let snapshot = store.read().clone();
    if snapshot.flush().await.is_err() {
        tracing::warn!("error saving the Proton session");
    }
}

impl ProtonVault {
    /// The adapter storing its files in `base_dir` (session, cache
    /// database, key files) and reading the local key from `key`.
    pub fn new(base_dir: PathBuf, key: KeyCell) -> Self {
        let session = FileSessionStorage::new(&base_dir);
        Self { base_dir, key, session, cache: Mutex::new(None) }
    }

    fn key_provider(&self) -> Arc<dyn LocalKeyProvider> {
        Arc::new(CellKeyProvider::new(self.key.clone()))
    }

    fn check_unlocked(&self) -> Result<(), VaultError> {
        if self.key.is_unlocked() { Ok(()) } else { Err(VaultError::Locked) }
    }

    fn config(&self) -> Result<ClientConfig, VaultError> {
        ClientConfig::new(self.base_dir.clone(), UPSTREAM_APP_NAME).map_err(|e| upstream("configuring the client", &e))
    }

    /// Maps an upstream error; a missing key wins (it was cleared during
    /// the call), and a lost session drops the cached handles.
    async fn fail(&self, step: &str, e: &anyhow::Error) -> VaultError {
        if !self.key.is_unlocked() {
            return VaultError::Locked;
        }
        let mapped = upstream(step, e);
        if matches!(mapped, VaultError::NotLoggedIn) {
            *self.cache.lock().await = None;
        }
        mapped
    }

    async fn wipe_local(&self) -> Result<(), VaultError> {
        let base = self.base_dir.clone();
        tokio::task::spawn_blocking(move || fsutil::wipe_local_files(&base))
            .await
            .map_err(|_| VaultError::Upstream("cleanup task failed".into()))?
            .map_err(|_| VaultError::Upstream("error deleting local files".into()))
    }

    /// The cached handles, building them from the stored session if needed.
    async fn handles(&self) -> Result<Handles, VaultError> {
        self.check_unlocked()?;
        let mut cache = self.cache.lock().await;
        if let Some(h) = cache.as_ref() {
            if !h.features.session_invalidated() {
                return Ok(h.clone());
            }
            *cache = None;
            return Err(VaultError::NotLoggedIn);
        }
        if !self.session.exists_now() {
            return Err(VaultError::NotLoggedIn);
        }
        let h = self.open_session().await?;
        *cache = Some(h.clone());
        Ok(h)
    }

    async fn open_session(&self) -> Result<Handles, VaultError> {
        let kp = self.key_provider();
        let features = match PassgateFeatures::open(&self.base_dir, kp.clone()).await {
            Ok(f) => Arc::new(f),
            Err(e) => return Err(self.fail("opening the local database", &e).await),
        };
        let config = self.config()?;
        let sdk = config.sdk().map_err(|e| upstream("configuring the client", &e))?;
        let storage: Arc<dyn SessionStorage> = Arc::new(self.session.clone());
        let (muon, store) = match pass::auth::client_builder::create_client(
            kp,
            storage,
            &config,
            sdk.clone(),
            TokioOs::default(),
            TokioExecutor,
        )
        .await
        {
            Ok(c) => c,
            Err(e) => return Err(self.fail("loading the session", &e).await),
        };
        let authenticated = match muon.get_session(()).await {
            Some(s) => s.is_authenticated().await,
            None => false,
        };
        let needs_extra_password = store.read().needs_extra_password();
        let user_id = pass::auth::post_login::get_user_id_from_store(store.clone()).await;
        let (true, false, Ok(user_id)) = (authenticated, needs_extra_password, user_id) else {
            // A stored but unusable session: forget it, like pass-cli does.
            tracing::info!("stored Proton session is not usable; removing local data");
            drop((muon, features));
            self.wipe_local().await?;
            return Err(VaultError::NotLoggedIn);
        };
        features.set_user_id(Some(user_id)).await;
        let account_type = store.read().account_type();
        let client = PassClient::new(muon, features.clone(), account_type, sdk);
        pass::bootstrap_event_sync(&client).await;
        Ok(Handles { client, store, features })
    }

    async fn vaults(&self, h: &Handles) -> Result<Vec<Vault>, VaultError> {
        match h.client.list_vaults().await {
            Ok(v) => Ok(v),
            Err(e) => Err(self.fail("listing vaults", &e).await),
        }
    }

    async fn items(&self, h: &Handles, vault: &Vault) -> Result<Vec<UpstreamItem>, VaultError> {
        match h.client.list_items(&vault.share_id).await {
            Ok(v) => Ok(v),
            Err(e) => Err(self.fail("listing items", &e).await),
        }
    }

    /// Resolves the vault and active item a reference points to.
    async fn resolve(&self, h: &Handles, r: &ItemRef) -> Result<(Vault, UpstreamItem), VaultError> {
        let vaults = self.vaults(h).await?;
        let vault = select_vault(&vaults, r.vault())?.clone();
        let items = self.items(h, &vault).await?;
        let item = select_item(&items, r.item(), &vault.content.name)?.clone();
        Ok((vault, item))
    }

    /// Runs `op` with fresh handles (upstream cache cleared) and flushes the
    /// session store afterwards (token refreshes).
    async fn run<T>(&self, op: impl AsyncFnOnce(&Self, &Handles) -> Result<T, VaultError>) -> Result<T, VaultError> {
        let h = self.handles().await?;
        h.client.clear_cache().await;
        let out = Box::pin(op(self, &h)).await;
        flush(&h.store).await;
        out
    }
}

#[async_trait]
impl VaultPort for ProtonVault {
    /// Logged in when the session file exists; needs no key.
    async fn status(&self) -> Result<VaultStatus, VaultError> {
        Ok(VaultStatus { logged_in: self.session.exists_now() })
    }

    /// Web login (`Authenticator::login_web`), then the first-time setup
    /// with the returned key passphrase. Local files left from an earlier
    /// session are removed first (they are bound to the previous key); on
    /// failure the partial local state is removed again.
    async fn login(&self, ui: &mut dyn LoginUi) -> Result<(), VaultError> {
        self.check_unlocked()?;
        *self.cache.lock().await = None;
        self.wipe_local().await?;

        let kp = self.key_provider();
        let features = match PassgateFeatures::open(&self.base_dir, kp.clone()).await {
            Ok(f) => Arc::new(f),
            Err(e) => return Err(self.fail("opening the local database", &e).await),
        };
        let config = self.config()?;
        let sdk = config.sdk().map_err(|e| upstream("configuring the client", &e))?;
        let (relay, mut rx) = Relay::new();
        let auth = Authenticator::new(
            kp,
            Arc::new(self.session.clone()),
            Arc::new(relay.clone()),
            Arc::new(relay),
            config,
            sdk,
            TokioRuntime::<TokioOs, TokioExecutor>::default(),
        );
        let login_features = features.clone();
        let flow = async move {
            let (muon, store) = auth.create_client().await?;
            let (client, passphrase) = auth.login_web(muon, login_features.clone(), store.clone()).await?;
            let user_id = pass::auth::post_login::get_user_id_from_store(store.clone()).await?;
            login_features.set_user_id(Some(user_id)).await;
            pass::bootstrap_event_sync(&client).await;
            auth.complete_login(&client, FirstTimeSetupKey::Passphrase(passphrase)).await?;
            Ok::<_, anyhow::Error>((client, store))
        };
        let outcome = match drive(ui, &mut rx, Box::pin(flow)).await {
            Ok(Ok(done)) => Ok(done),
            Ok(Err(e)) => Err(self.fail("logging in", &e).await),
            Err(ui_err) => Err(ui_err),
        };
        match outcome {
            Ok((client, store)) => {
                flush(&store).await;
                *self.cache.lock().await = Some(Handles { client, store, features });
                Ok(())
            }
            Err(e) => {
                drop(features);
                let _ = self.wipe_local().await;
                Err(e)
            }
        }
    }

    /// `PassClient::logout` (best effort, only when the key is available),
    /// then deletes the session, the database and the key files.
    async fn logout(&self) -> Result<(), VaultError> {
        if self.key.is_unlocked() && self.session.exists_now() {
            if let Ok(h) = self.handles().await {
                if h.client.logout().await.is_err() {
                    tracing::warn!("remote logout failed; removing local data anyway");
                }
                flush(&h.store).await;
            } else {
                tracing::warn!("could not load the session for remote logout");
            }
        }
        *self.cache.lock().await = None;
        self.wipe_local().await
    }

    async fn list_vaults(&self) -> Result<Vec<VaultInfo>, VaultError> {
        self.run(async |me, h| {
            Ok(me
                .vaults(h)
                .await?
                .into_iter()
                .map(|v| VaultInfo { id: v.share_id.value().to_owned(), name: v.content.name })
                .collect())
        })
        .await
    }

    /// Active (non-trashed) items only.
    async fn list_items(&self, vault: Option<&str>) -> Result<Vec<ItemSummary>, VaultError> {
        self.run(async |me, h| {
            let vaults = me.vaults(h).await?;
            let selected: Vec<&Vault> = match vault {
                Some(sel) => vec![select_vault(&vaults, sel)?],
                None => vaults.iter().collect(),
            };
            let mut out = Vec::new();
            for v in selected {
                out.extend(me.items(h, v).await?.into_iter().filter(is_active).map(|i| ItemSummary {
                    id: i.id.value().to_owned(),
                    vault: v.content.name.clone(),
                    kind: kind_name(&i.content.content).to_owned(),
                    title: i.content.title,
                }));
            }
            Ok(out)
        })
        .await
    }

    async fn read_item(&self, reference: &ItemRef) -> Result<Item, VaultError> {
        self.run(async |me, h| {
            let (vault, item) = me.resolve(h, reference).await?;
            Ok(map_item(&item, &vault.content.name, current_totp))
        })
        .await
    }

    /// `create_login` (title, username, password, url) or `create_note`.
    async fn create(&self, item: NewItemSpec) -> Result<String, VaultError> {
        self.check_unlocked()?;
        let NewItemSpec { vault, kind, title, username, url, password, note, fields } = item;
        match kind {
            ItemKind::Login if note.is_some() => return Err(VaultError::Invalid("a login item takes no note".into())),
            ItemKind::Note | ItemKind::Custom if username.is_some() || url.is_some() || password.is_some() => {
                return Err(VaultError::Invalid("a note or custom item takes no username, url or password".into()));
            }
            _ => {}
        }
        self.run(async |me, h| {
            let vaults = me.vaults(h).await?;
            let target = select_vault(&vaults, &vault)?;
            let share_id = target.share_id.clone();
            if me.items(h, target).await?.iter().any(|i| is_active(i) && i.content.title == title) {
                return Err(VaultError::Invalid(format!(
                    "an item titled \"{title}\" already exists in \"{}\"",
                    target.content.name
                )));
            }
            let extra_fields = hidden_extra_fields(&fields);
            let created = match kind {
                ItemKind::Login => {
                    let payload = LoginItemCreatePayload {
                        title,
                        email: None,
                        username,
                        password: password.as_ref().map(|p| p.expose().to_owned()),
                        urls: url.into_iter().collect(),
                        totp_uri: None,
                        extra_fields,
                    };
                    h.client.create_login(&share_id, payload, None).await
                }
                ItemKind::Note => {
                    let payload = NoteItemCreatePayload {
                        title,
                        note: note.as_ref().map(|n| n.expose().to_owned()),
                        extra_fields,
                    };
                    h.client.create_note(&share_id, payload, None).await
                }
                ItemKind::Custom => {
                    let payload = CustomItemCreatePayload {
                        title,
                        note: note.as_ref().map(|n| n.expose().to_owned()),
                        sections: Vec::new(),
                        extra_fields,
                    };
                    h.client.create_custom(&share_id, payload, None).await
                }
            };
            match created {
                Ok(id) => Ok(id.value().to_owned()),
                Err(e) => Err(me.fail("creating the item", &e).await),
            }
        })
        .await
    }

    /// `view_item`, then `update_field_with_kind` per change on a copy of
    /// the item data (unknown names become new hidden fields), then
    /// `update_item`.
    async fn edit(&self, reference: &ItemRef, changes: Vec<FieldChange>) -> Result<(), VaultError> {
        self.run(async |me, h| {
            let (vault, item) = me.resolve(h, reference).await?;
            let details = match h.client.view_item(&vault.share_id, &item.id).await {
                Ok(d) => d,
                Err(e) => return Err(me.fail("reading the item", &e).await),
            };
            let mut data = details.item.content.clone();
            for c in &changes {
                if update_field_with_kind(&mut data, &c.field, c.value.expose(), ExtraFieldKind::Hidden).is_err() {
                    return Err(VaultError::Invalid(format!("cannot set field \"{}\"", c.field)));
                }
            }
            match Box::pin(h.client.update_item(&vault.share_id, &item.id, data)).await {
                Ok(()) => Ok(()),
                Err(e) => Err(me.fail("updating the item", &e).await),
            }
        })
        .await
    }

    /// Moves the item to the Proton Pass trash (`trash_item`); it is not
    /// deleted permanently and can be restored from a Proton client.
    async fn delete(&self, reference: &ItemRef) -> Result<(), VaultError> {
        self.run(async |me, h| {
            let (vault, item) = me.resolve(h, reference).await?;
            match h.client.trash_item(&vault.share_id, &item.id).await {
                Ok(()) => Ok(()),
                Err(e) => Err(me.fail("trashing the item", &e).await),
            }
        })
        .await
    }

    /// Drops the client, session store and database handles (they hold key
    /// material); they are rebuilt on the next unlocked call.
    async fn on_lock(&self) {
        *self.cache.lock().await = None;
    }
}

/// Hidden custom-field payloads for the given fields, in order.
fn hidden_extra_fields(fields: &[FieldChange]) -> Vec<CustomFieldPayload> {
    fields
        .iter()
        .map(|f| CustomFieldPayload {
            field_name: f.field.clone(),
            content: CustomFieldContentPayload::Hidden(f.value.expose().to_owned()),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_extra_fields_keep_names_and_order() {
        let fields = vec![
            FieldChange { field: "B".into(), value: passgate_proto::SecretValue::new("dummy-b".into()) },
            FieldChange { field: "A".into(), value: passgate_proto::SecretValue::new("dummy-a".into()) },
        ];
        let out = hidden_extra_fields(&fields);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].field_name, "B");
        assert_eq!(out[1].field_name, "A");
        assert!(matches!(&out[0].content, CustomFieldContentPayload::Hidden(v) if v == "dummy-b"));
        assert!(matches!(&out[1].content, CustomFieldContentPayload::Hidden(v) if v == "dummy-a"));
    }
}
