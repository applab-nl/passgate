// SPDX-License-Identifier: GPL-3.0-or-later
//! Upstream drift guard: names every upstream API the adapter calls, with
//! the types we rely on, so bumping the `pass` tag fails to compile loudly
//! when any of them changes. Nothing here runs against the network.
#![recursion_limit = "256"]
#![allow(dead_code, clippy::too_many_arguments)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Result;
use parking_lot::RwLock;
use pass::auth::{Authenticator, ClientConfig, TokioClient, TokioContext, TokioExecutor, TokioOs, TokioRuntime};
use pass::domain::{
    CoreEventStorage, CursorEntry, DataStorage, DecryptedFolderKey, DecryptedShareKey, ExtraFieldKind, Field, FolderId,
    FolderKeyStorage, Item, ItemContent, ItemData, ItemId, ItemState, LocalKey, LocalKeyProvider, NoopTelemetryHandler,
    OrganizationPolicyEntry, OrganizationPolicyStorage, ShareId, ShareKeyStorage, UpdateFieldResult, Vault,
    update_field_with_kind,
};
use pass::login::LoginItemCreatePayload;
use pass::note::NoteItemCreatePayload;
use pass::pgp::{NativePgpCrypto, ProtonAccountCrypto};
use pass::{
    AnyhowErrorExt, AuthEventHandler, ClientFeatures, CredentialProvider, FirstTimeSetupKey, OrganizationInfo,
    PassClient, PassSessionStore, SessionInvalidatedError, SessionStorage,
};
use pass_db::{CoreEventCursorModel, DatabaseManager, FolderKeyModel, OrganizationPolicyModel, ShareKeyModel};
use pass_fs::RealFsStorage;

type Store = Arc<RwLock<PassSessionStore>>;

async fn client_surface(c: &PassClient<TokioContext>, share: &ShareId, id: &ItemId, data: ItemData) -> Result<()> {
    let _: Vec<Vault> = c.list_vaults().await?;
    let _: Vec<Item> = c.list_items(share).await?;
    let details = c.view_item(share, id).await?;
    let _: &Item = &details.item;
    let _: () = Box::pin(c.update_item(share, id, data)).await?;
    let _: () = c.trash_item(share, id).await?;
    let _: () = c.logout().await?;
    c.clear_cache().await;
    pass::bootstrap_event_sync(c).await;
    let login = LoginItemCreatePayload {
        title: String::new(),
        email: None,
        username: None,
        password: None,
        urls: Vec::new(),
        totp_uri: None,
        extra_fields: Vec::new(),
    };
    let _: ItemId = c.create_login(share, login, None).await?;
    let note = NoteItemCreatePayload { title: String::new(), note: None, extra_fields: Vec::new() };
    let _: ItemId = c.create_note(share, note, None).await?;
    Ok(())
}

async fn auth_surface(
    kp: Arc<dyn LocalKeyProvider>,
    storage: Arc<dyn SessionStorage>,
    events: Arc<dyn AuthEventHandler>,
    creds: Arc<dyn CredentialProvider>,
    features: Arc<dyn ClientFeatures>,
    base: PathBuf,
) -> Result<()> {
    let config: ClientConfig = ClientConfig::new(base, passgate_domain::naming::UPSTREAM_APP_NAME)?;
    let sdk = config.sdk()?;
    let (muon, store): (TokioClient, Store) = pass::auth::client_builder::create_client(
        kp.clone(),
        storage.clone(),
        &config,
        sdk.clone(),
        TokioOs::default(),
        TokioExecutor,
    )
    .await?;
    let authed: bool = match muon.get_session(()).await {
        Some(s) => s.is_authenticated().await,
        None => false,
    };
    let _ = authed;
    let _: bool = store.read().needs_extra_password();
    let account_type = store.read().account_type();
    let _: String = pass::auth::post_login::get_user_id_from_store(store.clone()).await?;
    let snapshot: PassSessionStore = store.read().clone();
    let _: Result<()> = snapshot.flush().await;
    let _client: PassClient<TokioContext> = PassClient::new(muon, features.clone(), account_type, sdk.clone());
    let auth =
        Authenticator::new(kp, storage, events, creds, config, sdk, TokioRuntime::<TokioOs, TokioExecutor>::default());
    let (muon, store): (TokioClient, Store) = auth.create_client().await?;
    let (client, passphrase): (PassClient<TokioContext>, Vec<u8>) = auth.login_web(muon, features, store).await?;
    auth.complete_login(&client, FirstTimeSetupKey::Passphrase(passphrase)).await
}

async fn storage_surface(db: &DatabaseManager, user: &str, policy: &OrganizationInfo) -> Result<()> {
    let _ = DatabaseManager::new_with_path(String::new(), LocalKey::new(Vec::new())).await?;
    for m in ShareKeyModel::get_by_share_id(db, user, "s").await? {
        let _: DecryptedShareKey = DecryptedShareKey::new(m.key_rotation, m.share_key);
    }
    ShareKeyModel::insert(db, user, "s", 1, Vec::new()).await?;
    for m in FolderKeyModel::get_by_folder_id(db, user, "s", "f").await? {
        let _: DecryptedFolderKey = DecryptedFolderKey::new(m.key_rotation, m.folder_key);
    }
    FolderKeyModel::insert(db, user, "s", "f", 1, Vec::new()).await?;
    if let Some(m) = CoreEventCursorModel::get(db, user).await? {
        let _ = CursorEntry { event_id: m.event_id, updated_at: m.updated_at };
    }
    CoreEventCursorModel::upsert(db, user, "e").await?;
    if let Some(m) = OrganizationPolicyModel::get(db, user).await? {
        let (_, _): (String, i64) = (m.policy_json, m.updated_at);
    }
    OrganizationPolicyModel::upsert(db, user, policy).await
}

fn domain_surface(item: &Item, data: &mut ItemData, err: &anyhow::Error) -> Result<()> {
    let _: Vec<(String, Field)> = item.fields();
    let _: bool = item.state == ItemState::Active;
    let _: &ItemContent = &item.content.content;
    let _: UpdateFieldResult = update_field_with_kind(data, "f", "v", ExtraFieldKind::Hidden)?;
    let _: bool = err.is_session_invalidated();
    let _ = SessionInvalidatedError;
    let _: String = pass::proton_pass_common::totp::TOTP::from_uri("x")
        .map_err(|_| anyhow::anyhow!("totp"))?
        .generate_token(0)
        .map_err(|_| anyhow::anyhow!("totp"))?;
    let _ = (ProtonAccountCrypto, NativePgpCrypto, NoopTelemetryHandler, RealFsStorage::new(PathBuf::new()));
    let _ = (ShareId::new(String::new()), FolderId::new(String::new()), Path::new(""));
    Ok(())
}

fn trait_objects(
    _: &dyn ShareKeyStorage,
    _: &dyn FolderKeyStorage,
    _: &dyn CoreEventStorage,
    _: &dyn OrganizationPolicyStorage,
    _: &dyn DataStorage,
    _: Option<OrganizationPolicyEntry>,
) {
}

#[test]
fn upstream_api_surface_compiles() {
    // The value of this test is that the file compiles against the pinned
    // upstream tag; the functions above are type-checked, never run.
    let _ = (client_surface, auth_surface, storage_surface, domain_surface, trait_objects);
}
