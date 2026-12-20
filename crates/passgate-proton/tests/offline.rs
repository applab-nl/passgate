// SPDX-License-Identifier: GPL-3.0-or-later
//! `ProtonVault` behaviour that needs no network: fail closed when locked
//! (INV-1), status without the key, logout wiping local files.

use passgate_backend_api::{KeyCell, LocalKey, VaultError, VaultPort};
use passgate_domain::ItemKind;
use passgate_domain::refs::ItemRef;
use passgate_proto::{NewItem, SecretValue};
use passgate_proton::{LOCAL_FILES, ProtonVault, SESSION_FILE};

fn new_item(kind: ItemKind) -> NewItem {
    NewItem {
        vault: "Test".into(),
        kind,
        title: "t".into(),
        username: Some("u".into()),
        url: None,
        password: None,
        note: Some(SecretValue::new("n".into())),
        fields: vec![],
    }
}

#[tokio::test]
async fn inv1_locked_vault_refuses_data_access() {
    let tmp = tempfile::tempdir().expect("tmp");
    let key = KeyCell::new();
    let v = ProtonVault::new(tmp.path().to_owned(), key.clone());
    let item = ItemRef::new("Test", "Github", None).expect("ref");
    passgate_testkit::contract::locked_vault_refuses_data_access(&v, &key, &item).await;
    assert!(matches!(v.create(new_item(ItemKind::Login)).await, Err(VaultError::Locked)));
    assert!(matches!(v.edit(&item, Vec::new()).await, Err(VaultError::Locked)));
    let mut ui = NoUi;
    assert!(matches!(v.login(&mut ui).await, Err(VaultError::Locked)));
    assert!(std::fs::read_dir(tmp.path()).expect("ls").next().is_none(), "nothing written while locked");
}

#[tokio::test]
async fn status_needs_no_key() {
    let tmp = tempfile::tempdir().expect("tmp");
    let v = ProtonVault::new(tmp.path().to_owned(), KeyCell::new());
    assert!(!v.status().await.expect("status").logged_in);
    std::fs::write(tmp.path().join(SESSION_FILE), b"ciphertext").expect("write");
    assert!(v.status().await.expect("status").logged_in);
}

#[tokio::test]
async fn unlocked_without_session_is_not_logged_in_and_opens_nothing() {
    let tmp = tempfile::tempdir().expect("tmp");
    let key = KeyCell::new();
    key.set(LocalKey::generate());
    let v = ProtonVault::new(tmp.path().to_owned(), key);
    assert!(matches!(v.list_vaults().await, Err(VaultError::NotLoggedIn)));
    assert!(matches!(v.list_items(None).await, Err(VaultError::NotLoggedIn)));
    let item = ItemRef::new("Test", "Github", None).expect("ref");
    assert!(matches!(v.read_item(&item).await, Err(VaultError::NotLoggedIn)));
    assert!(!tmp.path().join(passgate_proton::DATABASE_FILE).exists());
    v.on_lock().await;
}

#[tokio::test]
async fn create_rejects_fields_of_the_other_kind() {
    let tmp = tempfile::tempdir().expect("tmp");
    let key = KeyCell::new();
    key.set(LocalKey::generate());
    let v = ProtonVault::new(tmp.path().to_owned(), key);
    assert!(matches!(v.create(new_item(ItemKind::Login)).await, Err(VaultError::Invalid(_))));
    assert!(matches!(v.create(new_item(ItemKind::Note)).await, Err(VaultError::Invalid(_))));
}

#[tokio::test]
async fn logout_while_locked_wipes_local_files_only() {
    let tmp = tempfile::tempdir().expect("tmp");
    for f in LOCAL_FILES {
        std::fs::write(tmp.path().join(f), b"x").expect("write");
    }
    std::fs::write(tmp.path().join("unrelated"), b"keep").expect("write");
    let v = ProtonVault::new(tmp.path().to_owned(), KeyCell::new());
    v.logout().await.expect("logout");
    assert!(!v.status().await.expect("status").logged_in);
    for f in LOCAL_FILES {
        assert!(!tmp.path().join(f).exists(), "{f} removed");
    }
    assert!(tmp.path().join("unrelated").exists());
}

struct NoUi;

#[async_trait::async_trait]
impl passgate_backend_api::LoginUi for NoUi {
    async fn open_url(&mut self, _url: &str) -> Result<(), VaultError> {
        panic!("must not be reached")
    }
    async fn progress(&mut self, _message: &str) -> Result<(), VaultError> {
        Ok(())
    }
    async fn prompt(&mut self, _kind: passgate_proto::PromptKind, _message: &str) -> Result<SecretValue, VaultError> {
        panic!("must not be reached")
    }
}
