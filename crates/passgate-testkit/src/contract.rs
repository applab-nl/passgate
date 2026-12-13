// SPDX-License-Identifier: GPL-3.0-or-later
//! Contract tests for any [`VaultPort`] (section 7.6). They run against
//! [`crate::FakeVault`] always and against the Proton adapter only with
//! `PASSGATE_E2E=1` and a dedicated test account.
//!
//! The vault under test must be logged in and contain an item
//! `pass://<vault>/<item>` with a `password` field.

use passgate_backend_api::{KeyCell, LocalKey, VaultError, VaultPort};
use passgate_domain::refs::ItemRef;

/// Data operations fail closed while the key cell is empty (INV-1).
pub async fn locked_vault_refuses_data_access(v: &dyn VaultPort, key: &KeyCell, item: &ItemRef) {
    key.clear();
    assert!(matches!(v.list_vaults().await, Err(VaultError::Locked)));
    assert!(matches!(v.list_items(None).await, Err(VaultError::Locked)));
    assert!(matches!(v.read_item(item).await, Err(VaultError::Locked)));
    assert!(matches!(v.delete(item).await, Err(VaultError::Locked)));
}

/// Listing and reading work when unlocked.
pub async fn unlocked_vault_reads(v: &dyn VaultPort, key: &KeyCell, unlock: LocalKey, item: &ItemRef) {
    key.set(unlock);
    let vaults = v.list_vaults().await.expect("list vaults");
    assert!(vaults.iter().any(|x| x.name == item.vault()));
    let items = v.list_items(Some(item.vault())).await.expect("list items");
    assert!(items.iter().any(|x| x.title == item.item()));
    let full = v.read_item(item).await.expect("read");
    assert!(full.field("password").is_some());
    let missing = ItemRef::new(item.vault(), "no-such-item-passgate", None).expect("valid");
    assert!(matches!(v.read_item(&missing).await, Err(VaultError::NotFound(_))));
    assert!(v.status().await.expect("status").logged_in);
}
