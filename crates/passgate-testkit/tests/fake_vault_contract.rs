// SPDX-License-Identifier: GPL-3.0-or-later
#![allow(missing_docs, clippy::doc_markdown, clippy::unused_async)]
use passgate_backend_api::{KeyCell, LocalKey};
use passgate_domain::refs::ItemRef;
use passgate_testkit::{FakeVault, contract};

#[tokio::test]
async fn fake_vault_meets_vault_contract() {
    let key = KeyCell::new();
    let v = FakeVault::seeded(key.clone());
    let item = ItemRef::parse("pass://Test/Github").unwrap();
    contract::locked_vault_refuses_data_access(&v, &key, &item).await;
    contract::unlocked_vault_reads(&v, &key, LocalKey::generate(), &item).await;
}
