// SPDX-License-Identifier: GPL-3.0-or-later
//! Contract tests against the real Proton service (section 7.6).
//!
//! Skipped unless `PASSGATE_E2E=1`. Needs a prior manual login with a
//! DEDICATED TEST ACCOUNT (never a real one), done with the spike tool
//! `upstream-spike` (removed at v0.1.0; restore it from git history):
//!
//! ```text
//! cargo run -p upstream-spike -- login --e2e-dir /tmp/passgate-e2e
//! export PASSGATE_E2E=1 PASSGATE_E2E_DIR=/tmp/passgate-e2e   # the spike wrote e2e.key (0600) there
//! export PASSGATE_E2E_REF=pass://<vault>/<item with a password field>
//! cargo test -p passgate-proton --test e2e_contract
//! ```

use std::path::PathBuf;

use passgate_backend_api::{KeyCell, LocalKey};
use passgate_domain::refs::ItemRef;
use passgate_proton::ProtonVault;

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("PASSGATE_E2E=1 needs {name}"))
}

fn key_from_bytes(bytes: &[u8]) -> LocalKey {
    LocalKey::from_bytes(bytes.try_into().expect("32-byte key"))
}

#[tokio::test]
async fn proton_vault_satisfies_the_contract() {
    if std::env::var("PASSGATE_E2E").as_deref() != Ok("1") {
        eprintln!("skipping: set PASSGATE_E2E=1 (see the module docs)");
        return;
    }
    let dir = PathBuf::from(env("PASSGATE_E2E_DIR"));
    let key_bytes = std::fs::read(dir.join("e2e.key")).expect("e2e.key written by the spike");
    let item = ItemRef::parse(&env("PASSGATE_E2E_REF")).expect("PASSGATE_E2E_REF");
    let cell = KeyCell::new();
    let vault = ProtonVault::new(dir, cell.clone());
    passgate_testkit::contract::locked_vault_refuses_data_access(&vault, &cell, &item).await;
    passgate_testkit::contract::unlocked_vault_reads(&vault, &cell, key_from_bytes(&key_bytes), &item).await;
}
