// SPDX-License-Identifier: GPL-3.0-or-later
//! [`pass::LocalKeyProvider`] backed by the daemon's [`KeyCell`] (INV-1, INV-2).

use anyhow::{Result, anyhow};
use async_trait::async_trait;
use pass::domain::LocalKey as UpstreamKey;
use passgate_backend_api::KeyCell;

/// Hands the upstream library a copy of the key in the shared [`KeyCell`].
///
/// When the cell is empty every call fails with "vault is locked", so the
/// library can neither decrypt the session nor open the cache database
/// while the daemon is locked (fail closed, INV-11).
#[derive(Clone, Debug)]
pub struct CellKeyProvider {
    cell: KeyCell,
}

impl CellKeyProvider {
    /// A provider reading from `cell`.
    pub fn new(cell: KeyCell) -> Self {
        Self { cell }
    }
}

#[async_trait]
impl pass::LocalKeyProvider for CellKeyProvider {
    /// An owned copy of the key; the upstream type zeroizes it on drop.
    async fn get_key(&self) -> Result<UpstreamKey> {
        self.cell.with(|k| UpstreamKey::new(k.expose().to_vec())).ok_or_else(|| anyhow!("vault is locked"))
    }

    /// No-op: the daemon's `KeyGuard` owns destruction of the key and the
    /// cell is cleared by the daemon, never by the library.
    async fn remove_key(&self) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pass::LocalKeyProvider as _;
    use passgate_backend_api::LocalKey;

    #[tokio::test]
    async fn inv1_get_key_fails_when_locked() {
        let cell = KeyCell::new();
        let p = CellKeyProvider::new(cell.clone());
        let err = p.get_key().await.err().expect("locked");
        assert_eq!(err.to_string(), "vault is locked");
    }

    #[tokio::test]
    async fn get_key_copies_the_cell_key() {
        let cell = KeyCell::new();
        let key = LocalKey::generate();
        let expected = key.expose().to_vec();
        cell.set(key);
        let p = CellKeyProvider::new(cell.clone());
        assert_eq!(p.get_key().await.expect("unlocked").as_ref(), expected.as_slice());
        p.remove_key().await.expect("no-op");
        assert!(cell.is_unlocked(), "remove_key must not clear the cell");
        cell.clear();
        assert!(p.get_key().await.is_err());
    }
}
