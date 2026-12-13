// SPDX-License-Identifier: GPL-3.0-or-later
//! The Proton Pass adapter: implements [`passgate_backend_api::VaultPort`]
//! on top of Proton's upstream `pass` library (`pass-cli` 2.8.1, used as a
//! library only; Passgate identifies as `external-pass-passgate`).
//!
//! Everything persisted under the base directory is encrypted with the
//! local key held in the daemon's `KeyCell` (INV-2): the session blob by
//! `pass` itself, the cache database with `SQLCipher`, and the key files
//! written through `FsStorage` by `pass`.
// The upstream muon/hyper future types are deeply nested; the default limit
// overflows when checking that they are `Send` (upstream uses 256 too).
#![recursion_limit = "256"]

pub mod error;
pub mod features;
pub mod fields;
mod fsutil;
pub mod key_provider;
pub mod login;
pub mod matching;
pub mod session_storage;
pub mod storage;
mod vault;

pub use features::PassgateFeatures;
pub use key_provider::CellKeyProvider;
pub use session_storage::{FileSessionStorage, SESSION_FILE};
pub use vault::ProtonVault;

/// File name of the `SQLCipher` cache database inside the base directory.
pub const DATABASE_FILE: &str = "passgate.db";

/// Files Passgate (or `pass` through our ports) creates in the base
/// directory; all are deleted on logout.
pub use fsutil::LOCAL_FILES;
