// SPDX-License-Identifier: GPL-3.0-or-later
//! Interfaces between the daemon and everything platform- or
//! upstream-specific (D6).
//!
//! * [`approval::ApprovalBackend`]: show a daemon-built prompt and get a
//!   biometric confirmation.
//! * [`cancel::PromptCancel`]: dismiss a prompt whose approval timed out.
//! * [`key::KeyGuard`]: keep the local key wrapped so it can only be
//!   unwrapped after a biometric confirmation (INV-2, INV-3).
//! * [`peer::PeerIdentifier`] (daemon side) and [`peer::DaemonVerifier`]
//!   (CLI side): identify the requester (D10) and verify the daemon (INV-8).
//! * [`vault::VaultPort`]: Proton Pass operations.
//!
//! Backends are selected at compile time; there is no dynamic loading. A
//! backend is acceptable only if it passes [`conformance`].

pub mod approval;
pub mod cancel;
pub mod conformance;
pub mod key;
pub mod peer;
pub mod vault;

pub use approval::{ApprovalBackend, ApprovalError};
pub use cancel::PromptCancel;
pub use key::{KeyCell, KeyError, KeyGuard, LocalKey};
pub use peer::{DaemonVerifier, IdentifyError, PeerIdentifier, PeerInfo, VerifyError};
pub use vault::{Item, LoginUi, NewItemSpec, VaultError, VaultPort, VaultStatus};
