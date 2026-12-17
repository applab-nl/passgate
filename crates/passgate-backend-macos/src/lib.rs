// SPDX-License-Identifier: GPL-3.0-or-later
//! macOS backend (section 6.6, decision record 0010).
//!
//! * [`MacBackend`]: Touch ID approvals ([`ApprovalBackend`]) and the
//!   Secure Enclave key guard ([`KeyGuard`]) keeping the local key wrapped
//!   by a biometry-bound, access-group-bound hardware key (INV-2, INV-3).
//! * [`MacPeerIdentifier`]: identifies the requester from the kernel audit
//!   token of the `pgate` client (D10, INV-11).
//! * [`MacDaemonVerifier`] and [`verify_own_signature`]: code-signing
//!   checks that only the genuine daemon is talked to and runs (INV-8).
//!
//! On other platforms this crate is empty. All `unsafe` code of the
//! workspace's macOS support lives here, each block with a `// SAFETY:`
//! comment.
//!
//! [`ApprovalBackend`]: passgate_backend_api::ApprovalBackend
//! [`KeyGuard`]: passgate_backend_api::KeyGuard

#[cfg(target_os = "macos")]
mod approval;
#[cfg(target_os = "macos")]
mod codesign;
#[cfg(target_os = "macos")]
mod ffi;
#[cfg(target_os = "macos")]
mod fsutil;
#[cfg(target_os = "macos")]
mod generation;
#[cfg(target_os = "macos")]
mod keyguard;
#[cfg(target_os = "macos")]
mod peer;
#[cfg(target_os = "macos")]
mod service;

/// The text shown in the Touch ID dialog: the daemon-built prompt, verbatim
/// except for the first letter. macOS shows it after "Passgate is trying
/// to …", so an ordinary capitalised first word ("Log in", "Read") is
/// lowercased. Acronyms ("AWS") and everything after the first character
/// are left untouched (INV-6: no content changes).
#[cfg(target_os = "macos")]
pub(crate) fn dialog_text(prompt: &passgate_domain::ApprovalPrompt) -> String {
    lowercase_leading_word(&prompt.render())
}

#[cfg(target_os = "macos")]
fn lowercase_leading_word(text: &str) -> String {
    let mut chars = text.chars();
    match (chars.next(), chars.next()) {
        (Some(first), Some(second)) if first.is_ascii_uppercase() && !second.is_uppercase() => {
            let mut out = String::with_capacity(text.len());
            out.push(first.to_ascii_lowercase());
            out.push_str(&text[first.len_utf8()..]);
            out
        }
        _ => text.to_owned(),
    }
}
#[cfg(all(test, target_os = "macos"))]
mod tests;

#[cfg(target_os = "macos")]
pub use codesign::{MacDaemonVerifier, daemon_requirement, is_valid_team_id, verify_own_signature};
#[cfg(target_os = "macos")]
pub use keyguard::WRAPPED_FILE;
#[cfg(target_os = "macos")]
pub use peer::MacPeerIdentifier;
#[cfg(target_os = "macos")]
pub use service::{AGENT_PLIST, AgentStatus, agent_status, register_agent, unregister_agent};

#[cfg(target_os = "macos")]
use std::path::PathBuf;

#[cfg(target_os = "macos")]
use passgate_domain::naming::BUNDLE_ID;

/// Where and under which names the backend keeps its key material.
///
/// The access group binds the Secure Enclave key to binaries signed by
/// `team_id` with the matching `keychain-access-groups` entitlement, so a
/// re-signed or foreign binary cannot use it (INV-3).
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacConfig {
    /// Apple team identifier the daemon is signed with.
    pub team_id: String,
    /// Keychain access group (`<TEAMID>.nl.applab.passgate`).
    pub access_group: String,
    /// Application tag of the Secure Enclave key.
    pub key_tag: String,
    /// Service name of the keychain item holding the policy generation
    /// (INV-10, ADR 0013).
    pub generation_service: String,
    /// Daemon state directory; holds `local.key.wrapped` (0600).
    pub state_dir: PathBuf,
}

#[cfg(target_os = "macos")]
impl MacConfig {
    /// Configuration for `team_id`, deriving the access group and key tag
    /// from [`BUNDLE_ID`].
    pub fn new(team_id: impl Into<String>, state_dir: impl Into<PathBuf>) -> Self {
        let team_id = team_id.into();
        Self {
            access_group: format!("{team_id}.{BUNDLE_ID}"),
            key_tag: format!("{BUNDLE_ID}.se-key"),
            generation_service: format!("{BUNDLE_ID}.policy-generation"),
            team_id,
            state_dir: state_dir.into(),
        }
    }
}

/// The production macOS approval and key backend.
///
/// Approvals are OS-rendered Touch ID dialogs showing the daemon's prompt
/// verbatim, biometry only, no reuse window (INV-1, INV-5, INV-6). The local
/// key is stored only encrypted to a Secure Enclave key whose use requires
/// the current biometric set (INV-2). All methods block the calling thread;
/// the daemon calls them from `spawn_blocking`.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone)]
pub struct MacBackend {
    config: MacConfig,
}

#[cfg(target_os = "macos")]
impl MacBackend {
    /// A backend using `config`.
    pub fn new(config: MacConfig) -> Self {
        Self { config }
    }

    /// The configuration in use.
    pub fn config(&self) -> &MacConfig {
        &self.config
    }
}
