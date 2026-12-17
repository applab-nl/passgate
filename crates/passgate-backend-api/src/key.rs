// SPDX-License-Identifier: GPL-3.0-or-later
//! The local key and its guard (INV-2, INV-3).

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use passgate_domain::ApprovalPrompt;
use rand::RngCore;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::cancel::PromptCancel;

/// Length of the local key in bytes.
pub const LOCAL_KEY_LEN: usize = 32;

/// The 256-bit local key protecting everything the daemon persists.
/// Not `Clone`, no `Debug` in clear, zeroized on drop.
pub struct LocalKey(Box<Zeroizing<[u8; LOCAL_KEY_LEN]>>);

impl LocalKey {
    /// A fresh random key from the OS CSPRNG.
    pub fn generate() -> Self {
        let mut k = Box::new(Zeroizing::new([0u8; LOCAL_KEY_LEN]));
        rand::rngs::OsRng.fill_bytes(k.as_mut_slice());
        Self(k)
    }

    /// Wraps existing key bytes (after unwrapping).
    pub fn from_bytes(bytes: [u8; LOCAL_KEY_LEN]) -> Self {
        Self(Box::new(Zeroizing::new(bytes)))
    }

    /// The key bytes.
    pub fn expose(&self) -> &[u8; LOCAL_KEY_LEN] {
        &self.0
    }

    /// A second owned copy, for handing to the upstream library (which
    /// wants an owned key). Use sparingly.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self::from_bytes(**self.0)
    }

    /// Constant-time comparison.
    pub fn ct_eq(&self, other: &Self) -> bool {
        self.0.iter().zip(other.0.iter()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
    }
}

impl fmt::Debug for LocalKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LocalKey([redacted])")
    }
}

/// Why the key could not be provided. Every variant means "deny" (INV-11).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum KeyError {
    /// No key exists yet (not logged in).
    #[error("no key enrolled; run `pgate login`")]
    NotEnrolled,
    /// The user cancelled or biometry failed.
    #[error("not approved")]
    Cancelled,
    /// Nobody answered in time.
    #[error("approval timed out")]
    Timeout,
    /// The key was invalidated (fingerprints changed); log in again.
    #[error("key invalidated (biometry changed); run `pgate logout` and `pgate login`")]
    Invalidated,
    /// The wrapped key on disk is corrupt or from another installation.
    #[error("wrapped key cannot be unwrapped")]
    Corrupt,
    /// Any other backend failure.
    #[error("key backend error: {0}")]
    Backend(String),
}

/// Guards the local key: stored only wrapped by a hardware key whose use
/// requires biometry, and bound to the genuine daemon (INV-3).
///
/// Methods block; the daemon calls them from `spawn_blocking`.
pub trait KeyGuard: Send + Sync {
    /// Whether a wrapped key exists.
    fn is_enrolled(&self) -> bool;

    /// Creates the hardware key and a fresh local key, stores the local key
    /// wrapped, and returns it. Replaces any previous enrolment, and clears
    /// the policy generation.
    fn enroll(&self) -> Result<LocalKey, KeyError>;

    /// Unwraps the local key. Must require a fresh biometric confirmation
    /// showing `prompt` for every call (no reuse window).
    ///
    /// When `cancel` is cancelled the dialog must be dismissed and the call
    /// must return [`KeyError::Timeout`], never the key (INV-11).
    fn unlock(&self, prompt: &ApprovalPrompt, cancel: &PromptCancel) -> Result<LocalKey, KeyError>;

    /// Deletes the hardware key, the wrapped key and the policy generation.
    fn destroy(&self) -> Result<(), KeyError>;

    /// The generation of the policy file last written by the daemon, or
    /// `None` if none was stored since enrolment.
    ///
    /// The generation must live where only the genuine daemon can write it
    /// (on macOS, a keychain item in the daemon's access group, INV-3), so
    /// that an older but authentic policy file cannot be put back (INV-10).
    /// Reading it must not show a prompt.
    fn policy_generation(&self) -> Result<Option<u64>, KeyError>;

    /// Stores the policy generation (see [`KeyGuard::policy_generation`]).
    /// Must not show a prompt.
    fn set_policy_generation(&self, generation: u64) -> Result<(), KeyError>;
}

/// The local key while it is in memory, shared between the daemon (which
/// fills and clears it) and the vault adapter (which reads it). Empty means
/// locked: adapters must fail closed when it is empty (INV-1).
#[derive(Clone, Default)]
pub struct KeyCell(Arc<Mutex<Option<LocalKey>>>);

impl KeyCell {
    /// Empty cell.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Option<LocalKey>> {
        // A poisoned lock only means a panic elsewhere; the data is a key or
        // nothing, both still valid.
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Stores the key.
    pub fn set(&self, key: LocalKey) {
        *self.lock() = Some(key);
    }

    /// Forgets (and zeroizes) the key.
    pub fn clear(&self) {
        *self.lock() = None;
    }

    /// Whether a key is held.
    pub fn is_unlocked(&self) -> bool {
        self.lock().is_some()
    }

    /// Runs `f` with the key, or returns `None` when locked.
    pub fn with<R>(&self, f: impl FnOnce(&LocalKey) -> R) -> Option<R> {
        self.lock().as_ref().map(f)
    }
}

impl fmt::Debug for KeyCell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyCell(unlocked: {})", self.is_unlocked())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_basics() {
        let a = LocalKey::generate();
        let b = LocalKey::generate();
        assert!(!a.ct_eq(&b));
        assert!(a.ct_eq(&a.duplicate()));
        assert_eq!(format!("{a:?}"), "LocalKey([redacted])");
        let cell = KeyCell::new();
        assert!(!cell.is_unlocked());
        assert_eq!(cell.with(|_| 1), None);
        cell.set(a);
        assert!(cell.is_unlocked());
        assert_eq!(cell.with(|_| 1), Some(1));
        cell.clear();
        assert!(!cell.is_unlocked());
    }
}
