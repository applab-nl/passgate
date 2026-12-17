// SPDX-License-Identifier: GPL-3.0-or-later
//! Biometric approval of a daemon-built prompt (INV-1, INV-5, INV-6).

use passgate_domain::ApprovalPrompt;
use thiserror::Error;

use crate::cancel::PromptCancel;

/// Why an approval did not succeed. Every variant means "deny" (INV-11).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ApprovalError {
    /// The user cancelled or the biometric check failed.
    #[error("not approved")]
    Cancelled,
    /// Nobody answered in time.
    #[error("approval timed out")]
    Timeout,
    /// No usable biometry (none enrolled, locked out, not present).
    #[error("biometric authentication unavailable: {0}")]
    Unavailable(String),
    /// Any other backend failure.
    #[error("approval backend error: {0}")]
    Backend(String),
}

/// Shows a prompt and waits for the user's biometric confirmation.
///
/// Implementations block (the daemon calls them from `spawn_blocking`),
/// must display `prompt` verbatim in an OS-rendered dialog, and must never
/// report success without a fresh user action for this very call.
pub trait ApprovalBackend: Send + Sync {
    /// Blocks until the user confirmed or refused `prompt`.
    ///
    /// When `cancel` is cancelled the dialog must be dismissed and the call
    /// must return [`ApprovalError::Timeout`], never success (INV-11).
    fn confirm(&self, prompt: &ApprovalPrompt, cancel: &PromptCancel) -> Result<(), ApprovalError>;

    /// Short backend name for `pgate status`.
    fn name(&self) -> &'static str;

    /// False for test backends; the daemon refuses to start with one unless
    /// built with `insecure-dev` (D7).
    fn is_production(&self) -> bool;
}
