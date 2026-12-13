// SPDX-License-Identifier: GPL-3.0-or-later
//! Mapping upstream errors to [`VaultError`].
//!
//! Upstream messages are never forwarded or logged: some of them quote
//! input values (for example `update_field` echoes an invalid timestamp),
//! which may be secret (INV-9). Only a fixed description of the failed
//! step is reported.

use pass::AnyhowErrorExt as _;
use passgate_backend_api::VaultError;

/// Maps an upstream failure of `step` ("listing vaults", ...).
pub fn upstream(step: &str, e: &anyhow::Error) -> VaultError {
    if e.is_session_invalidated() {
        tracing::info!(step, "Proton session was invalidated");
        return VaultError::NotLoggedIn;
    }
    tracing::warn!(step, "upstream call failed");
    VaultError::Upstream(format!("error {step}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_invalidation_maps_to_not_logged_in() {
        let e = anyhow::Error::new(pass::SessionInvalidatedError).context("while listing");
        assert!(matches!(upstream("listing vaults", &e), VaultError::NotLoggedIn));
    }

    #[test]
    fn upstream_message_is_not_forwarded() {
        let e = anyhow::anyhow!("Invalid timestamp value 'canary-secret-value'");
        let mapped = upstream("updating item", &e);
        assert!(matches!(mapped, VaultError::Upstream(_)));
        assert!(!mapped.to_string().contains("canary"));
        assert_eq!(mapped.to_string(), "vault error: error updating item");
    }
}
