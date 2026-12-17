// SPDX-License-Identifier: GPL-3.0-or-later
//! Skeleton for a Linux backend. **Not implemented.** See `docs/BACKENDS.md`
//! (and HANDOVER section 8) for the recommended design; a backend is
//! acceptable only when it passes
//! `passgate_backend_api::conformance::run_all` and documents how it meets
//! INV-1, 2, 3, 5, 6, 8 and 11.
//!
//! Nothing here is compiled into `pgated` unless the `experimental` feature
//! is enabled.

#[cfg(feature = "experimental")]
mod skeleton {
    use passgate_backend_api::{
        ApprovalBackend, ApprovalError, DaemonVerifier, IdentifyError, KeyError, KeyGuard, LocalKey, PeerIdentifier,
        PeerInfo, PromptCancel, VerifyError,
    };
    use passgate_domain::{ApprovalPrompt, ProcessIdentity};

    /// Linux backend placeholder. Every method fails closed.
    pub struct LinuxBackend;

    impl ApprovalBackend for LinuxBackend {
        fn confirm(&self, _prompt: &ApprovalPrompt, _cancel: &PromptCancel) -> Result<(), ApprovalError> {
            // TODO: polkit action `nl.applab.passgate.approve` with the
            // daemon-built message; the session agent authenticates via fprintd.
            Err(ApprovalError::Unavailable("Linux approval backend not implemented".into()))
        }
        fn name(&self) -> &'static str {
            "linux (unimplemented)"
        }
        fn is_production(&self) -> bool {
            false
        }
    }

    impl KeyGuard for LinuxBackend {
        fn is_enrolled(&self) -> bool {
            false
        }
        fn enroll(&self) -> Result<LocalKey, KeyError> {
            // TODO: state dir owned by a dedicated `passgate` system user;
            // optionally seal the key with the TPM (systemd-creds / tss-esapi).
            Err(KeyError::Backend("not implemented".into()))
        }
        fn unlock(&self, _prompt: &ApprovalPrompt, _cancel: &PromptCancel) -> Result<LocalKey, KeyError> {
            Err(KeyError::Backend("not implemented".into()))
        }
        fn destroy(&self) -> Result<(), KeyError> {
            Err(KeyError::Backend("not implemented".into()))
        }
        fn policy_generation(&self) -> Result<Option<u64>, KeyError> {
            // TODO: keep it next to the sealed key, owned by the `passgate`
            // system user, so the desktop user cannot roll it back.
            Err(KeyError::Backend("not implemented".into()))
        }
        fn set_policy_generation(&self, _generation: u64) -> Result<(), KeyError> {
            Err(KeyError::Backend("not implemented".into()))
        }
    }

    impl PeerIdentifier for LinuxBackend {
        fn identify(&self, _peer: &PeerInfo<'_>) -> Result<ProcessIdentity, IdentifyError> {
            // TODO: SO_PEERCRED + pidfd, /proc/<pid>/stat start time against pid reuse.
            Err(IdentifyError::Other("not implemented".into()))
        }
    }

    impl DaemonVerifier for LinuxBackend {
        fn verify(&self, _peer: &PeerInfo<'_>) -> Result<(), VerifyError> {
            // TODO: peer uid must be the `passgate` system user.
            Err(VerifyError::Other("not implemented".into()))
        }
    }
}

#[cfg(feature = "experimental")]
pub use skeleton::LinuxBackend;
