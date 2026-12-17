// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure domain model of Passgate.
//!
//! This crate performs no I/O, no async work and no OS calls. Everything that
//! decides whether a request may access Proton Pass data lives here so it can
//! be tested exhaustively (unit and property tests). See `HANDOVER.md`
//! section 3 for the invariants (INV-n) referenced in the docs below.

pub mod audit;
pub mod decision;
pub mod grants;
pub mod identity;
pub mod naming;
pub mod operation;
pub mod policy;
pub mod prompt;
pub mod ratelimit;
pub mod refs;
pub mod sanitize;
pub mod sound;
pub mod time;

#[cfg(test)]
pub(crate) mod test_support;

pub use audit::{AuditEvent, AuditOutcome};
pub use decision::{AllowVia, ApprovalTicket, Decision, DenyReason, evaluate, grant_after_approval};
pub use grants::{Grant, GrantId, GrantSet, Scope};
pub use identity::{CodeSignature, ProcessIdentity, ProcessSummary, RequesterKey};
pub use operation::{
    AccessRequest, GrantClass, ItemKind, MaskedDiff, Operation, OperationKind, PolicyChange, RequestId,
};
pub use policy::{Policy, PolicyError};
pub use prompt::{ApprovalPrompt, prompt_for};
pub use ratelimit::CancellationLimiter;
pub use refs::{ItemRef, RefError};
pub use sound::{SystemSound, UnknownSound};
pub use time::Timestamp;
