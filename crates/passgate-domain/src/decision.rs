// SPDX-License-Identifier: GPL-3.0-or-later
//! The access decision: the heart of INV-1, INV-4, INV-5 and INV-10.

use serde::{Deserialize, Serialize};

use crate::grants::{Grant, GrantId, GrantSet};
use crate::operation::{AccessRequest, Operation, OperationKind, RequestId};
use crate::policy::Policy;
use crate::prompt::{ApprovalPrompt, prompt_for};
use crate::time::Timestamp;

/// How an allowed request was approved (for audit records).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AllowVia {
    /// A fresh biometric confirmation for exactly this request.
    Fresh,
    /// An unexpired grant.
    Grant(GrantId),
}

/// Why a request is denied without asking the user.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DenyReason {
    /// `run`/`inject` disabled by policy.
    RunDisabled,
    /// Writes disabled by policy.
    WritesDisabled,
    /// The requester cancelled too many prompts recently.
    RateLimited,
    /// Too many prompts are already waiting.
    QueueFull,
    /// The user cancelled or the biometric check failed.
    NotApproved,
    /// The approval timed out.
    Timeout,
    /// The requester could not be identified (INV-11).
    UnidentifiedRequester,
    /// An internal error happened (INV-11: fail closed).
    InternalError,
}

/// Outcome of [`evaluate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Serve the request from an existing grant without a prompt.
    Allow {
        /// The grant used.
        via: AllowVia,
    },
    /// Ask the user with this prompt; serve only after a fresh approval.
    NeedsApproval {
        /// Daemon-generated prompt text (INV-5, INV-6).
        prompt: ApprovalPrompt,
    },
    /// Deny without asking.
    Deny {
        /// Why.
        reason: DenyReason,
    },
}

/// Decides what to do with a request.
///
/// * Operations disabled by policy are denied (INV-10).
/// * List and read requests covered by a live grant of the same requester,
///   kind and scope are allowed (INV-4).
/// * Everything else needs a fresh approval (INV-1). Writes and admin
///   operations therefore always need one.
pub fn evaluate(req: &AccessRequest, grants: &GrantSet, policy: &Policy, now: Timestamp) -> Decision {
    match &req.operation {
        Operation::Run { .. } | Operation::Inject { .. } if !policy.allow_run() => {
            return Decision::Deny { reason: DenyReason::RunDisabled };
        }
        op if op.kind() == OperationKind::Write && !policy.allow_writes() => {
            return Decision::Deny { reason: DenyReason::WritesDisabled };
        }
        _ => {}
    }
    let kind = req.operation.kind();
    if let Some(g) = grants.find(&req.requester.requester_key(), kind, &req.operation.scopes(), now) {
        return Decision::Allow { via: AllowVia::Grant(g.id) };
    }
    Decision::NeedsApproval { prompt: prompt_for(req) }
}

/// Proof that the user approved one specific request (INV-5).
///
/// Not `Clone`: the daemon creates one per successful biometric check and
/// it is consumed by [`grant_after_approval`].
#[derive(Debug, PartialEq, Eq)]
pub struct ApprovalTicket {
    request: RequestId,
}

impl ApprovalTicket {
    /// Issued by the daemon right after the approval backend confirmed the
    /// prompt for `request`.
    pub fn issue(request: RequestId) -> Self {
        Self { request }
    }

    /// The request this ticket approves.
    pub fn request(&self) -> RequestId {
        self.request
    }
}

/// Consumes an approval and returns the grant it creates, if any.
///
/// Returns `None` when the ticket belongs to another request (no transfer,
/// INV-5), for writes and admin operations (INV-4), and when the policy
/// lifetime is zero.
#[allow(clippy::needless_pass_by_value)] // taking the ticket by value is the point: it is used up
pub fn grant_after_approval(req: &AccessRequest, ticket: ApprovalTicket, policy: &Policy, now: Timestamp) -> Option<Grant> {
    if ticket.request != req.id {
        return None;
    }
    let kind = req.operation.kind();
    if !matches!(kind, OperationKind::List | OperationKind::Read) || policy.grant_ttl().is_zero() {
        return None;
    }
    let scopes = req.operation.scopes();
    if scopes.is_empty() {
        return None;
    }
    Some(Grant {
        id: GrantId(0),
        requester: req.requester.requester_key(),
        scopes,
        kind,
        expires_at: now.plus(policy.grant_ttl()),
    })
}

#[cfg(test)]
mod tests;
