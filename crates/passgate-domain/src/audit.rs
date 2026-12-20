// SPDX-License-Identifier: GPL-3.0-or-later
//! Audit events (INV-12). They describe decisions, never values.

use serde::{Deserialize, Serialize};

use crate::decision::{AllowVia, DenyReason};
use crate::operation::{AccessRequest, Operation};
use crate::sanitize::escape_for_display;
use crate::time::Timestamp;

/// What happened to a request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum AuditOutcome {
    /// Served after approval or from a grant.
    Allowed {
        /// How it was approved.
        via: AllowVia,
    },
    /// Denied.
    Denied {
        /// Why.
        reason: DenyReason,
    },
    /// Stored state failed authentication (INV-10, INV-12).
    Tampered {
        /// What was tampered with.
        what: String,
    },
    /// Events were dropped because the locked-state buffer was full.
    EventsDropped {
        /// How many.
        count: u64,
    },
    /// Grants expired and the key was dropped.
    GrantsExpired {
        /// Number of grants that expired.
        count: usize,
    },
}

/// One audit record (before chaining).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    /// Wall-clock time in Unix milliseconds.
    pub at: Timestamp,
    /// Request id, if the event belongs to a request.
    pub request_id: Option<u64>,
    /// Requester description: executable, pid and chain.
    pub requester: Option<String>,
    /// Operation summary (verb plus references; no values).
    pub operation: Option<String>,
    /// Outcome.
    pub outcome: AuditOutcome,
}

/// Summary of an operation for the audit log: verb plus references.
pub fn describe_operation(op: &Operation) -> String {
    let scopes: Vec<String> = match op {
        Operation::Read { targets } | Operation::Run { targets, .. } | Operation::Inject { targets, .. } => {
            targets.iter().map(ToString::to_string).collect()
        }
        Operation::Edit { target, diff } => vec![
            target.to_string(),
            format!(
                "fields: {}",
                diff.changed_fields.iter().map(|f| escape_for_display(f)).collect::<Vec<_>>().join(",")
            ),
        ],
        Operation::Delete { target } => vec![target.to_string()],
        Operation::Create { vault, kind, title, fields } => {
            let mut scope =
                format!("{} \"{}\" in \"{}\"", kind.as_str(), escape_for_display(title), escape_for_display(vault));
            if !fields.is_empty() {
                let names: Vec<_> = fields.iter().map(|f| escape_for_display(f)).collect();
                scope = format!("{scope} fields: {}", names.join(","));
            }
            vec![scope]
        }
        Operation::ListItems { vault: Some(v) } => vec![format!("vault \"{}\"", escape_for_display(v))],
        Operation::ChangePolicy { change } => vec![format!("{change:?}")],
        _ => Vec::new(),
    };
    if scopes.is_empty() { op.verb().to_owned() } else { format!("{} {}", op.verb(), scopes.join(" ")) }
}

impl AuditEvent {
    /// Builds the event for a request decision.
    pub fn for_request(req: &AccessRequest, outcome: AuditOutcome, at: Timestamp) -> Self {
        Self {
            at,
            request_id: Some(req.id.0),
            requester: Some(format!(
                "{} (pid {}, {}) chain: {}",
                escape_for_display(&req.requester.executable.display().to_string()),
                req.requester.pid,
                req.requester.code_signature,
                req.requester.chain()
            )),
            operation: Some(describe_operation(&req.operation)),
            outcome,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operation::ItemKind;

    #[test]
    fn inv9_create_audit_records_field_names() {
        let op = Operation::Create {
            vault: "V".into(),
            kind: ItemKind::Custom,
            title: "env".into(),
            fields: vec!["API_KEY".into(), "DB_URL".into()],
        };
        let d = describe_operation(&op);
        assert!(d.contains("fields: API_KEY,DB_URL"), "{d}");
        let bare = Operation::Create { vault: "V".into(), kind: ItemKind::Login, title: "t".into(), fields: vec![] };
        assert!(!describe_operation(&bare).contains("fields"));
    }
}
