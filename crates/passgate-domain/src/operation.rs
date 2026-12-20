// SPDX-License-Identifier: GPL-3.0-or-later
//! Operations a client can ask for, and the request that carries them.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::grants::Scope;
use crate::identity::ProcessIdentity;
use crate::refs::ItemRef;
use crate::sound::SystemSound;
use crate::time::Timestamp;

/// Unique id of one request; an approval is bound to exactly one (INV-5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RequestId(pub u64);

/// Kind of item to create.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ItemKind {
    /// Login (username, password, urls).
    Login,
    /// Secure note.
    Note,
    /// Custom item: free-form named fields (e.g. an imported `.env` file).
    Custom,
}

impl ItemKind {
    /// Lower-case name as used on the command line.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Note => "note",
            Self::Custom => "custom",
        }
    }
}

/// Which fields an edit changes. Holds names only: values are never part of
/// a request description, prompt or audit record (INV-6, INV-9).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MaskedDiff {
    /// Names of the fields whose value changes.
    pub changed_fields: BTreeSet<String>,
}

/// A policy change requested by `pgate policy set`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PolicyChange {
    /// New grant lifetime in seconds.
    GrantTtl(u64),
    /// Enable or disable `run`/`inject`.
    AllowRun(bool),
    /// Enable or disable writes.
    AllowWrites(bool),
    /// Turn the prompt sound on with this sound, or off.
    PromptSound(Option<SystemSound>),
    /// Repeat interval of the prompt sound in seconds; zero plays it once.
    PromptSoundRepeat(u64),
}

/// Everything a client may ask the daemon to do (besides `status`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Operation {
    /// List vault names.
    ListVaults,
    /// List item titles, in one vault or all vaults.
    ListItems {
        /// Vault selector; `None` means all vaults.
        vault: Option<String>,
    },
    /// Read one or more fields (`get`, `item view`).
    Read {
        /// References to read. A reference without field means all fields.
        targets: BTreeSet<ItemRef>,
    },
    /// Resolve references for `pgate run`.
    Run {
        /// References found in the environment and env file.
        targets: BTreeSet<ItemRef>,
        /// Program that will receive the values (display only).
        command: String,
    },
    /// Resolve references for `pgate inject`.
    Inject {
        /// References found in the template.
        targets: BTreeSet<ItemRef>,
        /// Output file (display only).
        output: String,
    },
    /// Create an item.
    Create {
        /// Vault selector.
        vault: String,
        /// Item kind.
        kind: ItemKind,
        /// Title of the new item.
        title: String,
        /// Names of the extra hidden fields to create, for any item kind;
        /// values are never part of a request description (INV-6, INV-9).
        fields: Vec<String>,
    },
    /// Change fields of an item.
    Edit {
        /// The item (reference without field).
        target: ItemRef,
        /// Names of changed fields.
        diff: MaskedDiff,
    },
    /// Delete (trash) an item.
    Delete {
        /// The item (reference without field).
        target: ItemRef,
    },
    /// Log in to Proton.
    Login,
    /// Log out and wipe local state.
    Logout,
    /// Change the policy (INV-10).
    ChangePolicy {
        /// The requested change.
        change: PolicyChange,
    },
    /// Read the audit log (reveals item titles).
    ReadAudit,
}

/// Coarse class of an operation, used for grant matching (INV-4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum OperationKind {
    /// Listing metadata.
    List,
    /// Reading item contents.
    Read,
    /// Creating, changing or deleting items. Never covered by a grant.
    Write,
    /// Login, logout, policy and audit. Never covered by a grant.
    Admin,
}

impl Operation {
    /// The kind used for grant matching.
    pub fn kind(&self) -> OperationKind {
        match self {
            Self::ListVaults | Self::ListItems { .. } => OperationKind::List,
            Self::Read { .. } | Self::Run { .. } | Self::Inject { .. } => OperationKind::Read,
            Self::Create { .. } | Self::Edit { .. } | Self::Delete { .. } => OperationKind::Write,
            Self::Login | Self::Logout | Self::ChangePolicy { .. } | Self::ReadAudit => OperationKind::Admin,
        }
    }

    /// The scopes this operation touches. Empty for writes and admin
    /// operations, which can never be served from a grant.
    pub fn scopes(&self) -> BTreeSet<Scope> {
        match self {
            Self::ListVaults => BTreeSet::from([Scope::VaultList]),
            Self::ListItems { vault } => BTreeSet::from([Scope::ItemList { vault: vault.clone() }]),
            Self::Read { targets } | Self::Run { targets, .. } | Self::Inject { targets, .. } => {
                targets.iter().cloned().map(Scope::Item).collect()
            }
            _ => BTreeSet::new(),
        }
    }

    /// Short verb for prompts and audit records.
    pub fn verb(&self) -> &'static str {
        match self {
            Self::ListVaults => "list vaults",
            Self::ListItems { .. } => "list items",
            Self::Read { .. } => "read",
            Self::Run { .. } => "run a command with",
            Self::Inject { .. } => "write a file with",
            Self::Create { .. } => "create",
            Self::Edit { .. } => "edit",
            Self::Delete { .. } => "delete",
            Self::Login => "log in to Proton Pass",
            Self::Logout => "log out and wipe local data",
            Self::ChangePolicy { .. } => "change the security policy",
            Self::ReadAudit => "read the audit log",
        }
    }
}

/// What exactly a grant was approved for. Grants only match requests of
/// the same class: a `get` grant never serves `run`, a `run` grant never
/// serves another command, an `inject` grant never another output file.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum GrantClass {
    /// Listing vaults or items.
    List,
    /// `get` / `item view`.
    Read,
    /// `run` with this command.
    Run(String),
    /// `inject` into this output.
    Inject(String),
}

impl Operation {
    /// The grant class, or `None` for writes and admin operations, which can
    /// never be covered by a grant (INV-4).
    pub fn grant_class(&self) -> Option<GrantClass> {
        match self {
            Self::ListVaults | Self::ListItems { .. } => Some(GrantClass::List),
            Self::Read { .. } => Some(GrantClass::Read),
            Self::Run { command, .. } => Some(GrantClass::Run(command.clone())),
            Self::Inject { output, .. } => Some(GrantClass::Inject(output.clone())),
            _ => None,
        }
    }
}

/// A request as seen by the daemon after it identified the requester.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRequest {
    /// Unique id (INV-5).
    pub id: RequestId,
    /// Requesting process, established from the socket peer.
    pub requester: ProcessIdentity,
    /// What is asked for.
    pub operation: Operation,
    /// When the daemon received it (monotonic clock).
    pub received_at: Timestamp,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(s: &str) -> ItemRef {
        ItemRef::parse(s).unwrap()
    }

    #[test]
    fn kinds() {
        let t = BTreeSet::from([r("pass://a/b/c")]);
        assert_eq!(Operation::ListVaults.kind(), OperationKind::List);
        assert_eq!(Operation::ListItems { vault: None }.kind(), OperationKind::List);
        assert_eq!(Operation::Read { targets: t.clone() }.kind(), OperationKind::Read);
        assert_eq!(Operation::Run { targets: t.clone(), command: "x".into() }.kind(), OperationKind::Read);
        assert_eq!(Operation::Inject { targets: t, output: "x".into() }.kind(), OperationKind::Read);
        let create = Operation::Create { vault: "v".into(), kind: ItemKind::Login, title: "t".into(), fields: vec![] };
        assert_eq!(create.kind(), OperationKind::Write);
        assert_eq!(
            Operation::Edit { target: r("pass://a/b"), diff: MaskedDiff::default() }.kind(),
            OperationKind::Write
        );
        assert_eq!(Operation::Delete { target: r("pass://a/b") }.kind(), OperationKind::Write);
        for op in [
            Operation::Login,
            Operation::Logout,
            Operation::ReadAudit,
            Operation::ChangePolicy { change: PolicyChange::GrantTtl(1) },
        ] {
            assert_eq!(op.kind(), OperationKind::Admin);
            assert!(op.scopes().is_empty());
        }
        assert_eq!(ItemKind::Login.as_str(), "login");
        assert_eq!(ItemKind::Note.as_str(), "note");
        assert_eq!(ItemKind::Custom.as_str(), "custom");
    }

    #[test]
    fn scopes() {
        assert_eq!(Operation::ListVaults.scopes(), BTreeSet::from([Scope::VaultList]));
        assert_eq!(
            Operation::ListItems { vault: Some("v".into()) }.scopes(),
            BTreeSet::from([Scope::ItemList { vault: Some("v".into()) }])
        );
        let t = BTreeSet::from([r("pass://a/b/c"), r("pass://a/d/e")]);
        assert_eq!(Operation::Read { targets: t }.scopes().len(), 2);
    }
}
