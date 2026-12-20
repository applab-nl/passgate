// SPDX-License-Identifier: GPL-3.0-or-later
//! Message types. Every struct denies unknown fields.

use passgate_domain::refs::ItemRef;
use passgate_domain::{ItemKind, PolicyChange, SystemSound};
use serde::{Deserialize, Serialize};

use crate::secret::SecretValue;

/// Envelope of every frame.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope<T> {
    /// Protocol version; must equal [`crate::PROTOCOL_VERSION`].
    pub v: u16,
    /// The message.
    pub msg: T,
}

/// Messages from `pgate` to `pgated`.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ClientMsg {
    /// The one request of this connection. Must be the first message.
    Request(Request),
    /// Answer to a [`DaemonMsg::Prompt`] (login credentials).
    PromptAnswer(SecretValue),
}

/// What `run` or `inject` will do with resolved values (display only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ResolvePurpose {
    /// `pgate run -- <command>`.
    Run {
        /// Program name.
        command: String,
    },
    /// `pgate inject -o <output>`.
    Inject {
        /// Output path.
        output: String,
    },
}

/// Fields of a new item. Secret values only arrive via stdin on the client.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewItem {
    /// Vault selector.
    pub vault: String,
    /// Item kind.
    pub kind: ItemKind,
    /// Title.
    pub title: String,
    /// Login username.
    pub username: Option<String>,
    /// Login URL.
    pub url: Option<String>,
    /// Login password.
    pub password: Option<SecretValue>,
    /// Note text (secret).
    pub note: Option<SecretValue>,
    /// Extra hidden fields to create the item with (names are shown at
    /// approval, values never). Absent in protocol v2 requests.
    #[serde(default)]
    pub fields: Vec<FieldChange>,
}

/// One field change for `item edit`.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldChange {
    /// Field name.
    pub field: String,
    /// New value.
    pub value: SecretValue,
}

/// Requests. Requests that touch item data are subject to approval.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Request {
    /// Daemon health and state; reveals no item data.
    Status,
    /// Log in (interactive; the daemon may send prompts).
    Login,
    /// Log out and wipe local state.
    Logout,
    /// List vaults.
    ListVaults,
    /// List items.
    ListItems {
        /// Vault selector, or all vaults.
        vault: Option<String>,
    },
    /// Read one field.
    Get {
        /// Reference with field.
        reference: ItemRef,
    },
    /// Read a whole item, or selected fields.
    ItemView {
        /// Reference without field.
        reference: ItemRef,
        /// Restrict to these fields.
        fields: Option<Vec<String>>,
    },
    /// Resolve many references with one approval (`run`, `inject`).
    Resolve {
        /// References with fields.
        references: Vec<ItemRef>,
        /// What the values are for.
        purpose: ResolvePurpose,
    },
    /// Create an item.
    Create(NewItem),
    /// Change fields of an item.
    Edit {
        /// Reference without field.
        reference: ItemRef,
        /// Changes.
        changes: Vec<FieldChange>,
    },
    /// Delete (trash) an item.
    Delete {
        /// Reference without field.
        reference: ItemRef,
    },
    /// Show the policy; needs no approval.
    PolicyShow,
    /// Change the policy; needs fresh approval.
    PolicySet(PolicyChange),
    /// Last `n` audit records; needs approval.
    AuditTail {
        /// Number of records.
        n: u32,
    },
}

/// Kind of an interactive prompt during login.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PromptKind {
    /// Visible input (for example the username).
    Text,
    /// Hidden input (password, extra password).
    Secret,
    /// One-time code.
    Totp,
}

/// Messages from `pgated` to `pgate`.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum DaemonMsg {
    /// Informational progress ("waiting for Touch ID").
    Progress(String),
    /// Ask the user something (login only).
    Prompt {
        /// Input kind.
        kind: PromptKind,
        /// Label.
        message: String,
    },
    /// Ask the user to open a URL (web login).
    OpenUrl(String),
    /// Final response; the daemon closes the connection after it.
    Response(Response),
}

/// Vault summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultInfo {
    /// Upstream share id.
    pub id: String,
    /// Vault name.
    pub name: String,
}

/// Item summary (no secret values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemSummary {
    /// Upstream item id.
    pub id: String,
    /// Vault name.
    pub vault: String,
    /// Title.
    pub title: String,
    /// Kind ("login", "note", ...).
    pub kind: String,
}

/// One field of an item.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldValue {
    /// Field name.
    pub name: String,
    /// Whether the field is secret (masked unless `--reveal`).
    pub secret: bool,
    /// Value.
    pub value: SecretValue,
}

/// A resolved reference.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedValue {
    /// The reference as requested.
    pub reference: ItemRef,
    /// Its value.
    pub value: SecretValue,
}

/// Daemon status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusInfo {
    /// Daemon version.
    pub daemon_version: String,
    /// Backend name ("macos", "fake (INSECURE)").
    pub backend: String,
    /// Whether a Proton session exists.
    pub logged_in: bool,
    /// Whether the local key is in memory (some grant alive).
    pub unlocked: bool,
    /// Number of live grants.
    pub grants: u32,
    /// Policy.
    pub policy: PolicyInfo,
}

/// Policy as shown by `pgate policy show`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyInfo {
    /// Grant lifetime in seconds.
    pub grant_ttl_secs: u64,
    /// `run`/`inject` enabled.
    pub allow_run: bool,
    /// Writes enabled.
    pub allow_writes: bool,
    /// Sound played while an approval prompt is visible; `None` is silent.
    pub prompt_sound: Option<SystemSound>,
    /// Prompt sound repeat interval in seconds; 0 plays it once.
    pub prompt_sound_repeat_secs: u64,
}

/// Stable error codes; `pgate` maps them to exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    /// Denied: not approved, cancelled, rate limited or disabled by policy.
    Denied,
    /// Item, vault or field not found.
    NotFound,
    /// No Proton session.
    NotLoggedIn,
    /// Malformed request.
    BadRequest,
    /// Anything else (fail closed).
    Internal,
}

/// Final responses.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Response {
    /// Done, nothing to return.
    Ok,
    /// Status.
    Status(StatusInfo),
    /// Policy.
    Policy(PolicyInfo),
    /// Vaults.
    Vaults(Vec<VaultInfo>),
    /// Items.
    Items(Vec<ItemSummary>),
    /// One value (`get`).
    Value(SecretValue),
    /// Fields of an item (`item view`).
    Fields(Vec<FieldValue>),
    /// Resolved references (`run`, `inject`).
    Resolved(Vec<ResolvedValue>),
    /// Audit records, one rendered line each.
    Audit(Vec<String>),
    /// Created item id.
    Created {
        /// Upstream item id.
        id: String,
    },
    /// Error.
    Error {
        /// Code.
        code: ErrorCode,
        /// Human readable message; never contains secret values.
        message: String,
    },
}
