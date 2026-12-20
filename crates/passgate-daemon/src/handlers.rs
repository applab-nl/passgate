// SPDX-License-Identifier: GPL-3.0-or-later
//! Request handlers: map wire requests to domain operations, authorize,
//! then call the vault.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use passgate_backend_api::{IdentifyError, Item, VaultError};
use passgate_domain::naming::{MAX_NEW_ITEM_FIELDS, new_field_problem};
use passgate_domain::refs::ItemRef;
use passgate_domain::{
    AccessRequest, AuditEvent, AuditOutcome, DenyReason, ItemKind, MaskedDiff, Operation, Policy, PolicyChange,
    ProcessIdentity, prompt_for,
};
use passgate_proto::{
    ErrorCode, FieldValue, NewItem, PolicyInfo, Request, ResolvePurpose, ResolvedValue, Response, SecretValue,
    StatusInfo,
};
use tracing::warn;

use crate::Daemon;
use crate::access::ApprovalMode;
use crate::conn::Conn;
use crate::policy_store::strictest;

fn err(code: ErrorCode, message: impl Into<String>) -> Response {
    Response::Error { code, message: message.into() }
}

fn denied(reason: DenyReason) -> Response {
    let msg = match reason {
        DenyReason::RunDisabled => "run and inject are disabled by policy",
        DenyReason::WritesDisabled => "writes are disabled by policy",
        DenyReason::RateLimited => "too many cancelled prompts from this process; try again in a minute",
        DenyReason::QueueFull => "too many approval prompts are waiting",
        DenyReason::NotApproved => "not approved",
        DenyReason::Timeout => "approval timed out",
        DenyReason::UnidentifiedRequester => "cannot identify the requesting process",
        DenyReason::InternalError => "denied because of an internal error (see daemon log)",
    };
    err(ErrorCode::Denied, msg)
}

fn vault_err(e: &VaultError) -> Response {
    match e {
        VaultError::NotFound(_) | VaultError::Ambiguous(_) => err(ErrorCode::NotFound, e.to_string()),
        VaultError::NotLoggedIn => err(ErrorCode::NotLoggedIn, e.to_string()),
        VaultError::Invalid(_) => err(ErrorCode::BadRequest, e.to_string()),
        VaultError::Locked | VaultError::Upstream(_) => {
            warn!("vault error: {e}");
            err(ErrorCode::Internal, "vault operation failed (see daemon log)")
        }
    }
}

fn policy_info(p: &Policy) -> PolicyInfo {
    PolicyInfo {
        grant_ttl_secs: p.grant_ttl().as_secs(),
        allow_run: p.allow_run(),
        allow_writes: p.allow_writes(),
        prompt_sound: p.prompt_sound(),
        prompt_sound_repeat_secs: p.prompt_sound_repeat().map_or(0, |d| d.as_secs()),
    }
}

fn copy(v: &SecretValue) -> SecretValue {
    SecretValue::new(v.expose().to_owned())
}

fn field_of(item: &Item, r: &ItemRef) -> Result<SecretValue, Response> {
    let name = r.field().unwrap_or_default();
    item.field(name)
        .map(|f| copy(&f.value))
        .ok_or_else(|| err(ErrorCode::NotFound, format!("field \"{name}\" not found in \"{}\"", r.item())))
}

/// Field names of a create request, refused (fail closed, before any prompt)
/// when there are too many, a name is unusable, or names repeat ignoring case.
fn validated_field_names(n: &NewItem) -> Result<Vec<String>, Response> {
    if n.fields.len() > MAX_NEW_ITEM_FIELDS {
        return Err(err(ErrorCode::BadRequest, format!("too many fields (at most {MAX_NEW_ITEM_FIELDS})")));
    }
    let mut seen = BTreeSet::new();
    let mut names = Vec::with_capacity(n.fields.len());
    for (i, f) in n.fields.iter().enumerate() {
        if let Some(problem) = new_field_problem(n.kind, &f.field) {
            return Err(err(ErrorCode::BadRequest, format!("field #{}: {problem}", i + 1)));
        }
        if !seen.insert(f.field.to_ascii_lowercase()) {
            return Err(err(ErrorCode::BadRequest, format!("field #{}: duplicate field name", i + 1)));
        }
        names.push(f.field.clone());
    }
    Ok(names)
}

/// Refuses (fail closed, before any prompt) a create whose standard fields
/// the item type cannot hold, as Proton Pass would after the prompt.
fn check_kind_fields(n: &NewItem) -> Result<(), Response> {
    match n.kind {
        ItemKind::Login if n.note.is_some() => Err(err(ErrorCode::BadRequest, "a login item takes no note")),
        ItemKind::Note | ItemKind::Custom if n.username.is_some() || n.url.is_some() || n.password.is_some() => {
            Err(err(ErrorCode::BadRequest, "a note or custom item takes no username, url or password"))
        }
        _ => Ok(()),
    }
}

/// Maps a wire request to the domain operation.
fn operation_for(req: &Request) -> Result<Operation, Response> {
    Ok(match req {
        Request::Status | Request::PolicyShow => unreachable!("handled without approval"),
        Request::Login => Operation::Login,
        Request::Logout => Operation::Logout,
        Request::ListVaults => Operation::ListVaults,
        Request::ListItems { vault } => Operation::ListItems { vault: vault.clone() },
        Request::Get { reference } => {
            if reference.field().is_none() {
                return Err(err(ErrorCode::BadRequest, "reference must name a field"));
            }
            Operation::Read { targets: BTreeSet::from([reference.clone()]) }
        }
        Request::ItemView { reference, fields } => {
            let base = reference.without_field();
            let targets = match fields {
                None => BTreeSet::from([base]),
                Some(fs) => fs
                    .iter()
                    .map(|f| ItemRef::new(base.vault(), base.item(), Some(f)))
                    .collect::<Result<_, _>>()
                    .map_err(|e| err(ErrorCode::BadRequest, e.to_string()))?,
            };
            Operation::Read { targets }
        }
        Request::Resolve { references, purpose } => {
            if references.is_empty() || references.iter().any(|r| r.field().is_none()) {
                return Err(err(ErrorCode::BadRequest, "every reference must name a field"));
            }
            let targets = references.iter().cloned().collect();
            match purpose {
                ResolvePurpose::Run { command } => Operation::Run { targets, command: command.clone() },
                ResolvePurpose::Inject { output } => Operation::Inject { targets, output: output.clone() },
            }
        }
        Request::Create(n) => {
            check_kind_fields(n)?;
            let fields = validated_field_names(n)?;
            Operation::Create { vault: n.vault.clone(), kind: n.kind, title: n.title.clone(), fields }
        }
        Request::Edit { reference, changes } => {
            if changes.is_empty() {
                return Err(err(ErrorCode::BadRequest, "nothing to change"));
            }
            Operation::Edit {
                target: reference.without_field(),
                diff: MaskedDiff { changed_fields: changes.iter().map(|c| c.field.clone()).collect() },
            }
        }
        Request::Delete { reference } => Operation::Delete { target: reference.without_field() },
        Request::PolicySet(change) => {
            // Validate against the default so a bad value is rejected before any prompt.
            let valid = match change {
                PolicyChange::GrantTtl(s) => Policy::default().with_grant_ttl(*s).map(drop),
                PolicyChange::PromptSoundRepeat(s) => Policy::default().with_prompt_sound_repeat(*s).map(drop),
                _ => Ok(()),
            };
            if let Err(e) = valid {
                return Err(err(ErrorCode::BadRequest, e.to_string()));
            }
            Operation::ChangePolicy { change: *change }
        }
        Request::AuditTail { .. } => Operation::ReadAudit,
    })
}

impl Daemon {
    async fn status(&self) -> Response {
        let logged_in = self.c.vault.status().await.is_ok_and(|s| s.logged_in);
        let st = self.state.lock().await;
        let policy = st.policy.clone().or_else(|| self.policy_store.peek_unverified()).unwrap_or_default();
        Response::Status(StatusInfo {
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            backend: self.c.approval.name().to_owned(),
            logged_in,
            unlocked: self.c.key_cell.is_unlocked(),
            grants: u32::try_from(st.grants.len()).unwrap_or(u32::MAX),
            policy: policy_info(&policy),
        })
    }

    /// Handles one request end to end.
    pub(crate) async fn dispatch(
        &self,
        request: Request,
        identity: Result<ProcessIdentity, IdentifyError>,
        conn: &mut Conn,
    ) -> Response {
        match request {
            Request::Status => return self.status().await,
            Request::PolicyShow => {
                let p = self
                    .state
                    .lock()
                    .await
                    .policy
                    .clone()
                    .or_else(|| self.policy_store.peek_unverified())
                    .unwrap_or_default();
                return Response::Policy(policy_info(&p));
            }
            _ => {}
        }
        let op = match operation_for(&request) {
            Ok(op) => op,
            Err(r) => return r,
        };
        let requester = match identity {
            Ok(i) => i,
            Err(e) => {
                // INV-11: unidentified requesters are denied.
                warn!("denying unidentified requester: {e}");
                let at = self.c.clock.wall();
                self.audit_event(AuditEvent {
                    at,
                    request_id: None,
                    requester: None,
                    operation: Some(passgate_domain::audit::describe_operation(&op)),
                    outcome: AuditOutcome::Denied { reason: DenyReason::UnidentifiedRequester },
                })
                .await;
                return denied(DenyReason::UnidentifiedRequester);
            }
        };
        let req =
            AccessRequest { id: self.next_request_id(), requester, operation: op, received_at: self.c.clock.mono() };
        match request {
            Request::Login => self.login(&req, conn).await,
            Request::Logout => self.logout(&req, conn).await,
            other => {
                if !self.c.vault.status().await.is_ok_and(|s| s.logged_in) {
                    return err(ErrorCode::NotLoggedIn, "not logged in; run `pgate login`");
                }
                if let Err(reason) = self.authorize(&req, conn).await {
                    return denied(reason);
                }
                self.serve_request(other).await
            }
        }
    }

    /// Serves an authorized request.
    async fn serve_request(&self, request: Request) -> Response {
        let v = &self.c.vault;
        match request {
            Request::ListVaults => v.list_vaults().await.map_or_else(|e| vault_err(&e), Response::Vaults),
            Request::ListItems { vault } => {
                v.list_items(vault.as_deref()).await.map_or_else(|e| vault_err(&e), Response::Items)
            }
            Request::Get { reference } => match v.read_item(&reference).await {
                Ok(item) => field_of(&item, &reference).map_or_else(|e| e, Response::Value),
                Err(e) => vault_err(&e),
            },
            Request::ItemView { reference, fields } => match v.read_item(&reference).await {
                Ok(item) => {
                    if let Some(fs) = &fields
                        && let Some(missing) = fs.iter().find(|f| item.field(f).is_none())
                    {
                        return err(ErrorCode::NotFound, format!("field \"{missing}\" not found"));
                    }
                    let out: Vec<FieldValue> = item
                        .fields
                        .iter()
                        .filter(|f| fields.as_ref().is_none_or(|fs| fs.contains(&f.name)))
                        .map(|f| FieldValue { name: f.name.clone(), secret: f.secret, value: copy(&f.value) })
                        .collect();
                    Response::Fields(out)
                }
                Err(e) => vault_err(&e),
            },
            Request::Resolve { references, .. } => {
                let mut items: BTreeMap<ItemRef, Item> = BTreeMap::new();
                let mut out = Vec::new();
                for r in references {
                    let base = r.without_field();
                    if !items.contains_key(&base) {
                        match v.read_item(&base).await {
                            Ok(i) => {
                                items.insert(base.clone(), i);
                            }
                            Err(e) => return vault_err(&e),
                        }
                    }
                    match field_of(&items[&base], &r) {
                        Ok(value) => out.push(ResolvedValue { reference: r, value }),
                        Err(e) => return e,
                    }
                }
                Response::Resolved(out)
            }
            Request::Create(n) => v.create(n).await.map_or_else(|e| vault_err(&e), |id| Response::Created { id }),
            Request::Edit { reference, changes } => {
                v.edit(&reference, changes).await.map_or_else(|e| vault_err(&e), |()| Response::Ok)
            }
            Request::Delete { reference } => {
                v.delete(&reference).await.map_or_else(|e| vault_err(&e), |()| Response::Ok)
            }
            Request::PolicySet(change) => self.set_policy(change).await,
            Request::AuditTail { n } => self.audit_tail(n),
            Request::Status | Request::PolicyShow | Request::Login | Request::Logout => {
                err(ErrorCode::BadRequest, "unexpected request")
            }
        }
    }

    async fn set_policy(&self, change: PolicyChange) -> Response {
        let Some(current) = self.with_key_policy().await else { return denied(DenyReason::InternalError) };
        // Always start from the current policy so no field is rebuilt from scratch.
        let next = match change {
            PolicyChange::GrantTtl(s) => current.clone().with_grant_ttl(s),
            PolicyChange::AllowRun(b) => Ok(current.clone().with_allow_run(b)),
            PolicyChange::AllowWrites(b) => Ok(current.clone().with_allow_writes(b)),
            PolicyChange::PromptSound(s) => Ok(current.clone().with_prompt_sound(s)),
            PolicyChange::PromptSoundRepeat(s) => current.clone().with_prompt_sound_repeat(s),
        };
        let next = match next {
            Ok(p) => p,
            Err(e) => return err(ErrorCode::BadRequest, e.to_string()),
        };
        let saved = self.c.key_cell.with(|k| self.policy_store.commit(&*self.c.keys, k, &next));
        if !matches!(saved, Some(Ok(_))) {
            return err(ErrorCode::Internal, "cannot save policy");
        }
        let mut st = self.state.lock().await;
        st.policy = Some(next.clone());
        // Existing grants were created under the old policy.
        st.grants.clear();
        Response::Policy(policy_info(&next))
    }

    fn audit_tail(&self, n: u32) -> Response {
        let Some(v) = self.c.key_cell.with(|k| self.audit.verify(k)) else { return denied(DenyReason::InternalError) };
        let n = usize::try_from(n).unwrap_or(usize::MAX);
        let mut lines: Vec<String> = v.lines.iter().rev().take(n).rev().cloned().collect();
        if let Some(p) = v.problem {
            lines.insert(0, format!("WARNING: audit log failed verification: {p}"));
        }
        Response::Audit(lines)
    }

    async fn login(&self, req: &AccessRequest, conn: &mut Conn) -> Response {
        if self.c.vault.status().await.is_ok_and(|s| s.logged_in) {
            return err(ErrorCode::BadRequest, "already logged in; run `pgate logout` first to switch accounts");
        }
        let prompt = prompt_for(req);
        let enrolled = self.c.keys.is_enrolled();
        let mode = if enrolled { ApprovalMode::UnlockKey } else { ApprovalMode::ConfirmOnly };
        if let Err(reason) = self.fresh_approval(req, &prompt, mode, conn).await {
            return denied(self.deny(req, reason).await);
        }
        if !enrolled {
            let keys = Arc::clone(&self.c.keys);
            match tokio::task::spawn_blocking(move || keys.enroll()).await {
                Ok(Ok(key)) => self.c.key_cell.set(key),
                _ => return denied(self.deny(req, DenyReason::InternalError).await),
            }
            // A fresh key: nothing stored under the old one can be verified.
            self.audit.wipe();
            self.policy_store.wipe();
        }
        if let Err(e) = self.c.vault.login(conn).await {
            return vault_err(&e);
        }
        let policy = Policy::default();
        // Keep an authentic current policy (a legacy one is adopted at the
        // next verification); anything else is replaced by the default.
        let saved = self.c.key_cell.with(|k| match self.c.keys.policy_generation() {
            Ok(stored)
                if matches!(
                    self.policy_store.load(k, stored),
                    crate::policy_store::Loaded::Valid(_) | crate::policy_store::Loaded::Legacy(_)
                ) =>
            {
                Ok(())
            }
            _ => self.policy_store.commit(&*self.c.keys, k, &policy).map(drop),
        });
        if !matches!(saved, Some(Ok(()))) {
            warn!("cannot save initial policy");
        }
        self.state.lock().await.policy = None;
        let at = self.c.clock.wall();
        self.audit_event(AuditEvent::for_request(
            req,
            AuditOutcome::Allowed { via: passgate_domain::AllowVia::Fresh },
            at,
        ))
        .await;
        Response::Ok
    }

    async fn logout(&self, req: &AccessRequest, conn: &mut Conn) -> Response {
        let prompt = prompt_for(req);
        let mut result = Err(DenyReason::InternalError);
        if self.c.keys.is_enrolled() {
            result = self.fresh_approval(req, &prompt, ApprovalMode::UnlockKey, conn).await;
        }
        // A key that cannot be unwrapped any more (fingerprints changed,
        // corrupt file) must not lock the user out of logging out: a plain
        // biometric confirmation suffices because logout reveals nothing.
        if result == Err(DenyReason::InternalError) {
            result = self.fresh_approval(req, &prompt, ApprovalMode::ConfirmOnly, conn).await;
        }
        if let Err(reason) = result {
            return denied(self.deny(req, reason).await);
        }
        let remote = self.c.vault.logout().await;
        self.lock_now().await;
        let keys = Arc::clone(&self.c.keys);
        let destroyed = tokio::task::spawn_blocking(move || keys.destroy()).await;
        self.audit.wipe();
        self.policy_store.wipe();
        self.state.lock().await.policy = Some(strictest());
        if !matches!(destroyed, Ok(Ok(()))) {
            return err(ErrorCode::Internal, "logged out, but the hardware key could not be deleted");
        }
        match remote {
            Ok(()) => Response::Ok,
            Err(e) => err(
                ErrorCode::Internal,
                format!(
                    "local data wiped, but remote logout failed ({e}); revoke the session in your Proton account settings"
                ),
            ),
        }
    }
}
