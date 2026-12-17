// SPDX-License-Identifier: GPL-3.0-or-later
//! Access control: evaluate, approve, grant, audit, and key lifetime.
//!
//! The local key is in memory only while a request is being served or a
//! grant is alive; [`Daemon::after_request`] and the housekeeping tick
//! clear it otherwise.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use passgate_backend_api::{ApprovalError, KeyError, LocalKey, PromptCancel};
use passgate_domain::{
    AccessRequest, AllowVia, ApprovalPrompt, ApprovalTicket, AuditEvent, AuditOutcome, Decision, DenyReason, Policy,
    evaluate, grant_after_approval,
};
use tracing::{info, warn};

use crate::Daemon;
use crate::conn::Conn;
use crate::policy_store::{Loaded, strictest};
use crate::sound::start_alert;

/// Maximum buffered audit events while locked.
const MAX_PENDING_AUDIT: usize = 10_000;

/// How a fresh approval is obtained.
pub(crate) enum ApprovalMode {
    /// Unwrap the enrolled key (normal case).
    UnlockKey,
    /// No key yet (first login): plain biometric confirmation.
    ConfirmOnly,
}

impl Daemon {
    /// Records an audit event (written now if unlocked, else buffered).
    pub(crate) async fn audit_event(&self, event: AuditEvent) {
        let mut st = self.state.lock().await;
        if st.pending_audit.len() >= MAX_PENDING_AUDIT {
            // Evict the oldest low-value event (denials, expiry), never an
            // Allowed or Tampered record; if none is evictable, drop the new
            // event instead. Either way the loss is counted and logged as an
            // EventsDropped record at the next flush.
            st.audit_dropped += 1;
            if let Some(i) = st.pending_audit.iter().position(is_evictable) {
                st.pending_audit.remove(i);
            } else if is_evictable(&event) {
                return;
            } else {
                st.pending_audit.remove(0);
            }
        }
        st.pending_audit.push(event);
        drop(st);
        self.flush_audit().await;
    }

    async fn flush_audit(&self) {
        let mut st = self.state.lock().await;
        if st.pending_audit.is_empty() {
            return;
        }
        let mut events = std::mem::take(&mut st.pending_audit);
        let dropped = std::mem::take(&mut st.audit_dropped);
        if dropped > 0 {
            let at = events.first().map_or(self.c.clock.wall(), |e| e.at);
            events.insert(
                0,
                AuditEvent {
                    at,
                    request_id: None,
                    requester: None,
                    operation: None,
                    outcome: AuditOutcome::EventsDropped { count: dropped },
                },
            );
        }
        let written = self.c.key_cell.with(|k| self.audit.append(k, &events));
        match written {
            Some(Ok(())) => {}
            Some(Err(e)) => warn!("audit write failed: {e}"),
            None => {
                if let Some(AuditEvent { outcome: AuditOutcome::EventsDropped { count }, .. }) = events.first() {
                    st.audit_dropped = *count;
                    events.remove(0);
                }
                st.pending_audit = events;
            }
        }
    }

    pub(crate) async fn deny(&self, req: &AccessRequest, reason: DenyReason) -> DenyReason {
        let at = self.c.clock.wall();
        self.audit_event(AuditEvent::for_request(req, AuditOutcome::Denied { reason }, at)).await;
        reason
    }

    /// Policy in force for deny-before-prompt checks: the verified one, or
    /// the unverified file content (which can only cause a denial or a
    /// prompt, never an allow), or the default.
    async fn precheck_policy(&self) -> Policy {
        if let Some(p) = &self.state.lock().await.policy {
            return p.clone();
        }
        self.policy_store.peek_unverified().unwrap_or_default()
    }

    /// Verifies the stored policy with the key now in memory and the
    /// generation held by the key guard. Missing, forged or rolled-back
    /// policy files fall back to the strictest policy (INV-10/11).
    async fn verify_policy(&self, key: &LocalKey) -> Policy {
        if let Some(p) = &self.state.lock().await.policy {
            return p.clone();
        }
        let stored = match self.c.keys.policy_generation() {
            Ok(g) => g,
            Err(e) => {
                // Not evidence of tampering, so nothing is cached or audited:
                // the next request tries again.
                warn!("cannot read the policy generation ({e}); using the strictest policy for this request");
                return strictest();
            }
        };
        let policy = match self.policy_store.load(key, stored) {
            Loaded::Valid(p) => p,
            Loaded::Legacy(p) => {
                // Written before generations existed (ADR 0013): adopt once.
                match self.policy_store.commit(&*self.c.keys, key, &p) {
                    Ok(_) => info!("policy file upgraded to a generation-checked file"),
                    Err(e) => warn!("cannot upgrade the policy file: {e}"),
                }
                p
            }
            loaded @ (Loaded::Missing | Loaded::Tampered | Loaded::RolledBack) => {
                let what = if loaded == Loaded::RolledBack { "policy file (rolled back)" } else { "policy file" };
                warn!("{what} missing, forged or rolled back; using the strictest policy until `pgate policy set`");
                let at = self.c.clock.wall();
                self.state.lock().await.pending_audit.push(AuditEvent {
                    at,
                    request_id: None,
                    requester: None,
                    operation: None,
                    outcome: AuditOutcome::Tampered { what: what.into() },
                });
                strictest()
            }
        };
        self.state.lock().await.policy = Some(policy.clone());
        policy
    }

    /// Obtains a fresh biometric approval for `prompt` and makes the key
    /// available in the key cell. Fails closed on every error (INV-11).
    pub(crate) async fn fresh_approval(
        &self,
        req: &AccessRequest,
        prompt: &ApprovalPrompt,
        mode: ApprovalMode,
        conn: &mut Conn,
    ) -> Result<(), DenyReason> {
        let who = req.requester.requester_key();
        if self.state.lock().await.limiter.is_blocked(&who, self.c.clock.mono()) {
            return Err(DenyReason::RateLimited);
        }
        // Prompt flood protection: one prompt on screen, a few waiting.
        // The guard releases the slot even if this future is cancelled.
        let _slot = QueueSlot::take(&self.waiting).ok_or(DenyReason::QueueFull)?;
        let permit = self.prompt_gate.acquire().await;
        conn.progress("Waiting for Touch ID approval…").await;
        let result = self.run_backend(prompt, mode).await;
        drop(permit);

        let key = match result {
            Ok(k) => k,
            Err(reason) => {
                if matches!(reason, DenyReason::NotApproved | DenyReason::Timeout) {
                    let blocked = self.state.lock().await.limiter.record_cancel(&who, self.c.clock.mono());
                    if blocked {
                        warn!("requester {who:?} cancelled too often; auto-denying for a while");
                    }
                }
                return Err(reason);
            }
        };
        if let Some(key) = key {
            // A key already in memory must equal the freshly unwrapped one.
            if self.c.key_cell.with(|held| held.ct_eq(&key)) == Some(false) {
                warn!("unwrapped key differs from key in memory; dropping all state");
                self.lock_now().await;
                return Err(DenyReason::InternalError);
            }
            self.c.key_cell.set(key);
        }
        Ok(())
    }

    /// Shows the prompt and waits for the answer, at most
    /// `approval_timeout`. On every exit (answer, error, timeout, or this
    /// future being dropped) the prompt sound stops and an unanswered dialog
    /// is dismissed.
    async fn run_backend(&self, prompt: &ApprovalPrompt, mode: ApprovalMode) -> Result<Option<LocalKey>, DenyReason> {
        let prompt = prompt.clone();
        let cancel = PromptCancel::default();
        let backend_cancel = cancel.clone();
        let mut dismiss = DismissOnDrop(Some(cancel));
        // Notification only: the sound never feeds into the decision. While
        // locked the policy is the unverified file, which at worst makes a
        // noise or keeps quiet.
        let policy = self.precheck_policy().await;
        let _alert =
            policy.prompt_sound().map(|s| start_alert(Arc::clone(&self.c.sound), s, policy.prompt_sound_repeat()));
        let task = match mode {
            ApprovalMode::UnlockKey => {
                let keys = Arc::clone(&self.c.keys);
                tokio::task::spawn_blocking(move || {
                    keys.unlock(&prompt, &backend_cancel).map(Some).map_err(map_key_err)
                })
            }
            ApprovalMode::ConfirmOnly => {
                let approval = Arc::clone(&self.c.approval);
                tokio::task::spawn_blocking(move || {
                    approval.confirm(&prompt, &backend_cancel).map(|()| None).map_err(map_approval_err)
                })
            }
        };
        match tokio::time::timeout(self.approval_timeout, task).await {
            Ok(Ok(r)) => {
                // Answered: the dialog is gone already.
                dismiss.0 = None;
                r
            }
            Ok(Err(_join)) => Err(DenyReason::InternalError),
            // `dismiss` dismisses the dialog on return; the blocking call
            // then ends with a denial, and any late result is dropped (INV-11).
            Err(_) => Err(DenyReason::Timeout),
        }
    }

    /// Authorizes a list/read/write request: from a grant, or with a fresh
    /// approval. On success the key is in the key cell.
    pub(crate) async fn authorize(&self, req: &AccessRequest, conn: &mut Conn) -> Result<AllowVia, DenyReason> {
        self.housekeeping().await;
        let pre = self.precheck_policy().await;
        let decision = {
            let st = self.state.lock().await;
            evaluate(req, &st.grants, &pre, self.c.clock.mono())
        };
        let prompt = match decision {
            Decision::Allow { via } if self.c.key_cell.is_unlocked() => {
                let at = self.c.clock.wall();
                self.audit_event(AuditEvent::for_request(req, AuditOutcome::Allowed { via }, at)).await;
                return Ok(via);
            }
            // A grant without key in memory cannot happen; fail closed and
            // ask again.
            Decision::Allow { .. } => {
                self.lock_now().await;
                passgate_domain::prompt_for(req)
            }
            Decision::Deny { reason } => return Err(self.deny(req, reason).await),
            Decision::NeedsApproval { prompt } => prompt,
        };
        if !self.c.keys.is_enrolled() {
            return Err(self.deny(req, DenyReason::InternalError).await);
        }
        if let Err(reason) = self.fresh_approval(req, &prompt, ApprovalMode::UnlockKey, conn).await {
            return Err(self.deny(req, reason).await);
        }
        let Some(policy) = self.with_key_policy().await else {
            return Err(self.deny(req, DenyReason::InternalError).await);
        };
        // Re-check with the verified policy (the pre-check used unverified data).
        if let Decision::Deny { reason } =
            evaluate(req, &passgate_domain::GrantSet::new(), &policy, self.c.clock.mono())
        {
            return Err(self.deny(req, reason).await);
        }
        let ticket = ApprovalTicket::issue(req.id);
        if let Some(g) = grant_after_approval(req, ticket, &policy, self.c.clock.mono()) {
            let id = self.state.lock().await.grants.insert(g);
            info!("grant {id:?} created for request {:?}", req.id);
        }
        let at = self.c.clock.wall();
        self.audit_event(AuditEvent::for_request(req, AuditOutcome::Allowed { via: AllowVia::Fresh }, at)).await;
        Ok(AllowVia::Fresh)
    }

    /// Verified policy using the key in the cell.
    pub(crate) async fn with_key_policy(&self) -> Option<Policy> {
        let key = self.c.key_cell.with(LocalKey::duplicate)?;
        Some(self.verify_policy(&key).await)
    }

    /// Drops grants, key and decrypted state.
    pub(crate) async fn lock_now(&self) {
        self.flush_audit().await;
        self.state.lock().await.grants.clear();
        self.c.key_cell.clear();
        self.c.vault.on_lock().await;
    }

    /// Expires grants; forgets the key when none is left.
    pub async fn housekeeping(&self) {
        let now = self.c.clock.mono();
        let expired = self.state.lock().await.grants.expire(now);
        if expired > 0 {
            let at = self.c.clock.wall();
            self.audit_event(AuditEvent {
                at,
                request_id: None,
                requester: None,
                operation: None,
                outcome: AuditOutcome::GrantsExpired { count: expired },
            })
            .await;
        }
        self.after_request().await;
    }

    /// Called after each request: keep the key only while grants live.
    pub(crate) async fn after_request(&self) {
        self.flush_audit().await;
        let no_grants = self.state.lock().await.grants.is_empty();
        if no_grants && self.active.load(Ordering::SeqCst) == 0 && self.c.key_cell.is_unlocked() {
            self.c.key_cell.clear();
            self.c.vault.on_lock().await;
        }
    }
}

/// Dismisses the prompt when dropped unless disarmed, so a prompt is never
/// left on screen for a request that timed out or was abandoned (INV-11).
struct DismissOnDrop(Option<PromptCancel>);

impl Drop for DismissOnDrop {
    fn drop(&mut self) {
        if let Some(c) = self.0.take() {
            c.cancel();
        }
    }
}

/// Low-value audit events that may be evicted from a full buffer.
fn is_evictable(e: &AuditEvent) -> bool {
    matches!(e.outcome, AuditOutcome::Denied { .. } | AuditOutcome::GrantsExpired { .. })
}

/// One of the prompt slots (one on screen plus `MAX_QUEUED_APPROVALS`
/// waiting); released on drop, including on cancellation.
struct QueueSlot<'a>(&'a std::sync::atomic::AtomicUsize);

impl<'a> QueueSlot<'a> {
    fn take(counter: &'a std::sync::atomic::AtomicUsize) -> Option<Self> {
        let prev = counter.fetch_add(1, Ordering::SeqCst);
        let slot = Self(counter);
        (prev <= crate::MAX_QUEUED_APPROVALS).then_some(slot)
    }
}

impl Drop for QueueSlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[allow(clippy::needless_pass_by_value)] // used with map_err
fn map_key_err(e: KeyError) -> DenyReason {
    match e {
        KeyError::Cancelled => DenyReason::NotApproved,
        KeyError::Timeout => DenyReason::Timeout,
        _ => DenyReason::InternalError,
    }
}

#[allow(clippy::needless_pass_by_value)] // used with map_err
fn map_approval_err(e: ApprovalError) -> DenyReason {
    match e {
        ApprovalError::Cancelled => DenyReason::NotApproved,
        ApprovalError::Timeout => DenyReason::Timeout,
        _ => DenyReason::InternalError,
    }
}

#[cfg(test)]
mod tests {
    use passgate_backend_api::PromptCancel;

    use super::DismissOnDrop;

    #[test]
    fn inv11_abandoned_prompt_is_dismissed_on_drop() {
        let cancel = PromptCancel::default();
        drop(DismissOnDrop(Some(cancel.clone())));
        assert!(cancel.is_cancelled());
        // Disarmed the way run_backend does once the backend answered.
        let answered = PromptCancel::default();
        let mut guard = DismissOnDrop(Some(answered.clone()));
        guard.0 = None;
        drop(guard);
        assert!(!answered.is_cancelled());
    }
}
