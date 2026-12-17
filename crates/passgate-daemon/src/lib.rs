// SPDX-License-Identifier: GPL-3.0-or-later
//! `pgated`: the trusted Passgate daemon (section 6.5).
//!
//! Features: [`conn`] (IPC), peer identification (via the backend),
//! [`access`] (decisions, approvals, grants, key lifetime), [`handlers`]
//! (vault operations), [`policy_store`], [`audit`], and the optional
//! prompt sound ([`SoundPlayer`]).

pub mod access;
pub mod audit;
pub mod clock;
pub mod conn;
pub mod handlers;
pub mod policy_store;
mod sound;
pub mod store;

#[cfg(target_os = "macos")]
pub use sound::AfplayPlayer;
#[cfg(any(test, feature = "insecure-dev"))]
pub use sound::RecordingPlayer;
pub use sound::{NoSound, SoundGuard, SoundPlayer};

use std::os::fd::AsFd;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use passgate_backend_api::{ApprovalBackend, KeyCell, KeyGuard, PeerIdentifier, PeerInfo, VaultPort};
use passgate_domain::{CancellationLimiter, GrantSet, Policy};
use passgate_proto::{ClientMsg, ErrorCode, Response};
use tokio::net::UnixListener;
use tokio::sync::{Mutex, Semaphore};
use tracing::{info, warn};

use crate::audit::AuditLog;
use crate::clock::Clock;
use crate::conn::{Conn, REQUEST_READ_TIMEOUT};
use crate::policy_store::PolicyStore;

/// Total time budget for one connection (login gets [`LOGIN_TIMEOUT`]).
pub const CONNECTION_TIMEOUT: Duration = Duration::from_secs(90);
/// Time budget for a login connection (web login polls up to 10 minutes).
pub const LOGIN_TIMEOUT: Duration = Duration::from_mins(11);
/// Time the user has to answer a biometric prompt.
pub const APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);
/// Prompts that may wait behind the one on screen (prompt flood limit).
pub const MAX_QUEUED_APPROVALS: usize = 4;

/// Everything platform- or upstream-specific the daemon needs.
pub struct Components {
    /// Approval backend (used when no key is enrolled yet).
    pub approval: Arc<dyn ApprovalBackend>,
    /// Key guard.
    pub keys: Arc<dyn KeyGuard>,
    /// Requester identification.
    pub peers: Arc<dyn PeerIdentifier>,
    /// Proton Pass.
    pub vault: Arc<dyn VaultPort>,
    /// The key cell shared with the vault adapter.
    pub key_cell: KeyCell,
    /// Time.
    pub clock: Arc<dyn Clock>,
    /// Plays the prompt sound (notification only; never affects a decision).
    pub sound: Arc<dyn SoundPlayer>,
}

/// Mutable daemon state.
pub(crate) struct State {
    pub grants: GrantSet,
    pub limiter: CancellationLimiter,
    /// Verified policy, once the key was available.
    pub policy: Option<Policy>,
    /// Audit events waiting for the key.
    pub pending_audit: Vec<passgate_domain::AuditEvent>,
    /// Buffered events dropped because the buffer was full.
    pub audit_dropped: u64,
}

/// The daemon.
pub struct Daemon {
    pub(crate) c: Components,
    pub(crate) state: Mutex<State>,
    pub(crate) policy_store: PolicyStore,
    pub(crate) audit: AuditLog,
    pub(crate) prompt_gate: Semaphore,
    pub(crate) waiting: AtomicUsize,
    /// Requests currently being served; the key is kept while > 0.
    pub(crate) active: AtomicUsize,
    next_request: AtomicU64,
    insecure: bool,
    /// Time the user has to answer a prompt; [`APPROVAL_TIMEOUT`] by default.
    pub(crate) approval_timeout: Duration,
}

impl Daemon {
    /// Creates a daemon keeping its files in `state_dir` (must exist, 0700).
    ///
    /// Refuses a non-production backend unless `allow_insecure` (D7).
    pub fn new(c: Components, state_dir: &Path, allow_insecure: bool) -> anyhow::Result<Self> {
        if !c.approval.is_production() && !allow_insecure {
            anyhow::bail!("refusing to start with non-production backend {:?}", c.approval.name());
        }
        Ok(Self {
            insecure: !c.approval.is_production(),
            c,
            state: Mutex::new(State {
                grants: GrantSet::new(),
                limiter: CancellationLimiter::default(),
                policy: None,
                pending_audit: Vec::new(),
                audit_dropped: 0,
            }),
            policy_store: PolicyStore::new(state_dir),
            audit: AuditLog::new(state_dir),
            prompt_gate: Semaphore::new(1),
            waiting: AtomicUsize::new(0),
            active: AtomicUsize::new(0),
            next_request: AtomicU64::new(1),
            approval_timeout: APPROVAL_TIMEOUT,
        })
    }

    /// Sets the time the user has to answer a prompt (default
    /// [`APPROVAL_TIMEOUT`]). When it runs out the prompt is dismissed and
    /// the request denied (INV-11).
    #[must_use]
    pub fn with_approval_timeout(mut self, d: Duration) -> Self {
        self.approval_timeout = d;
        self
    }

    pub(crate) fn next_request_id(&self) -> passgate_domain::RequestId {
        passgate_domain::RequestId(self.next_request.fetch_add(1, Ordering::SeqCst))
    }

    /// Serves connections forever.
    pub async fn serve(self: Arc<Self>, listener: UnixListener) -> anyhow::Result<()> {
        let housekeeping = Arc::clone(&self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                housekeeping.housekeeping().await;
            }
        });
        loop {
            let (stream, _) = listener.accept().await?;
            let me = Arc::clone(&self);
            tokio::spawn(async move { me.handle_connection(Conn::new(stream)).await });
        }
    }

    /// Handles one connection: identify, read one request, answer, close.
    pub async fn handle_connection(&self, mut conn: Conn) {
        if self.insecure {
            warn!("INSECURE fake backend in use: this daemon protects nothing (insecure-dev build)");
        }
        let identity = {
            let Ok(cred) = conn.stream().peer_cred() else {
                conn.respond(Response::Error { code: ErrorCode::Denied, message: "cannot identify requester".into() })
                    .await;
                return;
            };
            let peer = PeerInfo { fd: conn.stream().as_fd(), pid: cred.pid(), uid: cred.uid() };
            tokio::task::block_in_place(|| self.c.peers.identify(&peer))
        };
        let msg = match conn.recv(REQUEST_READ_TIMEOUT).await {
            Ok(m) => m,
            Err(e) => {
                // INV-13: malformed, oversize or slow input closes the connection.
                info!("closing connection: {e}");
                return;
            }
        };
        let ClientMsg::Request(request) = msg else {
            conn.respond(Response::Error { code: ErrorCode::BadRequest, message: "expected a request".into() }).await;
            return;
        };
        let budget = if matches!(request, passgate_proto::Request::Login) { LOGIN_TIMEOUT } else { CONNECTION_TIMEOUT };
        self.active.fetch_add(1, Ordering::SeqCst);
        let work = self.dispatch(request, identity, &mut conn);
        let response = tokio::time::timeout(budget, work)
            .await
            .unwrap_or_else(|_| Response::Error { code: ErrorCode::Denied, message: "request timed out".into() });
        self.active.fetch_sub(1, Ordering::SeqCst);
        // Drop the key (if no grant is alive) before the secret leaves.
        self.after_request().await;
        conn.respond(response).await;
    }
}

pub use passgate_proto::paths::default_state_dir;
