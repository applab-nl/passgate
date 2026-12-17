// SPDX-License-Identifier: GPL-3.0-or-later
//! In-process daemon on a real socket with the fake backend and FakeVault.
#![allow(dead_code, clippy::unused_async, clippy::unused_async_trait_impl, clippy::doc_markdown)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use passgate_backend_api::{IdentifyError, KeyCell, KeyGuard};
use passgate_backend_fake::{FakeBackend, FakePeerIdentifier, UserAction};
use passgate_daemon::clock::ManualClock;
use passgate_daemon::policy_store::PolicyStore;
use passgate_daemon::{Components, Daemon, SoundPlayer};
use passgate_domain::{CodeSignature, Policy, ProcessIdentity, ProcessSummary};
use passgate_proto::{ClientMsg, DaemonMsg, ErrorCode, Request, Response, read_frame, write_frame};
use passgate_testkit::FakeVault;
use tokio::net::{UnixListener, UnixStream};

pub fn identity(pid: u32) -> ProcessIdentity {
    ProcessIdentity {
        pid,
        pid_version: 1,
        executable: PathBuf::from("/bin/bash"),
        code_signature: CodeSignature::Unsigned,
        ancestors: vec![
            ProcessSummary { pid: 2, name: "claude".into() },
            ProcessSummary { pid: 3, name: "zsh".into() },
            ProcessSummary { pid: 1, name: "launchd".into() },
        ],
    }
}

pub struct Harness {
    pub dir: tempfile::TempDir,
    pub socket: PathBuf,
    pub backend: FakeBackend,
    pub clock: ManualClock,
    pub vault: Arc<FakeVault>,
    pub daemon: Arc<Daemon>,
    /// Prompt sounds the daemon played (shared across restarts).
    #[cfg(feature = "insecure-dev")]
    pub sound: passgate_daemon::RecordingPlayer,
    who: Arc<Mutex<Result<ProcessIdentity, IdentifyError>>>,
    player: Arc<dyn SoundPlayer>,
    approval_timeout: Duration,
}

impl Harness {
    pub async fn start() -> Self {
        Self::start_with(Some(Policy::default())).await
    }

    /// `policy: None` leaves no policy file (simulates deletion).
    pub async fn start_with(policy: Option<Policy>) -> Self {
        Self::start_with_timeout(policy, passgate_daemon::APPROVAL_TIMEOUT).await
    }

    /// Like [`Harness::start_with`], with approvals timing out after `d`.
    pub async fn start_with_timeout(policy: Option<Policy>, d: Duration) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let backend = FakeBackend::new(&dir.path().join("fake")).unwrap();
        let key = backend.enroll().unwrap();
        if let Some(p) = policy {
            PolicyStore::new(dir.path()).commit(&backend, &key, &p).unwrap();
        }
        drop(key);
        let who = Arc::new(Mutex::new(Ok(identity(100))));
        #[cfg(feature = "insecure-dev")]
        let sound = passgate_daemon::RecordingPlayer::default();
        #[cfg(feature = "insecure-dev")]
        let player: Arc<dyn SoundPlayer> = Arc::new(sound.clone());
        #[cfg(not(feature = "insecure-dev"))]
        let player: Arc<dyn SoundPlayer> = Arc::new(passgate_daemon::NoSound);
        let (socket, vault, clock, daemon) = Self::spawn_daemon(dir.path(), &backend, &who, &player, "pgated.sock", d);
        Self {
            dir,
            socket,
            backend,
            clock,
            vault,
            daemon,
            #[cfg(feature = "insecure-dev")]
            sound,
            who,
            player,
            approval_timeout: d,
        }
    }

    /// Starts a daemon process on `dir` (state survives, memory does not).
    fn spawn_daemon(
        dir: &Path,
        backend: &FakeBackend,
        who: &Arc<Mutex<Result<ProcessIdentity, IdentifyError>>>,
        player: &Arc<dyn SoundPlayer>,
        socket_name: &str,
        approval_timeout: Duration,
    ) -> (PathBuf, Arc<FakeVault>, ManualClock, Arc<Daemon>) {
        let w = Arc::clone(who);
        let key_cell = KeyCell::new();
        let vault = Arc::new(FakeVault::seeded(key_cell.clone()));
        let clock = ManualClock::default();
        let c = Components {
            approval: Arc::new(backend.clone()),
            keys: Arc::new(backend.clone()),
            peers: Arc::new(FakePeerIdentifier::scripted(move |_| w.lock().unwrap().clone())),
            vault: vault.clone(),
            key_cell,
            clock: Arc::new(clock.clone()),
            sound: Arc::clone(player),
        };
        let daemon = Arc::new(Daemon::new(c, dir, true).unwrap().with_approval_timeout(approval_timeout));
        let socket = dir.join(socket_name);
        let listener = UnixListener::bind(&socket).unwrap();
        tokio::spawn(Arc::clone(&daemon).serve(listener));
        (socket, vault, clock, daemon)
    }

    /// Simulates the daemon being killed and restarted by launchd: a new
    /// daemon on the same state directory and backend, nothing in memory.
    pub fn restart(&mut self) {
        let name = format!("pgated-{}.sock", self.dir.path().read_dir().unwrap().count());
        let (socket, vault, clock, daemon) =
            Self::spawn_daemon(self.dir.path(), &self.backend, &self.who, &self.player, &name, self.approval_timeout);
        (self.socket, self.vault, self.clock, self.daemon) = (socket, vault, clock, daemon);
    }

    pub fn state_dir(&self) -> &Path {
        self.dir.path()
    }

    /// Next requests come from process `pid`.
    pub fn as_pid(&self, pid: u32) {
        *self.who.lock().unwrap() = Ok(identity(pid));
    }

    pub fn identify_fails(&self) {
        *self.who.lock().unwrap() = Err(IdentifyError::ProcessGone);
    }

    pub fn user(&self, a: UserAction) {
        self.backend.script(a);
    }

    pub fn prompts(&self) -> usize {
        self.backend.prompts().len()
    }

    pub async fn advance(&self, d: Duration) {
        self.clock.advance(d);
        self.daemon.housekeeping().await;
    }

    /// Sends a request; returns the final response and the other messages.
    pub async fn call_full(&self, req: Request) -> (Response, Vec<DaemonMsg>) {
        let mut s = UnixStream::connect(&self.socket).await.unwrap();
        write_frame(&mut s, &ClientMsg::Request(req)).await.unwrap();
        let mut other = Vec::new();
        loop {
            match read_frame::<_, DaemonMsg>(&mut s).await.unwrap() {
                DaemonMsg::Response(r) => return (r, other),
                m => other.push(m),
            }
        }
    }

    pub async fn call(&self, req: Request) -> Response {
        self.call_full(req).await.0
    }
}

pub fn get(r: &str) -> Request {
    Request::Get { reference: passgate_domain::ItemRef::parse(r).unwrap() }
}

pub fn value(r: &Response) -> &str {
    match r {
        Response::Value(v) => v.expose(),
        other => panic!("expected a value, got {other:?}"),
    }
}

pub fn is_denied(r: &Response) -> bool {
    matches!(r, Response::Error { code: ErrorCode::Denied, .. })
}
