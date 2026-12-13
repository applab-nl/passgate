// SPDX-License-Identifier: GPL-3.0-or-later
use std::path::PathBuf;
use std::sync::Arc;

use passgate_backend_api::{DaemonVerifier, IdentifyError, PeerIdentifier, PeerInfo, VerifyError};
use passgate_domain::identity::{MAX_ANCESTOR_WALK, keep_chain_ends};
use passgate_domain::{CodeSignature, ProcessIdentity, ProcessSummary};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

type IdentifyFn = dyn Fn(&PeerInfo<'_>) -> Result<ProcessIdentity, IdentifyError> + Send + Sync;

/// Identifies requesters from the process table (pid from the kernel, then
/// parent, start time as pid version). No code-signing checks: every
/// requester is reported as unsigned. Or uses a scripted function in tests.
#[derive(Clone)]
pub struct FakePeerIdentifier {
    scripted: Option<Arc<IdentifyFn>>,
}

impl FakePeerIdentifier {
    /// Uses the real process table.
    pub fn system() -> Self {
        Self { scripted: None }
    }

    /// Uses `f` instead (in-process tests).
    pub fn scripted(
        f: impl Fn(&PeerInfo<'_>) -> Result<ProcessIdentity, IdentifyError> + Send + Sync + 'static,
    ) -> Self {
        Self { scripted: Some(Arc::new(f)) }
    }
}

impl PeerIdentifier for FakePeerIdentifier {
    fn identify(&self, peer: &PeerInfo<'_>) -> Result<ProcessIdentity, IdentifyError> {
        if peer.uid != rustix::process::getuid().as_raw() {
            return Err(IdentifyError::WrongUser);
        }
        if let Some(f) = &self.scripted {
            return f(peer);
        }
        let client_pid = peer.pid.and_then(|p| u32::try_from(p).ok()).ok_or(IdentifyError::ProcessGone)?;
        let mut sys = System::new();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
        );
        let client = sys.process(Pid::from_u32(client_pid)).ok_or(IdentifyError::ProcessGone)?;
        let parent_pid = client.parent().ok_or(IdentifyError::ProcessGone)?;
        let parent = sys.process(parent_pid).ok_or(IdentifyError::ProcessGone)?;
        let executable: PathBuf =
            parent.exe().map(PathBuf::from).ok_or_else(|| IdentifyError::Other("no executable path".into()))?;
        let mut ancestors = Vec::new();
        let mut cur = parent.parent();
        while let Some(p) = cur {
            if ancestors.len() >= MAX_ANCESTOR_WALK {
                break;
            }
            let Some(proc_) = sys.process(p) else { break };
            ancestors.push(ProcessSummary { pid: p.as_u32(), name: proc_.name().to_string_lossy().into_owned() });
            cur = proc_.parent();
        }
        Ok(ProcessIdentity {
            pid: parent_pid.as_u32(),
            pid_version: parent.start_time(),
            executable,
            code_signature: CodeSignature::Unsigned,
            ancestors: keep_chain_ends(ancestors),
        })
    }
}

/// Environment variable that makes [`FakeDaemonVerifier`] fail, to test the
/// refusal path of `pgate` (it can only make verification stricter).
pub const FAKE_VERIFY_ENV: &str = "PASSGATE_FAKE_DAEMON_VERIFY";

/// Accepts any daemon of the same user, unless [`FAKE_VERIFY_ENV`] is `fail`.
#[derive(Clone, Copy, Default)]
pub struct FakeDaemonVerifier;

impl DaemonVerifier for FakeDaemonVerifier {
    fn verify(&self, peer: &PeerInfo<'_>) -> Result<(), VerifyError> {
        if peer.uid != rustix::process::getuid().as_raw() {
            return Err(VerifyError::WrongUser);
        }
        if std::env::var(FAKE_VERIFY_ENV).as_deref() == Ok("fail") {
            return Err(VerifyError::NotGenuine("fake verifier told to fail".into()));
        }
        Ok(())
    }
}
