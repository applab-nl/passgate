// SPDX-License-Identifier: GPL-3.0-or-later
//! **Insecure** fake backend (D7).
//!
//! The "enclave key" is a plain file and approvals are scripted, so this
//! backend protects nothing. It exists to run the daemon and the
//! conformance suite without hardware. The daemon only links it with the
//! `insecure-dev` feature and warns loudly on every start and request.
//!
//! Scripting: queued [`UserAction`]s are consumed first; when the queue is
//! empty the file `<state>/fake-approval` (`approve`, `cancel` or `ignore`)
//! decides; with neither the fake user cancels (fail closed). Every prompt
//! is appended to `<state>/fake-prompts.log`.

mod keyguard;
mod peer;

use std::collections::VecDeque;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub use passgate_backend_api::conformance::UserAction;
use passgate_backend_api::{ApprovalBackend, ApprovalError, PromptCancel};
use passgate_domain::ApprovalPrompt;
pub use peer::{FakeDaemonVerifier, FakePeerIdentifier};

/// Control file deciding the fake user's answer when the queue is empty.
pub const APPROVAL_CONTROL_FILE: &str = "fake-approval";
/// Log of every prompt shown.
pub const PROMPT_LOG_FILE: &str = "fake-prompts.log";

/// The fake approval backend and key guard.
#[derive(Clone)]
pub struct FakeBackend {
    dir: PathBuf,
    queue: Arc<Mutex<VecDeque<UserAction>>>,
    prompts: Arc<Mutex<Vec<String>>>,
    delay: Arc<Mutex<Duration>>,
    cancellations: Arc<AtomicUsize>,
}

impl FakeBackend {
    /// A fake installation keeping its files in `dir` (created 0700).
    pub fn new(dir: &Path) -> std::io::Result<Self> {
        fs::create_dir_all(dir)?;
        Ok(Self {
            dir: dir.to_owned(),
            queue: Arc::default(),
            prompts: Arc::default(),
            delay: Arc::default(),
            cancellations: Arc::default(),
        })
    }

    /// Queues the fake user's answer to a coming prompt.
    pub fn script(&self, action: UserAction) {
        self.queue.lock().expect("queue").push_back(action);
    }

    /// Makes the fake user take `d` to answer each prompt.
    pub fn set_delay(&self, d: Duration) {
        *self.delay.lock().expect("delay") = d;
    }

    /// Prompts dismissed so far because they were cancelled.
    pub fn cancellations(&self) -> usize {
        self.cancellations.load(Ordering::SeqCst)
    }

    /// Prompts shown so far.
    pub fn prompts(&self) -> Vec<String> {
        self.prompts.lock().expect("prompts").clone()
    }

    fn next_action(&self) -> UserAction {
        if let Some(a) = self.queue.lock().expect("queue").pop_front() {
            return a;
        }
        match fs::read_to_string(self.dir.join(APPROVAL_CONTROL_FILE)).as_deref().map(str::trim) {
            Ok("approve") => UserAction::Approve,
            Ok("ignore") => UserAction::Ignore,
            _ => UserAction::Cancel,
        }
    }

    fn ask(&self, prompt: &ApprovalPrompt, cancel: &PromptCancel) -> Result<(), ApprovalError> {
        let text = prompt.render();
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(self.dir.join(PROMPT_LOG_FILE)) {
            let _ = writeln!(f, "{text}\n---");
        }
        self.prompts.lock().expect("prompts").push(text);
        let deadline = Instant::now() + *self.delay.lock().expect("delay");
        // The fake user "looks at" the dialog in short slices so that a
        // cancel dismisses it promptly, like the real one.
        loop {
            if cancel.is_cancelled() {
                // The scripted answer belonged to this dialog; it must not
                // carry over to the next prompt.
                let _ = self.next_action();
                self.cancellations.fetch_add(1, Ordering::SeqCst);
                return Err(ApprovalError::Timeout);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            std::thread::sleep(left.min(Duration::from_millis(10)));
        }
        match self.next_action() {
            UserAction::Approve => Ok(()),
            UserAction::Cancel => Err(ApprovalError::Cancelled),
            UserAction::Ignore => Err(ApprovalError::Timeout),
        }
    }
}

impl ApprovalBackend for FakeBackend {
    fn confirm(&self, prompt: &ApprovalPrompt, cancel: &PromptCancel) -> Result<(), ApprovalError> {
        self.ask(prompt, cancel)
    }

    fn name(&self) -> &'static str {
        "fake (INSECURE)"
    }

    fn is_production(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests;
