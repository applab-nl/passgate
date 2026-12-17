// SPDX-License-Identifier: GPL-3.0-or-later
//! Cancelling a prompt that is on screen (INV-11).
//!
//! The daemon gives every blocking approval or unlock call a
//! [`PromptCancel`]. When the approval times out, the daemon cancels it and
//! the backend dismisses its dialog, so a prompt is never left on screen for
//! a request that was already denied.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

type Callback = Box<dyn FnOnce() + Send + 'static>;

#[derive(Default)]
struct State {
    cancelled: bool,
    callbacks: Vec<Callback>,
}

/// A one-way cancellation signal for one prompt, shared between the daemon
/// (which cancels) and the backend (which dismisses its dialog).
///
/// Cancelling never approves anything: a backend whose call was cancelled
/// must report a timeout, which the daemon treats as a denial (INV-11).
#[derive(Clone, Default)]
pub struct PromptCancel(Arc<Mutex<State>>);

impl PromptCancel {
    fn lock(&self) -> MutexGuard<'_, State> {
        // Poisoning would need a panic while the lock is held, which this
        // code never does (callbacks run after it is released). Recover the
        // inner state either way.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Cancels the prompt: runs every registered callback once. Calling it
    /// again has no effect. A cancelled prompt ends in denial (INV-11).
    pub fn cancel(&self) {
        let callbacks = {
            let mut st = self.lock();
            if st.cancelled {
                return;
            }
            st.cancelled = true;
            std::mem::take(&mut st.callbacks)
        };
        for f in callbacks {
            f();
        }
    }

    /// Whether [`PromptCancel::cancel`] was called. A backend checks this to
    /// report a cancelled call as a timeout (a denial), never as success.
    pub fn is_cancelled(&self) -> bool {
        self.lock().cancelled
    }

    /// Registers `f` to dismiss the prompt. `f` runs immediately (on this
    /// thread) if the prompt is already cancelled, otherwise exactly once on
    /// the thread that calls [`PromptCancel::cancel`]. Registering before
    /// the dialog is shown therefore closes the race where the cancel
    /// arrives before the dialog does.
    pub fn on_cancel(&self, f: impl FnOnce() + Send + 'static) {
        {
            let mut st = self.lock();
            if !st.cancelled {
                st.callbacks.push(Box::new(f));
                return;
            }
        }
        f();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::PromptCancel;

    #[test]
    fn on_cancel_runs_once_and_late_registration_runs_immediately() {
        let c = PromptCancel::default();
        let n = Arc::new(AtomicUsize::new(0));
        let n1 = Arc::clone(&n);
        c.on_cancel(move || {
            n1.fetch_add(1, Ordering::SeqCst);
        });
        assert!(!c.is_cancelled());
        assert_eq!(n.load(Ordering::SeqCst), 0, "not before cancel");
        c.clone().cancel();
        c.cancel();
        assert!(c.is_cancelled());
        assert_eq!(n.load(Ordering::SeqCst), 1, "once, however often cancelled");
        let n2 = Arc::clone(&n);
        c.on_cancel(move || {
            n2.fetch_add(1, Ordering::SeqCst);
        });
        assert_eq!(n.load(Ordering::SeqCst), 2, "late registration runs at once");
    }
}
