// SPDX-License-Identifier: GPL-3.0-or-later
//! Prompt-flood protection (section 6.5): a requester that cancels too many
//! prompts in a short time is auto-denied for a while, so an agent cannot
//! spam prompts until the user taps by reflex.

use std::collections::BTreeMap;
use std::time::Duration;

use crate::identity::RequesterKey;
use crate::time::Timestamp;

/// Tracks cancelled prompts per requester.
#[derive(Clone, Debug)]
pub struct CancellationLimiter {
    max_cancellations: usize,
    window: Duration,
    block_for: Duration,
    cancels: BTreeMap<RequesterKey, Vec<Timestamp>>,
    blocked_until: BTreeMap<RequesterKey, Timestamp>,
}

impl Default for CancellationLimiter {
    /// 3 cancellations within 60 s block the requester for 60 s.
    fn default() -> Self {
        Self::new(3, Duration::from_secs(60), Duration::from_secs(60))
    }
}

impl CancellationLimiter {
    /// `max_cancellations` within `window` block the requester for `block_for`.
    pub fn new(max_cancellations: usize, window: Duration, block_for: Duration) -> Self {
        Self { max_cancellations, window, block_for, cancels: BTreeMap::new(), blocked_until: BTreeMap::new() }
    }

    /// Records a cancelled or failed prompt. Returns true if the requester is
    /// now blocked.
    pub fn record_cancel(&mut self, who: &RequesterKey, now: Timestamp) -> bool {
        let window = self.window;
        let list = self.cancels.entry(who.clone()).or_default();
        list.retain(|t| now.since(*t) < window);
        list.push(now);
        if list.len() >= self.max_cancellations {
            list.clear();
            self.blocked_until.insert(who.clone(), now.plus(self.block_for));
            return true;
        }
        false
    }

    /// True while the requester is blocked.
    pub fn is_blocked(&mut self, who: &RequesterKey, now: Timestamp) -> bool {
        match self.blocked_until.get(who) {
            Some(until) if now < *until => true,
            Some(_) => {
                self.blocked_until.remove(who);
                false
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn key(pid: u32) -> RequesterKey {
        RequesterKey { pid, pid_version: 1, executable: PathBuf::from("/bin/sh") }
    }

    #[test]
    fn blocks_after_three_cancels_in_window() {
        let mut l = CancellationLimiter::default();
        let k = key(1);
        assert!(!l.record_cancel(&k, Timestamp(0)));
        assert!(!l.record_cancel(&k, Timestamp(10_000)));
        assert!(!l.is_blocked(&k, Timestamp(10_000)));
        assert!(l.record_cancel(&k, Timestamp(20_000)));
        assert!(l.is_blocked(&k, Timestamp(79_999)));
        assert!(!l.is_blocked(&key(2), Timestamp(30_000)), "other requesters unaffected");
        assert!(!l.is_blocked(&k, Timestamp(80_000)));
        assert!(!l.is_blocked(&k, Timestamp(80_001)));
    }

    #[test]
    fn old_cancels_fall_out_of_window() {
        let mut l = CancellationLimiter::default();
        let k = key(1);
        l.record_cancel(&k, Timestamp(0));
        l.record_cancel(&k, Timestamp(1_000));
        assert!(!l.record_cancel(&k, Timestamp(61_000)));
        assert!(!l.is_blocked(&k, Timestamp(61_000)));
    }
}
