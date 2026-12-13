// SPDX-License-Identifier: GPL-3.0-or-later
//! Daemon policy (INV-10). Stored only in the daemon's encrypted store;
//! changing it always requires a fresh approval.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum grant lifetime in seconds (D4).
pub const MAX_GRANT_TTL_SECS: u64 = 300;
/// Default grant lifetime in seconds (D4).
pub const DEFAULT_GRANT_TTL_SECS: u64 = 60;

/// Validated policy. Construct with [`Policy::new`] or [`Policy::default`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawPolicy")]
pub struct Policy {
    grant_ttl_secs: u64,
    allow_run: bool,
    allow_writes: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    grant_ttl_secs: u64,
    allow_run: bool,
    allow_writes: bool,
}

impl TryFrom<RawPolicy> for Policy {
    type Error = PolicyError;
    fn try_from(r: RawPolicy) -> Result<Self, Self::Error> {
        Self::new(r.grant_ttl_secs, r.allow_run, r.allow_writes)
    }
}

/// Invalid policy values.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    /// Grant lifetime above the maximum.
    #[error("grant-ttl must be between 0 and {MAX_GRANT_TTL_SECS} seconds")]
    TtlOutOfRange,
}

impl Default for Policy {
    fn default() -> Self {
        Self { grant_ttl_secs: DEFAULT_GRANT_TTL_SECS, allow_run: true, allow_writes: true }
    }
}

impl Policy {
    /// Creates a policy; rejects a grant lifetime above 300 seconds.
    pub fn new(grant_ttl_secs: u64, allow_run: bool, allow_writes: bool) -> Result<Self, PolicyError> {
        if grant_ttl_secs > MAX_GRANT_TTL_SECS {
            return Err(PolicyError::TtlOutOfRange);
        }
        Ok(Self { grant_ttl_secs, allow_run, allow_writes })
    }

    /// Grant lifetime; zero disables grants.
    pub fn grant_ttl(&self) -> Duration {
        Duration::from_secs(self.grant_ttl_secs)
    }

    /// Whether `run` and `inject` are enabled.
    pub fn allow_run(&self) -> bool {
        self.allow_run
    }

    /// Whether create, edit and delete are enabled.
    pub fn allow_writes(&self) -> bool {
        self.allow_writes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ttl() {
        assert_eq!(Policy::new(301, true, true), Err(PolicyError::TtlOutOfRange));
        let p = Policy::new(300, false, false).unwrap();
        assert_eq!(p.grant_ttl(), Duration::from_secs(300));
        assert!(!p.allow_run() && !p.allow_writes());
        assert_eq!(Policy::default().grant_ttl(), Duration::from_secs(60));
    }
}
