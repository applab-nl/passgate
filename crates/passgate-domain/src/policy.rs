// SPDX-License-Identifier: GPL-3.0-or-later
//! Daemon policy (INV-10). Stored only in the daemon's encrypted store;
//! changing it always requires a fresh approval.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::sound::SystemSound;

/// Maximum grant lifetime in seconds (D4).
pub const MAX_GRANT_TTL_SECS: u64 = 300;
/// Default grant lifetime in seconds (D4).
pub const DEFAULT_GRANT_TTL_SECS: u64 = 60;
/// Shortest non-zero prompt sound repeat interval in seconds.
pub const MIN_SOUND_REPEAT_SECS: u64 = 5;
/// Longest prompt sound repeat interval in seconds.
pub const MAX_SOUND_REPEAT_SECS: u64 = 55;

#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde skip_serializing_if passes a reference")]
fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// Validated policy. Construct with [`Policy::new`] or [`Policy::default`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawPolicy")]
pub struct Policy {
    grant_ttl_secs: u64,
    allow_run: bool,
    allow_writes: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prompt_sound: Option<SystemSound>,
    #[serde(default, skip_serializing_if = "is_zero")]
    prompt_sound_repeat_secs: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    grant_ttl_secs: u64,
    allow_run: bool,
    allow_writes: bool,
    #[serde(default)]
    prompt_sound: Option<SystemSound>,
    #[serde(default)]
    prompt_sound_repeat_secs: u64,
}

impl TryFrom<RawPolicy> for Policy {
    type Error = PolicyError;
    fn try_from(r: RawPolicy) -> Result<Self, Self::Error> {
        Self::new(r.grant_ttl_secs, r.allow_run, r.allow_writes)?
            .with_prompt_sound(r.prompt_sound)
            .with_prompt_sound_repeat(r.prompt_sound_repeat_secs)
    }
}

/// Invalid policy values.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    /// Grant lifetime above the maximum.
    #[error("grant-ttl must be between 0 and {MAX_GRANT_TTL_SECS} seconds")]
    TtlOutOfRange,
    /// Prompt sound repeat interval outside the allowed range.
    #[error("prompt-sound-repeat must be 0 or between {MIN_SOUND_REPEAT_SECS} and {MAX_SOUND_REPEAT_SECS} seconds")]
    RepeatOutOfRange,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            grant_ttl_secs: DEFAULT_GRANT_TTL_SECS,
            allow_run: true,
            allow_writes: true,
            prompt_sound: None,
            prompt_sound_repeat_secs: 0,
        }
    }
}

impl Policy {
    /// Creates a policy; rejects a grant lifetime above 300 seconds.
    pub fn new(grant_ttl_secs: u64, allow_run: bool, allow_writes: bool) -> Result<Self, PolicyError> {
        if grant_ttl_secs > MAX_GRANT_TTL_SECS {
            return Err(PolicyError::TtlOutOfRange);
        }
        Ok(Self { grant_ttl_secs, allow_run, allow_writes, prompt_sound: None, prompt_sound_repeat_secs: 0 })
    }

    /// Returns the policy with the grant lifetime set; rejects more than 300 seconds.
    pub fn with_grant_ttl(mut self, secs: u64) -> Result<Self, PolicyError> {
        if secs > MAX_GRANT_TTL_SECS {
            return Err(PolicyError::TtlOutOfRange);
        }
        self.grant_ttl_secs = secs;
        Ok(self)
    }

    /// Returns the policy with `run` and `inject` enabled or disabled.
    #[must_use]
    pub fn with_allow_run(mut self, allow: bool) -> Self {
        self.allow_run = allow;
        self
    }

    /// Returns the policy with writes enabled or disabled.
    #[must_use]
    pub fn with_allow_writes(mut self, allow: bool) -> Self {
        self.allow_writes = allow;
        self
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

    /// The sound played while an approval prompt is visible; `None` is silent.
    pub fn prompt_sound(&self) -> Option<SystemSound> {
        self.prompt_sound
    }

    /// Interval at which the prompt sound repeats; `None` plays it once.
    pub fn prompt_sound_repeat(&self) -> Option<Duration> {
        (self.prompt_sound_repeat_secs != 0).then(|| Duration::from_secs(self.prompt_sound_repeat_secs))
    }

    /// Returns the policy with the prompt sound set, or turned off with `None`.
    #[must_use]
    pub fn with_prompt_sound(mut self, sound: Option<SystemSound>) -> Self {
        self.prompt_sound = sound;
        self
    }

    /// Returns the policy with the repeat interval set; 0 plays once,
    /// otherwise 5 to 55 seconds.
    pub fn with_prompt_sound_repeat(mut self, secs: u64) -> Result<Self, PolicyError> {
        if secs != 0 && !(MIN_SOUND_REPEAT_SECS..=MAX_SOUND_REPEAT_SECS).contains(&secs) {
            return Err(PolicyError::RepeatOutOfRange);
        }
        self.prompt_sound_repeat_secs = secs;
        Ok(self)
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

    #[test]
    fn default_policy_serializes_as_before() {
        assert_eq!(
            serde_json::to_string(&Policy::default()).unwrap(),
            r#"{"grant_ttl_secs":60,"allow_run":true,"allow_writes":true}"#
        );
    }

    #[test]
    fn legacy_policy_deserializes_to_default() {
        let legacy = r#"{"grant_ttl_secs":60,"allow_run":true,"allow_writes":true}"#;
        assert_eq!(serde_json::from_str::<Policy>(legacy).unwrap(), Policy::default());
    }

    #[test]
    fn policy_with_sound_round_trips() {
        let p = Policy::default().with_prompt_sound(Some(SystemSound::Glass)).with_prompt_sound_repeat(15).unwrap();
        let s = serde_json::to_string(&p).unwrap();
        assert!(s.contains(r#""prompt_sound":"Glass""#) && s.contains(r#""prompt_sound_repeat_secs":15"#));
        assert_eq!(serde_json::from_str::<Policy>(&s).unwrap(), p);
        assert_eq!(p.prompt_sound_repeat(), Some(Duration::from_secs(15)));
        assert_eq!(Policy::default().prompt_sound_repeat(), None);
    }

    #[test]
    fn policy_repeat_bounds() {
        for ok in [0, 5, 30, 55] {
            assert!(Policy::default().with_prompt_sound_repeat(ok).is_ok());
        }
        for bad in [1, 4, 56, 600] {
            assert_eq!(Policy::default().with_prompt_sound_repeat(bad), Err(PolicyError::RepeatOutOfRange));
        }
    }

    #[test]
    fn policy_rejects_repeat_out_of_range_on_deserialize() {
        let j = r#"{"grant_ttl_secs":60,"allow_run":true,"allow_writes":true,"prompt_sound_repeat_secs":2}"#;
        assert!(serde_json::from_str::<Policy>(j).is_err());
    }

    #[test]
    fn policy_rejects_unknown_sound_name() {
        let j = r#"{"grant_ttl_secs":60,"allow_run":true,"allow_writes":true,"prompt_sound":"Siren"}"#;
        assert!(serde_json::from_str::<Policy>(j).is_err());
    }
}
