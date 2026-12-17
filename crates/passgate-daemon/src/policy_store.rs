// SPDX-License-Identifier: GPL-3.0-or-later
//! Policy persisted with an HMAC (INV-2, INV-10). The file lives in the
//! daemon's state directory; its content is never trusted until the MAC is
//! verified with a key derived from the local key. A missing, corrupt or
//! forged file results in the strictest policy (INV-11).
//!
//! The MAC also covers a generation number, and the generation last
//! committed is kept by the [`KeyGuard`] where only the genuine daemon can
//! write it. An older but authentic file that was put back is therefore
//! rejected as [`Loaded::RolledBack`] (ADR 0013).

use std::io;
use std::path::{Path, PathBuf};

use hmac::{Hmac, Mac};
use passgate_backend_api::{KeyGuard, LocalKey};
use passgate_domain::Policy;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::store::{INFO_POLICY, INFO_POLICY_V2, subkey, write_atomic};

/// File name.
pub const POLICY_FILE: &str = "policy.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    policy: Policy,
    /// Absent only in files written before generations existed; their MAC
    /// covers the policy alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generation: Option<u64>,
    mac: String,
}

/// Result of loading the policy with the key and the stored generation.
#[derive(Debug, PartialEq, Eq)]
pub enum Loaded {
    /// MAC valid and the generation is the one last committed.
    Valid(Policy),
    /// Authentic file from before generations existed, and no generation
    /// stored yet: adopted once by committing it (ADR 0013).
    Legacy(Policy),
    /// File absent.
    Missing,
    /// File present but corrupt or forged.
    Tampered,
    /// Authentic, but not the generation last committed: an older file was
    /// put back (INV-10).
    RolledBack,
}

/// The strictest policy: no grants, no run/inject, no writes.
pub fn strictest() -> Policy {
    Policy::new(0, false, false).expect("0 is in range")
}

/// Policy storage.
pub struct PolicyStore {
    path: PathBuf,
}

fn legacy_mac(key: &LocalKey, policy: &Policy) -> Hmac<Sha256> {
    let k = subkey(key, INFO_POLICY);
    let mut m = Hmac::<Sha256>::new_from_slice(k.as_slice()).expect("any key length");
    m.update(&serde_json::to_vec(policy).expect("policy serializes"));
    m
}

fn mac(key: &LocalKey, generation: u64, policy: &Policy) -> Hmac<Sha256> {
    let k = subkey(key, INFO_POLICY_V2);
    let mut m = Hmac::<Sha256>::new_from_slice(k.as_slice()).expect("any key length");
    m.update(&generation.to_be_bytes());
    m.update(&serde_json::to_vec(policy).expect("policy serializes"));
    m
}

impl PolicyStore {
    /// Store in `dir`.
    pub fn new(dir: &Path) -> Self {
        Self { path: dir.join(POLICY_FILE) }
    }

    /// Reads the policy without verifying it. Only used to decide whether to
    /// deny *before* prompting; never to allow anything.
    pub fn peek_unverified(&self) -> Option<Policy> {
        let bytes = std::fs::read(&self.path).ok()?;
        serde_json::from_slice::<PolicyFile>(&bytes).ok().map(|f| f.policy)
    }

    /// Loads and verifies the policy against `stored`, the generation the
    /// key guard holds.
    pub fn load(&self, key: &LocalKey, stored: Option<u64>) -> Loaded {
        let Ok(bytes) = std::fs::read(&self.path) else { return Loaded::Missing };
        let Ok(file) = serde_json::from_slice::<PolicyFile>(&bytes) else { return Loaded::Tampered };
        let Ok(tag) = hex::decode(&file.mac) else { return Loaded::Tampered };
        match file.generation {
            Some(g) if mac(key, g, &file.policy).verify_slice(&tag).is_ok() => {
                if stored == Some(g) {
                    Loaded::Valid(file.policy)
                } else {
                    Loaded::RolledBack
                }
            }
            None if legacy_mac(key, &file.policy).verify_slice(&tag).is_ok() => {
                if stored.is_none() {
                    Loaded::Legacy(file.policy)
                } else {
                    Loaded::RolledBack
                }
            }
            _ => Loaded::Tampered,
        }
    }

    /// Saves `policy` as the next generation and returns that generation.
    ///
    /// The generation is advanced in the key guard *before* the file is
    /// written: if the write fails or the daemon dies in between, the file
    /// on disk is stale and loads as [`Loaded::RolledBack`], which means the
    /// strictest policy (INV-11), never an older permissive one.
    pub fn commit(&self, keys: &dyn KeyGuard, key: &LocalKey, policy: &Policy) -> io::Result<u64> {
        let stored = keys.policy_generation().map_err(|e| io::Error::other(format!("read policy generation: {e}")))?;
        let next = stored
            .map_or(Some(1), |g| g.checked_add(1))
            .ok_or_else(|| io::Error::other("policy generation exhausted"))?;
        keys.set_policy_generation(next).map_err(|e| io::Error::other(format!("store policy generation: {e}")))?;
        let file = PolicyFile {
            policy: policy.clone(),
            generation: Some(next),
            mac: hex::encode(mac(key, next, policy).finalize().into_bytes()),
        };
        write_atomic(&self.path, &serde_json::to_vec_pretty(&file).expect("serializes"))?;
        Ok(next)
    }

    /// Deletes the file.
    pub fn wipe(&self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use passgate_backend_fake::FakeBackend;

    use super::*;

    fn setup() -> (tempfile::TempDir, PolicyStore, FakeBackend, LocalKey) {
        let d = tempfile::tempdir().unwrap();
        let s = PolicyStore::new(d.path());
        let b = FakeBackend::new(&d.path().join("fake")).unwrap();
        let k = b.enroll().unwrap();
        (d, s, b, k)
    }

    fn load(s: &PolicyStore, b: &FakeBackend, k: &LocalKey) -> Loaded {
        s.load(k, b.policy_generation().unwrap())
    }

    #[test]
    fn inv10_forged_policy_is_detected() {
        let (dir, s, b, k) = setup();
        assert_eq!(load(&s, &b, &k), Loaded::Missing);
        let policy = Policy::new(30, false, true).unwrap();
        s.commit(&b, &k, &policy).unwrap();
        assert_eq!(load(&s, &b, &k), Loaded::Valid(policy.clone()));
        assert_eq!(s.peek_unverified(), Some(policy));
        // Attacker edits the file to weaken the policy.
        let text = std::fs::read_to_string(dir.path().join(POLICY_FILE))
            .unwrap()
            .replace("\"grant_ttl_secs\": 30", "\"grant_ttl_secs\": 300");
        std::fs::write(dir.path().join(POLICY_FILE), text).unwrap();
        assert_eq!(load(&s, &b, &k), Loaded::Tampered);
        // Another key cannot verify either.
        s.commit(&b, &k, &strictest()).unwrap();
        assert_eq!(load(&s, &b, &LocalKey::generate()), Loaded::Tampered);
        std::fs::write(dir.path().join(POLICY_FILE), "garbage").unwrap();
        assert_eq!(load(&s, &b, &k), Loaded::Tampered);
        s.wipe();
        assert_eq!(load(&s, &b, &k), Loaded::Missing);
    }

    #[test]
    fn pre_sound_policy_file_still_verifies() {
        let (dir, s, b, k) = setup();
        s.commit(&b, &k, &Policy::default()).unwrap();
        let file: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.path().join(POLICY_FILE)).unwrap()).unwrap();
        // Byte-identical to what a build without the sound settings wrote.
        let before = serde_json::json!({"grant_ttl_secs": 60, "allow_run": true, "allow_writes": true});
        assert_eq!(file["policy"], before);
        assert!(file["policy"].get("prompt_sound").is_none());
        assert_eq!(load(&s, &b, &k), Loaded::Valid(Policy::default()));
    }

    #[test]
    fn inv10_rolled_back_policy_is_detected() {
        let (dir, s, b, k) = setup();
        let path = dir.path().join(POLICY_FILE);
        assert_eq!(s.commit(&b, &k, &Policy::default()).unwrap(), 1);
        let permissive = std::fs::read(&path).unwrap();
        let strict = Policy::new(0, false, false).unwrap();
        assert_eq!(s.commit(&b, &k, &strict).unwrap(), 2);
        assert_eq!(load(&s, &b, &k), Loaded::Valid(strict));
        // Attacker puts the older, authentic file back.
        std::fs::write(&path, &permissive).unwrap();
        assert_eq!(load(&s, &b, &k), Loaded::RolledBack);
        // Editing the generation in the old file breaks its MAC.
        let bumped = String::from_utf8(permissive).unwrap().replace("\"generation\": 1", "\"generation\": 2");
        std::fs::write(&path, bumped).unwrap();
        assert_eq!(load(&s, &b, &k), Loaded::Tampered);
    }

    #[test]
    fn inv10_stale_file_after_interrupted_commit_is_not_trusted() {
        let (_dir, s, b, k) = setup();
        s.commit(&b, &k, &Policy::default()).unwrap();
        // The generation moved on but the file was never written.
        b.set_policy_generation(2).unwrap();
        assert_eq!(load(&s, &b, &k), Loaded::RolledBack);
    }

    fn write_legacy(path: &Path, key: &LocalKey, policy: &Policy) {
        let file = PolicyFile {
            policy: policy.clone(),
            generation: None,
            mac: hex::encode(legacy_mac(key, policy).finalize().into_bytes()),
        };
        std::fs::write(path, serde_json::to_vec_pretty(&file).unwrap()).unwrap();
    }

    #[test]
    fn inv10_legacy_file_is_adopted_once() {
        let (dir, s, b, k) = setup();
        let path = dir.path().join(POLICY_FILE);
        let policy = Policy::new(30, true, false).unwrap();
        write_legacy(&path, &k, &policy);
        let legacy = std::fs::read(&path).unwrap();
        assert_eq!(load(&s, &b, &k), Loaded::Legacy(policy.clone()));
        s.commit(&b, &k, &policy).unwrap();
        assert_eq!(load(&s, &b, &k), Loaded::Valid(policy));
        // Once a generation exists, a legacy file is a rollback.
        std::fs::write(&path, legacy).unwrap();
        assert_eq!(load(&s, &b, &k), Loaded::RolledBack);
        // A forged legacy file is tampered, not legacy.
        write_legacy(&path, &LocalKey::generate(), &Policy::default());
        assert_eq!(s.load(&k, None), Loaded::Tampered);
    }
}
