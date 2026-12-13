// SPDX-License-Identifier: GPL-3.0-or-later
//! Policy persisted with an HMAC (INV-2, INV-10). The file lives in the
//! daemon's state directory; its content is never trusted until the MAC is
//! verified with a key derived from the local key. A missing, corrupt or
//! forged file results in the strictest policy (INV-11).

use std::path::{Path, PathBuf};

use hmac::{Hmac, Mac};
use passgate_backend_api::LocalKey;
use passgate_domain::Policy;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::store::{INFO_POLICY, subkey, write_atomic};

/// File name.
pub const POLICY_FILE: &str = "policy.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    policy: Policy,
    mac: String,
}

/// Result of loading the policy with the key.
#[derive(Debug, PartialEq, Eq)]
pub enum Loaded {
    /// MAC valid.
    Valid(Policy),
    /// File absent.
    Missing,
    /// File present but corrupt or forged.
    Tampered,
}

/// The strictest policy: no grants, no run/inject, no writes.
pub fn strictest() -> Policy {
    Policy::new(0, false, false).expect("0 is in range")
}

/// Policy storage.
pub struct PolicyStore {
    path: PathBuf,
}

fn mac(key: &LocalKey, policy: &Policy) -> Hmac<Sha256> {
    let k = subkey(key, INFO_POLICY);
    let mut m = Hmac::<Sha256>::new_from_slice(k.as_slice()).expect("any key length");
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

    /// Loads and verifies the policy.
    pub fn load(&self, key: &LocalKey) -> Loaded {
        let Ok(bytes) = std::fs::read(&self.path) else { return Loaded::Missing };
        let Ok(file) = serde_json::from_slice::<PolicyFile>(&bytes) else { return Loaded::Tampered };
        let Ok(tag) = hex::decode(&file.mac) else { return Loaded::Tampered };
        if mac(key, &file.policy).verify_slice(&tag).is_ok() { Loaded::Valid(file.policy) } else { Loaded::Tampered }
    }

    /// Saves the policy with a fresh MAC.
    pub fn save(&self, key: &LocalKey, policy: &Policy) -> std::io::Result<()> {
        let file = PolicyFile { policy: policy.clone(), mac: hex::encode(mac(key, policy).finalize().into_bytes()) };
        write_atomic(&self.path, &serde_json::to_vec_pretty(&file).expect("serializes"))
    }

    /// Deletes the file.
    pub fn wipe(&self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inv10_forged_policy_is_detected() {
        let d = tempfile::tempdir().unwrap();
        let s = PolicyStore::new(d.path());
        let k = LocalKey::generate();
        assert_eq!(s.load(&k), Loaded::Missing);
        let p = Policy::new(30, false, true).unwrap();
        s.save(&k, &p).unwrap();
        assert_eq!(s.load(&k), Loaded::Valid(p.clone()));
        assert_eq!(s.peek_unverified(), Some(p));
        // Attacker edits the file to weaken the policy.
        let text = std::fs::read_to_string(d.path().join(POLICY_FILE))
            .unwrap()
            .replace("\"grant_ttl_secs\": 30", "\"grant_ttl_secs\": 300");
        std::fs::write(d.path().join(POLICY_FILE), text).unwrap();
        assert_eq!(s.load(&k), Loaded::Tampered);
        // Another key cannot verify either.
        s.save(&k, &strictest()).unwrap();
        assert_eq!(s.load(&LocalKey::generate()), Loaded::Tampered);
        std::fs::write(d.path().join(POLICY_FILE), "garbage").unwrap();
        assert_eq!(s.load(&k), Loaded::Tampered);
        s.wipe();
        assert_eq!(s.load(&k), Loaded::Missing);
    }
}
