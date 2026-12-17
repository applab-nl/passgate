// SPDX-License-Identifier: GPL-3.0-or-later
use std::fs;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use passgate_backend_api::{ApprovalError, KeyError, KeyGuard, LocalKey, PromptCancel};
use passgate_domain::ApprovalPrompt;
use rand::RngCore;
use zeroize::Zeroizing;

use crate::FakeBackend;

const ENCLAVE_FILE: &str = "fake-enclave.key";
const WRAPPED_FILE: &str = "local.key.wrapped";
/// Stands in for the macOS keychain item holding the policy generation.
const GENERATION_FILE: &str = "fake-policy.generation";

impl FakeBackend {
    fn enclave_key(&self) -> Option<Zeroizing<Vec<u8>>> {
        fs::read(self.dir.join(ENCLAVE_FILE)).ok().filter(|k| k.len() == 32).map(Zeroizing::new)
    }

    pub(crate) fn wrapped_path(&self) -> std::path::PathBuf {
        self.dir.join(WRAPPED_FILE)
    }
}

impl KeyGuard for FakeBackend {
    fn is_enrolled(&self) -> bool {
        self.enclave_key().is_some() && self.wrapped_path().exists()
    }

    fn enroll(&self) -> Result<LocalKey, KeyError> {
        let mut enclave = Zeroizing::new(vec![0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut enclave);
        let local = LocalKey::generate();
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let cipher = Aes256Gcm::new_from_slice(&enclave).map_err(|e| KeyError::Backend(e.to_string()))?;
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), local.expose().as_slice())
            .map_err(|e| KeyError::Backend(e.to_string()))?;
        let mut blob = nonce.to_vec();
        blob.extend_from_slice(&ct);
        remove_if_exists(&self.dir.join(GENERATION_FILE))?;
        fs::write(self.dir.join(ENCLAVE_FILE), enclave.as_slice()).map_err(|e| KeyError::Backend(e.to_string()))?;
        fs::write(self.wrapped_path(), blob).map_err(|e| KeyError::Backend(e.to_string()))?;
        Ok(local)
    }

    fn unlock(&self, prompt: &ApprovalPrompt, cancel: &PromptCancel) -> Result<LocalKey, KeyError> {
        if !self.is_enrolled() {
            return Err(KeyError::NotEnrolled);
        }
        self.ask(prompt, cancel).map_err(|e| match e {
            ApprovalError::Timeout => KeyError::Timeout,
            ApprovalError::Cancelled => KeyError::Cancelled,
            other => KeyError::Backend(other.to_string()),
        })?;
        let enclave = self.enclave_key().ok_or(KeyError::NotEnrolled)?;
        let blob = fs::read(self.wrapped_path()).map_err(|_| KeyError::NotEnrolled)?;
        if blob.len() < 12 {
            return Err(KeyError::Corrupt);
        }
        let cipher = Aes256Gcm::new_from_slice(&enclave).map_err(|e| KeyError::Backend(e.to_string()))?;
        let pt =
            Zeroizing::new(cipher.decrypt(Nonce::from_slice(&blob[..12]), &blob[12..]).map_err(|_| KeyError::Corrupt)?);
        let bytes: [u8; 32] = pt.as_slice().try_into().map_err(|_| KeyError::Corrupt)?;
        Ok(LocalKey::from_bytes(bytes))
    }

    fn destroy(&self) -> Result<(), KeyError> {
        for f in [ENCLAVE_FILE, WRAPPED_FILE, GENERATION_FILE] {
            remove_if_exists(&self.dir.join(f))?;
        }
        Ok(())
    }

    fn policy_generation(&self) -> Result<Option<u64>, KeyError> {
        match fs::read_to_string(self.dir.join(GENERATION_FILE)) {
            Ok(s) => s.trim().parse().map(Some).map_err(|_| KeyError::Corrupt),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(KeyError::Backend(e.to_string())),
        }
    }

    fn set_policy_generation(&self, generation: u64) -> Result<(), KeyError> {
        fs::write(self.dir.join(GENERATION_FILE), generation.to_string()).map_err(|e| KeyError::Backend(e.to_string()))
    }
}

fn remove_if_exists(path: &std::path::Path) -> Result<(), KeyError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(KeyError::Backend(e.to_string())),
    }
}
