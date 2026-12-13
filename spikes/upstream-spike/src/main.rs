// SPDX-License-Identifier: GPL-3.0-or-later
//! INSECURE manual tool for the Proton adapter. Run only by a human, only
//! with a dedicated test account.
//!
//! `upstream-spike login [--e2e-dir DIR]` logs in with the web flow
//! (prints the URL), then lists vault names in the same run. The local key
//! is random and held in memory only (no Secure Enclave, no Touch ID); with
//! `--e2e-dir` the session is kept in DIR and the key is PRINTED so the
//! E2E contract test can reuse the session.
#![recursion_limit = "256"]

use std::io::{BufRead as _, Write as _};
use std::path::PathBuf;

use anyhow::{Context as _, bail};
use passgate_backend_api::{KeyCell, LocalKey, LoginUi, VaultError, VaultPort};
use passgate_proto::{PromptKind, SecretValue};
use passgate_proton::ProtonVault;

struct StdoutUi;

#[async_trait::async_trait]
impl LoginUi for StdoutUi {
    async fn open_url(&mut self, url: &str) -> Result<(), VaultError> {
        println!("Open this URL in your browser to log in:\n\n  {url}\n");
        Ok(())
    }
    async fn progress(&mut self, message: &str) -> Result<(), VaultError> {
        eprintln!("... {message}");
        Ok(())
    }
    async fn prompt(&mut self, _kind: PromptKind, message: &str) -> Result<SecretValue, VaultError> {
        eprint!("{message} (INPUT IS ECHOED): ");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line).map_err(|_| VaultError::Invalid("no input".into()))?;
        Ok(SecretValue::new(line.trim_end_matches(['\r', '\n']).to_owned()))
    }
}

fn warn_insecure() {
    eprintln!("==================================================================");
    eprintln!(" WARNING: INSECURE DEVELOPMENT TOOL. The local key is a random");
    eprintln!(" in-memory key without Touch ID or Secure Enclave protection.");
    eprintln!(" Use ONLY a dedicated Proton TEST account, never a real one.");
    eprintln!("==================================================================");
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let e2e_dir = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["login"] => None,
        ["login", "--e2e-dir", dir] => Some(PathBuf::from(dir)),
        _ => bail!("usage: upstream-spike login [--e2e-dir DIR]"),
    };
    warn_insecure();

    let base_dir =
        e2e_dir.clone().unwrap_or_else(|| std::env::temp_dir().join(format!("passgate-spike-{}", std::process::id())));
    let key = LocalKey::generate();
    let key_bytes = zeroize::Zeroizing::new(key.expose().to_vec());
    let cell = KeyCell::new();
    cell.set(key);
    let vault = ProtonVault::new(base_dir.clone(), cell);

    vault.login(&mut StdoutUi).await.context("login failed")?;
    eprintln!("logged in; session stored in {}", base_dir.display());
    for v in vault.list_vaults().await.context("listing vaults failed")? {
        println!("vault: {}", v.name);
    }

    if e2e_dir.is_some() {
        // The key is written to a 0600 file, never printed (no secrets on
        // the terminal or in scrollback).
        let key_file = base_dir.join("e2e.key");
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&key_file)
                .context("creating e2e.key")?;
            f.write_all(&key_bytes).context("writing e2e.key")?;
        }
        eprintln!("\nWARNING: the INSECURE key of this TEST session is in {} (mode 0600).", key_file.display());
        println!("PASSGATE_E2E_DIR={}", base_dir.display());
    } else {
        vault.logout().await.context("logout failed")?;
        let _ = std::fs::remove_dir(&base_dir);
        eprintln!("logged out and removed {}", base_dir.display());
    }
    Ok(())
}
