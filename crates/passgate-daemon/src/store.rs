// SPDX-License-Identifier: GPL-3.0-or-later
//! File helpers: atomic 0600 writes in a 0700 directory, and subkeys
//! derived from the local key (HKDF-SHA256 with distinct info strings).

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use hkdf::Hkdf;
use passgate_backend_api::LocalKey;
use sha2::Sha256;
use zeroize::Zeroizing;

/// HKDF info for the MAC key of legacy policy files (no generation).
pub const INFO_POLICY: &[u8] = b"passgate v1 policy-mac";
/// HKDF info for the MAC key of policy files bound to a generation.
pub const INFO_POLICY_V2: &[u8] = b"passgate v2 policy-mac";
/// HKDF info for the audit MAC key.
pub const INFO_AUDIT: &[u8] = b"passgate v1 audit-mac";

/// Derives a 32-byte subkey.
pub fn subkey(key: &LocalKey, info: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(None, key.expose());
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, out.as_mut_slice()).expect("32 bytes is a valid HKDF length");
    out
}

/// Creates `dir` with mode 0700 (and fixes the mode if it exists).
pub fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

/// Writes `bytes` to `path` atomically: temp file 0600, fsync, rename.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}

/// Appends a line to `path` (created 0600) and fsyncs.
pub fn append_line(path: &Path, line: &str) -> std::io::Result<()> {
    let mut f = OpenOptions::new().append(true).create(true).mode(0o600).open(path)?;
    f.write_all(line.as_bytes())?;
    f.write_all(b"\n")?;
    f.sync_data()
}
