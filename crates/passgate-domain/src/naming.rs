// SPDX-License-Identifier: GPL-3.0-or-later
//! Product names in one place so a rename is cheap (see HANDOVER section 2).
//! Packaging reads its own copy from `packaging/macos/config.env`.

use crate::operation::ItemKind;
use crate::refs::validate_segment;

/// Human readable project name.
pub const PROJECT_NAME: &str = "Passgate";
/// One-line description used in `--help` and the README.
pub const TAGLINE: &str =
    "A Touch ID gated command-line client for Proton Pass. Unofficial, not affiliated with Proton AG.";
/// Name of the thin CLI binary.
pub const CLI_BINARY: &str = "pgate";
/// Name of the daemon binary.
pub const DAEMON_BINARY: &str = "pgated";
/// App name handed to the upstream `pass` crate; it identifies us as
/// `external-pass-passgate`.
pub const UPSTREAM_APP_NAME: &str = "passgate";
/// Bundle identifier of `Passgate.app` (confirmed by the owner).
pub const BUNDLE_ID: &str = "nl.applab.passgate";
/// Code-signing identifier of the daemon. `pgated` is the app's main
/// executable, which carries the bundle's signature, so it is the bundle id
/// (ADR 0011).
pub const DAEMON_SIGNING_ID: &str = BUNDLE_ID;
/// Directory name below `~/Library/Application Support`.
pub const STATE_DIR_NAME: &str = "Passgate";
/// File name of the daemon socket inside the state directory.
pub const SOCKET_FILE_NAME: &str = "pgated.sock";
/// URL scheme of secret references.
pub const REF_SCHEME: &str = "pass://";

/// Most fields a new item may be created with in one request.
pub const MAX_NEW_ITEM_FIELDS: usize = 200;

/// Why `name` cannot be the name of a new field on an item of `kind`, or
/// `None` when it is usable. Field names must work as `pass://` reference
/// segments and must not shadow a built-in field of the kind.
pub fn new_field_problem(kind: ItemKind, name: &str) -> Option<&'static str> {
    if validate_segment(name).is_err() {
        return Some("not a valid reference field");
    }
    let builtin: &[&str] = match kind {
        ItemKind::Login => &["title", "note", "username", "password", "email", "url", "urls", "totp", "totp_uri"],
        ItemKind::Note | ItemKind::Custom => &["title", "note"],
    };
    builtin.iter().any(|b| b.eq_ignore_ascii_case(name)).then_some("reserved field name")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_field_names() {
        assert_eq!(new_field_problem(ItemKind::Custom, "API_KEY"), None);
        assert_eq!(new_field_problem(ItemKind::Login, "PASSWORD"), Some("reserved field name"));
        assert_eq!(new_field_problem(ItemKind::Custom, "PASSWORD"), None);
        assert_eq!(new_field_problem(ItemKind::Custom, "Note"), Some("reserved field name"));
        assert_eq!(new_field_problem(ItemKind::Custom, "a/b"), Some("not a valid reference field"));
    }
}
