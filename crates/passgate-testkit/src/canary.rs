// SPDX-License-Identifier: GPL-3.0-or-later
//! Canary secrets (INV-9): unique strings seeded into the fake vault. Tests
//! scan logs, stderr, audit files and argv for them.

/// Every canary value seeded by [`crate::FakeVault::seeded`].
pub const CANARIES: &[&str] = &[
    GITHUB_PASSWORD,
    GITHUB_TOTP,
    AWS_SECRET,
    NOTE_TEXT,
    CUSTOM_TOKEN,
];

/// `pass://Test/Github/password`.
pub const GITHUB_PASSWORD: &str = "canary-gh-pw-7f3a9c";
/// `pass://Test/Github/totp`.
pub const GITHUB_TOTP: &str = "otpauth://totp/canary-totp-51e2?secret=CANARYTOTPSEED";
/// `pass://Work/AWS/password`.
pub const AWS_SECRET: &str = "canary-aws-secret-b81d";
/// `pass://Test/Recovery codes/note`.
pub const NOTE_TEXT: &str = "canary-note-text-0c44";
/// `pass://Test/Github/api-token` (custom field).
pub const CUSTOM_TOKEN: &str = "canary-custom-token-e9a0";

/// Panics if `haystack` contains any canary. `what` names the source.
pub fn assert_no_canary(what: &str, haystack: &str) {
    for c in CANARIES {
        assert!(!haystack.contains(c), "INV-9 violated: canary secret found in {what}");
    }
}
