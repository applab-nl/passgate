// SPDX-License-Identifier: GPL-3.0-or-later
//! Tests that run unsigned on a developer Mac. Checks that need a signed
//! build or a finger are `#[ignore]`d and described in
//! `docs/MANUAL_TESTS.md` ("macOS backend").

use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;

use passgate_backend_api::{
    ApprovalBackend, ApprovalError, DaemonVerifier, IdentifyError, KeyError, KeyGuard, PeerIdentifier, PeerInfo,
    PromptCancel, VerifyError,
};
use passgate_domain::identity::MAX_ANCESTORS;
use passgate_domain::{ApprovalPrompt, CodeSignature};

use crate::approval::map_la_error;
use crate::codesign::{NEVER, code_signature_for_pid};
use crate::keyguard::{WRAPPED_LEN, evaluation_error, map_key_error};
use crate::{
    MacBackend, MacConfig, MacDaemonVerifier, MacPeerIdentifier, WRAPPED_FILE, daemon_requirement, verify_own_signature,
};

const TEAM: &str = "ABCDE12345";

fn me() -> (i32, u32) {
    (i32::try_from(std::process::id()).unwrap(), crate::ffi::current_uid())
}

/// A backend that can never touch the real Passgate key: bogus team, test
/// tag, temporary state directory.
fn test_backend(dir: &Path) -> MacBackend {
    let mut config = MacConfig::new("TESTTEAM00", dir);
    config.key_tag = "nl.applab.passgate.test-key".into();
    config.generation_service = "nl.applab.passgate.test-generation".into();
    MacBackend::new(config)
}

fn prompt() -> ApprovalPrompt {
    ApprovalPrompt { title: "Passgate test".into(), body_lines: vec!["Requested by: cargo test".into()] }
}

#[test]
fn config_derives_names_from_bundle_id() {
    let c = MacConfig::new(TEAM, "/tmp/x");
    assert_eq!(c.access_group, "ABCDE12345.nl.applab.passgate");
    assert_eq!(c.key_tag, "nl.applab.passgate.se-key");
    assert_eq!(c.generation_service, "nl.applab.passgate.policy-generation");
    assert_eq!(c.team_id, TEAM);
    let b = MacBackend::new(c);
    assert_eq!(b.name(), "macos");
    assert!(b.is_production());
}

#[test]
fn inv8_requirement_string() {
    assert_eq!(
        daemon_requirement(TEAM).unwrap(),
        "anchor apple generic and certificate leaf[subject.OU] = \"ABCDE12345\" and identifier \
         \"nl.applab.passgate\""
    );
    assert_eq!(MacDaemonVerifier::new(TEAM).requirement(), daemon_requirement(TEAM).unwrap());
}

#[test]
fn inv8_malformed_team_id_cannot_inject_and_fails_closed() {
    for bad in ["", "abcde12345", "ABCDE1234", "ABCDE123456", "X\" or true", "ABCDE1234\""] {
        assert!(daemon_requirement(bad).is_err(), "{bad:?}");
        assert_eq!(MacDaemonVerifier::new(bad).requirement(), NEVER);
    }
    assert!(verify_own_signature("bad").is_err());
}

#[test]
fn inv8_unsigned_test_binary_is_not_the_daemon() {
    // The test binary is unsigned / ad-hoc linker-signed.
    assert!(verify_own_signature(TEAM).is_err());
}

#[test]
fn d10_identifies_parent_of_peer_over_real_socket() {
    let (a, _b) = UnixStream::pair().unwrap();
    let (pid, uid) = me();
    let id = MacPeerIdentifier::new().identify(&PeerInfo { fd: a.as_fd(), pid: Some(pid), uid }).expect("identify");
    assert_eq!(id.pid, std::os::unix::process::parent_id());
    assert_ne!(id.pid_version, 0);
    assert!(id.executable.is_absolute(), "{}", id.executable.display());
    assert!(id.ancestors.len() <= MAX_ANCESTORS);
    if let Some(last) = id.ancestors.last() {
        // The farthest end is kept, so the chain always ends at launchd.
        assert_eq!(last.pid, 1, "{:?}", id.ancestors);
    }
    assert!(id.ancestors.iter().filter(|a| a.pid == 1).count() <= 1);
    // Stable across calls (same requester key, so grants match).
    let again = MacPeerIdentifier::new().identify(&PeerInfo { fd: a.as_fd(), pid: None, uid }).unwrap();
    assert_eq!(again.requester_key(), id.requester_key());
}

#[test]
fn inv11_wrong_user_and_pid_mismatch_are_refused() {
    let (a, _b) = UnixStream::pair().unwrap();
    let (pid, uid) = me();
    let ident = MacPeerIdentifier::new();
    assert_eq!(
        ident.identify(&PeerInfo { fd: a.as_fd(), pid: Some(pid), uid: uid.wrapping_add(1) }),
        Err(IdentifyError::WrongUser)
    );
    assert!(matches!(
        ident.identify(&PeerInfo { fd: a.as_fd(), pid: Some(pid + 1), uid }),
        Err(IdentifyError::Other(_))
    ));
    let v = MacDaemonVerifier::new(TEAM);
    assert_eq!(
        v.verify(&PeerInfo { fd: a.as_fd(), pid: Some(pid), uid: uid.wrapping_add(1) }),
        Err(VerifyError::WrongUser)
    );
}

#[test]
fn inv11_not_a_socket_fails_closed() {
    let f = std::fs::File::open("/dev/null").unwrap();
    let (pid, uid) = me();
    assert!(MacPeerIdentifier::new().identify(&PeerInfo { fd: f.as_fd(), pid: Some(pid), uid }).is_err());
    assert!(matches!(
        MacDaemonVerifier::new(TEAM).verify(&PeerInfo { fd: f.as_fd(), pid: Some(pid), uid }),
        Err(VerifyError::Other(_))
    ));
}

#[test]
fn inv8_verifier_rejects_unsigned_peer() {
    let (a, _b) = UnixStream::pair().unwrap();
    let (pid, uid) = me();
    let r = MacDaemonVerifier::new(TEAM).verify(&PeerInfo { fd: a.as_fd(), pid: Some(pid), uid });
    assert!(matches!(r, Err(VerifyError::NotGenuine(_))), "{r:?}");
}

#[test]
fn inv6_apple_platform_binary_is_signed_by_apple() {
    let mut child = Command::new("/bin/sleep").arg("5").spawn().unwrap();
    let sig = code_signature_for_pid(i32::try_from(child.id()).unwrap());
    let _ = child.kill();
    let _ = child.wait();
    match sig {
        Ok(CodeSignature::Apple { signing_id }) => {
            assert!(signing_id.starts_with("com.apple."), "{signing_id}");
        }
        other => panic!("unexpected signature {other:?}"),
    }
}

#[test]
fn inv6_adhoc_test_binary_counts_as_unsigned() {
    let (pid, _) = me();
    assert_eq!(code_signature_for_pid(pid), Ok(CodeSignature::Unsigned));
}

#[test]
fn inv11_missing_process_has_no_signature() {
    let mut child = Command::new("/usr/bin/true").spawn().unwrap();
    let pid = i32::try_from(child.id()).unwrap();
    child.wait().unwrap();
    assert!(code_signature_for_pid(pid).is_err());
}

#[test]
fn inv3_enroll_without_entitlement_fails_gracefully() {
    let dir = tempfile::tempdir().unwrap();
    let b = test_backend(dir.path());
    match b.enroll() {
        Err(KeyError::Backend(msg)) => assert!(!msg.is_empty()),
        Err(other) => panic!("unexpected error {other:?}"),
        Ok(_) => {
            // Only possible for a signed, entitled test build: clean up.
            b.destroy().unwrap();
            panic!("enroll unexpectedly succeeded on a test build");
        }
    }
    assert!(!b.is_enrolled());
    assert!(!dir.path().join(WRAPPED_FILE).exists());
}

#[test]
fn inv2_unlock_without_enrolment_or_with_corrupt_blob() {
    let dir = tempfile::tempdir().unwrap();
    let b = test_backend(dir.path());
    assert!(!b.is_enrolled());
    assert_eq!(b.unlock(&prompt(), &PromptCancel::default()).err(), Some(KeyError::NotEnrolled));
    std::fs::write(dir.path().join(WRAPPED_FILE), b"garbage").unwrap();
    assert!(b.is_enrolled());
    assert_eq!(b.unlock(&prompt(), &PromptCancel::default()).err(), Some(KeyError::Corrupt));
    let mut blob = vec![0u8; WRAPPED_LEN];
    blob[0] = 0x05;
    std::fs::write(dir.path().join(WRAPPED_FILE), &blob).unwrap();
    assert_eq!(b.unlock(&prompt(), &PromptCancel::default()).err(), Some(KeyError::Corrupt));
}

#[test]
fn inv2_wrapped_file_write_is_atomic_and_private() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    crate::fsutil::write_atomic(&state, WRAPPED_FILE, b"first").unwrap();
    crate::fsutil::write_atomic(&state, WRAPPED_FILE, b"second").unwrap();
    let path = state.join(WRAPPED_FILE);
    assert_eq!(std::fs::read(&path).unwrap(), b"second");
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(&state).unwrap().permissions().mode() & 0o777, 0o700);
    let names: Vec<_> = std::fs::read_dir(&state).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(names, vec![std::ffi::OsString::from(WRAPPED_FILE)], "no temp files left");
}

#[test]
fn inv2_destroy_without_key_removes_file_or_reports_backend() {
    let dir = tempfile::tempdir().unwrap();
    let b = test_backend(dir.path());
    std::fs::write(dir.path().join(WRAPPED_FILE), b"x").unwrap();
    // Unsigned: keychain deletion may report a missing entitlement, but the
    // file is removed either way.
    match b.destroy() {
        Ok(()) | Err(KeyError::Backend(_)) => {}
        Err(other) => panic!("unexpected {other:?}"),
    }
    assert!(!b.is_enrolled());
}

#[test]
fn inv11_error_mapping() {
    let la = "com.apple.LocalAuthentication";
    let os = "NSOSStatusErrorDomain";
    for code in [-1, -2, -3, -4, -9] {
        assert_eq!(map_key_error(la, code, true), KeyError::Cancelled);
        assert_eq!(map_la_error(la, code), ApprovalError::Cancelled);
    }
    assert!(matches!(map_la_error(la, -8), ApprovalError::Unavailable(_)));
    assert!(matches!(map_la_error(la, -7), ApprovalError::Unavailable(_)));
    assert!(matches!(map_la_error(os, -1), ApprovalError::Backend(_)));
    assert_eq!(map_key_error(os, -128, true), KeyError::Cancelled);
    assert_eq!(map_key_error(os, -25_300, true), KeyError::Invalidated);
    assert_eq!(map_key_error(os, -25_300, false), KeyError::NotEnrolled);
    assert_eq!(map_key_error(os, -25_293, true), KeyError::Invalidated);
    assert_eq!(map_key_error(os, -50, true), KeyError::Corrupt);
    assert!(matches!(map_key_error(os, -34_018, true), KeyError::Backend(_)));
    assert_eq!(map_key_error("CryptoTokenKit", -4, true), KeyError::Cancelled);
    assert_eq!(map_key_error("CryptoTokenKit", -3, true), KeyError::Corrupt);
    assert!(matches!(map_key_error("Other", 1, true), KeyError::Backend(_)));
}

/// INV-11: every failed key access-control evaluation is a denial; a user
/// cancel or failed match reads as "not approved", anything else
/// (unavailable biometry, operation not allowed) as a backend error.
#[test]
fn inv11_access_control_evaluation_errors() {
    let la = "com.apple.LocalAuthentication";
    for code in [-1, -2, -3, -4, -9] {
        assert_eq!(evaluation_error(Some((la, code))), KeyError::Cancelled);
    }
    for code in [-5, -6, -7, -8, -10, -1004, -1009] {
        assert!(matches!(evaluation_error(Some((la, code))), KeyError::Backend(_)), "LAError {code}");
    }
    assert_eq!(evaluation_error(Some(("NSOSStatusErrorDomain", -25_293))), KeyError::Invalidated);
    assert!(matches!(evaluation_error(None), KeyError::Backend(_)));
}

// ---- Manual checks (need a signed build with entitlements and a finger).
// Run with `cargo test -p passgate-backend-macos -- --ignored` from a build
// signed as described in docs/MANUAL_TESTS.md ("macOS backend").

/// INV-6: the Touch ID dialog shows the daemon's text. Expected: dialog
/// with "Passgate test / Requested by: cargo test"; touch the sensor.
#[test]
#[ignore = "needs a finger"]
fn manual_confirm_shows_prompt_and_approves() {
    let dir = tempfile::tempdir().unwrap();
    test_backend(dir.path()).confirm(&prompt(), &PromptCancel::default()).expect("approve with your finger");
}

/// INV-1: press Cancel in the dialog. Expected: Cancelled.
#[test]
#[ignore = "needs a human to press Cancel"]
fn manual_confirm_cancel_denies() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(test_backend(dir.path()).confirm(&prompt(), &PromptCancel::default()), Err(ApprovalError::Cancelled));
}

/// INV-11: a cancelled prompt is dismissed and denied. Do not touch the
/// dialog. Expected: it closes by itself after about 3 s and the test passes.
#[test]
#[ignore = "needs a human to watch the dialog"]
fn manual_confirm_cancel_dismisses_dialog() {
    let dir = tempfile::tempdir().unwrap();
    let cancel = PromptCancel::default();
    let c = cancel.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(3));
        c.cancel();
    });
    let start = std::time::Instant::now();
    let result = test_backend(dir.path()).confirm(&prompt(), &cancel);
    assert_eq!(result, Err(ApprovalError::Timeout));
    assert!(start.elapsed() < std::time::Duration::from_secs(10), "dialog was not dismissed: {:?}", start.elapsed());
}

/// INV-2/INV-5: enrol, unlock twice (two dialogs), cancel a third time.
#[test]
#[ignore = "needs a signed, entitled build and a finger"]
fn manual_enroll_unlock_cancel_destroy() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = MacConfig::new(std::env::var("PASSGATE_TEAM_ID").expect("PASSGATE_TEAM_ID"), dir.path());
    config.key_tag = "nl.applab.passgate.test-key".into();
    let b = MacBackend::new(config);
    let k = b.enroll().expect("enroll");
    assert!(b.unlock(&prompt(), &PromptCancel::default()).expect("approve (1)").ct_eq(&k));
    assert!(b.unlock(&prompt(), &PromptCancel::default()).expect("approve (2), a second dialog must appear").ct_eq(&k));
    assert_eq!(b.unlock(&prompt(), &PromptCancel::default()).err(), Some(KeyError::Cancelled), "press Cancel");
    b.destroy().expect("destroy");
    assert_eq!(b.unlock(&prompt(), &PromptCancel::default()).err(), Some(KeyError::NotEnrolled));
}

/// INV-10: the policy generation is stored as exactly 8 big-endian bytes.
#[test]
fn inv10_generation_decoding_is_strict() {
    assert_eq!(crate::generation::decode(&7u64.to_be_bytes()), Ok(7));
    assert_eq!(crate::generation::decode(&[0; 7]), Err(KeyError::Corrupt));
    assert_eq!(crate::generation::decode(&[0; 9]), Err(KeyError::Corrupt));
}

/// INV-3/INV-10: without the access-group entitlement the generation can
/// be neither read nor written, and the failure is an error (fail closed).
#[test]
fn inv10_generation_without_entitlement_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let b = test_backend(dir.path());
    assert!(matches!(b.policy_generation(), Err(KeyError::Backend(_))));
    assert!(matches!(b.set_policy_generation(1), Err(KeyError::Backend(_))));
}

/// INV-10: the keychain-backed generation passes the conformance check
/// (no finger needed, but the entitlement is).
#[test]
#[ignore = "needs a signed, entitled build"]
fn manual_policy_generation_in_keychain() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = MacConfig::new(std::env::var("PASSGATE_TEAM_ID").expect("PASSGATE_TEAM_ID"), dir.path());
    config.key_tag = "nl.applab.passgate.test-key".into();
    config.generation_service = "nl.applab.passgate.test-generation".into();
    let b = MacBackend::new(config);
    b.destroy().expect("clean slate");
    assert_eq!(b.policy_generation(), Ok(None));
    b.set_policy_generation(1).expect("add");
    b.set_policy_generation(2).expect("update");
    assert_eq!(b.policy_generation(), Ok(Some(2)));
    b.destroy().expect("destroy");
    assert_eq!(b.policy_generation(), Ok(None));
}

#[test]
fn dialog_text_lowercases_only_an_ordinary_leading_word() {
    use crate::lowercase_leading_word as f;
    assert_eq!(f("Log in to Proton Pass\nRequested by: /bin/zsh"), "log in to Proton Pass\nRequested by: /bin/zsh");
    assert_eq!(f("Read 2 items"), "read 2 items");
    assert_eq!(f("AWS keys"), "AWS keys");
    assert_eq!(f("already lower"), "already lower");
    assert_eq!(f("X"), "X");
    assert_eq!(f(""), "");
    assert_eq!(f("Écrire"), "Écrire", "non-ASCII first letters are left alone");
}
