// SPDX-License-Identifier: GPL-3.0-or-later
//! Conformance suite every backend must pass (section 7.3, D6).
//!
//! A backend crate implements [`Harness`] and calls [`run_all`] (or the
//! individual checks) from its tests. Checks that need a human (a real
//! finger) are listed in `docs/MANUAL_TESTS.md`; a hardware backend's
//! harness may script the user only where the platform allows it.

use std::time::Duration;

use passgate_domain::ApprovalPrompt;

use crate::approval::{ApprovalBackend, ApprovalError};
use crate::cancel::PromptCancel;
use crate::key::{KeyError, KeyGuard};

/// What the simulated user does at the next prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserAction {
    /// Confirms with biometry.
    Approve,
    /// Presses cancel.
    Cancel,
    /// Does nothing until the backend times out.
    Ignore,
}

/// Test harness for one backend.
pub trait Harness {
    /// Backend under test.
    type Backend: ApprovalBackend + KeyGuard;
    /// A fresh, independent installation (own hardware key, own state).
    fn fresh(&self) -> Self::Backend;
    /// Scripts the user's reaction to the next prompt.
    fn script(&self, backend: &Self::Backend, action: UserAction);
    /// Makes the user take `d` before reacting to each prompt.
    fn delay_user(&self, backend: &Self::Backend, d: Duration);
    /// Copies the wrapped key of `from` over the wrapped key of `to`.
    fn transplant_wrapped_key(&self, from: &Self::Backend, to: &Self::Backend);
    /// Prompts shown so far, rendered.
    fn shown_prompts(&self, backend: &Self::Backend) -> Vec<String>;
}

fn none() -> PromptCancel {
    PromptCancel::default()
}

fn prompt() -> ApprovalPrompt {
    ApprovalPrompt { title: "Conformance check".into(), body_lines: vec!["Requested by: test".into()] }
}

/// INV-1: cancelling an approval denies.
pub fn denies_when_user_cancels<H: Harness>(h: &H) {
    let b = h.fresh();
    h.script(&b, UserAction::Cancel);
    assert_eq!(b.confirm(&prompt(), &none()), Err(ApprovalError::Cancelled));
}

/// INV-11: no answer denies.
pub fn denies_on_timeout<H: Harness>(h: &H) {
    let b = h.fresh();
    h.script(&b, UserAction::Ignore);
    assert_eq!(b.confirm(&prompt(), &none()), Err(ApprovalError::Timeout));
}

/// INV-11: cancelling a prompt that is on screen ends it with a denial,
/// even if the user would have approved later.
pub fn cancel_ends_prompt_with_denial<H: Harness>(h: &H) {
    let b = h.fresh();
    h.script(&b, UserAction::Approve);
    h.delay_user(&b, Duration::from_secs(5));
    let cancel = PromptCancel::default();
    let canceller = cancel.clone();
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        canceller.cancel();
    });
    let started = std::time::Instant::now();
    assert_eq!(b.confirm(&prompt(), &cancel), Err(ApprovalError::Timeout));
    assert!(started.elapsed() < Duration::from_secs(2), "the prompt ends promptly once cancelled");
    t.join().expect("canceller");
}

/// INV-11: cancelling an unlock prompt that is on screen never yields the
/// key; it ends promptly with a timeout, even if the user would approve later.
pub fn cancel_ends_unlock_with_denial<H: Harness>(h: &H) {
    let b = h.fresh();
    b.enroll().expect("enroll");
    h.script(&b, UserAction::Approve);
    h.delay_user(&b, Duration::from_secs(5));
    let cancel = PromptCancel::default();
    let canceller = cancel.clone();
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        canceller.cancel();
    });
    let started = std::time::Instant::now();
    assert_eq!(b.unlock(&prompt(), &cancel).err(), Some(KeyError::Timeout));
    assert!(started.elapsed() < Duration::from_secs(2), "the unlock ends promptly once cancelled");
    t.join().expect("canceller");
}

/// INV-6: the prompt is shown verbatim.
pub fn shows_prompt_verbatim<H: Harness>(h: &H) {
    let b = h.fresh();
    h.script(&b, UserAction::Approve);
    b.confirm(&prompt(), &none()).expect("approved");
    assert_eq!(h.shown_prompts(&b), vec![prompt().render()]);
}

/// INV-2: the key cannot be obtained without approval, and is the
/// enrolled key after approval.
pub fn key_unusable_without_approval<H: Harness>(h: &H) {
    let b = h.fresh();
    assert!(!b.is_enrolled());
    assert_eq!(b.unlock(&prompt(), &none()).err(), Some(KeyError::NotEnrolled));
    let k = b.enroll().expect("enroll");
    assert!(b.is_enrolled());
    h.script(&b, UserAction::Cancel);
    assert_eq!(b.unlock(&prompt(), &none()).err(), Some(KeyError::Cancelled));
    h.script(&b, UserAction::Ignore);
    assert_eq!(b.unlock(&prompt(), &none()).err(), Some(KeyError::Timeout));
    h.script(&b, UserAction::Approve);
    assert!(b.unlock(&prompt(), &none()).expect("unlock").ct_eq(&k));
}

/// INV-5: every unlock needs its own approval (no reuse window).
pub fn every_unlock_needs_fresh_approval<H: Harness>(h: &H) {
    let b = h.fresh();
    b.enroll().expect("enroll");
    h.script(&b, UserAction::Approve);
    b.unlock(&prompt(), &none()).expect("first");
    h.script(&b, UserAction::Cancel);
    assert_eq!(b.unlock(&prompt(), &none()).err(), Some(KeyError::Cancelled));
}

/// INV-3: a wrapped key from another installation cannot be unwrapped.
pub fn foreign_wrapped_key_is_rejected<H: Harness>(h: &H) {
    let a = h.fresh();
    let b = h.fresh();
    a.enroll().expect("enroll a");
    b.enroll().expect("enroll b");
    h.transplant_wrapped_key(&a, &b);
    h.script(&b, UserAction::Approve);
    assert!(matches!(b.unlock(&prompt(), &none()).err(), Some(KeyError::Corrupt | KeyError::Backend(_))));
}

/// Destroy removes the key; re-enrolment produces a different key.
pub fn destroy_and_reenroll<H: Harness>(h: &H) {
    let b = h.fresh();
    let k1 = b.enroll().expect("enroll");
    b.destroy().expect("destroy");
    assert!(!b.is_enrolled());
    assert_eq!(b.unlock(&prompt(), &none()).err(), Some(KeyError::NotEnrolled));
    let k2 = b.enroll().expect("re-enroll");
    assert!(!k1.ct_eq(&k2));
}

/// INV-10: the policy generation starts empty, keeps what was stored, and
/// is cleared by re-enrolment and by destroy.
pub fn policy_generation_is_kept_and_reset<H: Harness>(h: &H) {
    let b = h.fresh();
    assert_eq!(b.policy_generation(), Ok(None));
    b.enroll().expect("enroll");
    assert_eq!(b.policy_generation(), Ok(None));
    b.set_policy_generation(1).expect("set 1");
    assert_eq!(b.policy_generation(), Ok(Some(1)));
    b.set_policy_generation(7).expect("set 7");
    assert_eq!(b.policy_generation(), Ok(Some(7)));
    b.enroll().expect("re-enroll");
    assert_eq!(b.policy_generation(), Ok(None));
    b.set_policy_generation(3).expect("set 3");
    b.destroy().expect("destroy");
    assert_eq!(b.policy_generation(), Ok(None));
}

/// Runs every automated check.
pub fn run_all<H: Harness>(h: &H) {
    denies_when_user_cancels(h);
    denies_on_timeout(h);
    cancel_ends_prompt_with_denial(h);
    cancel_ends_unlock_with_denial(h);
    shows_prompt_verbatim(h);
    key_unusable_without_approval(h);
    every_unlock_needs_fresh_approval(h);
    foreign_wrapped_key_is_rejected(h);
    destroy_and_reenroll(h);
    policy_generation_is_kept_and_reset(h);
}
