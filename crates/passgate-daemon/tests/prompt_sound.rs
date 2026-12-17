// SPDX-License-Identifier: GPL-3.0-or-later
//! The prompt sound plays while a Touch ID prompt is on screen and stops
//! when the prompt ends, however it ends. It never changes a decision.
//!
//! Needs the `insecure-dev` feature for `RecordingPlayer` (the local gate
//! and CI run the daemon tests with it).
#![cfg(feature = "insecure-dev")]

mod common;

use std::time::Duration;

use common::*;
use passgate_backend_fake::UserAction;
use passgate_domain::{Policy, SystemSound};

fn glass() -> Policy {
    Policy::default().with_prompt_sound(Some(SystemSound::Glass))
}

#[tokio::test(flavor = "multi_thread")]
async fn no_sound_by_default() {
    let h = Harness::start().await;
    h.user(UserAction::Approve);
    assert_eq!(value(&h.call(get("pass://Test/Github/password")).await), passgate_testkit::canary::GITHUB_PASSWORD);
    assert_eq!(h.sound.plays(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn sound_plays_once_per_prompt() {
    let h = Harness::start_with(Some(glass())).await;
    h.user(UserAction::Approve);
    value(&h.call(get("pass://Test/Github/password")).await);
    assert_eq!(h.sound.plays(), 1);
    assert_eq!(h.sound.active(), 0);
    // Served from the grant: no prompt, no sound.
    value(&h.call(get("pass://Test/Github/password")).await);
    assert_eq!(h.sound.plays(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn sound_plays_while_locked_from_unverified_policy() {
    let mut h = Harness::start_with(Some(glass())).await;
    // A fresh daemon on the same state: the policy is committed but the key
    // is not in memory, so only the unverified policy file is known.
    h.restart();
    h.user(UserAction::Approve);
    value(&h.call(get("pass://Test/Github/password")).await);
    assert_eq!(h.sound.plays(), 1);
    assert_eq!(h.sound.active(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn sound_plays_from_verified_policy_after_unlock() {
    let policy = glass().with_grant_ttl(0).unwrap();
    let h = Harness::start_with(Some(policy)).await;
    // grant-ttl 0: every get prompts. The first unlocks the daemon; the
    // second runs with the key and the verified policy in memory.
    for _ in 0..2 {
        h.user(UserAction::Approve);
        value(&h.call(get("pass://Test/Github/password")).await);
    }
    assert_eq!(h.sound.plays(), 2);
    assert_eq!(h.sound.active(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn sound_stops_when_prompt_answered() {
    let policy = glass().with_prompt_sound_repeat(5).unwrap();
    let h = Harness::start_with(Some(policy)).await;
    h.backend.set_delay(Duration::from_millis(100));
    h.user(UserAction::Approve);
    value(&h.call(get("pass://Test/Github/password")).await);
    assert_eq!(h.sound.active(), 0);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(h.sound.plays(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn sound_stops_when_prompt_refused() {
    let h = Harness::start_with(Some(glass())).await;
    h.user(UserAction::Cancel);
    assert!(is_denied(&h.call(get("pass://Test/Github/password")).await));
    assert_eq!((h.sound.plays(), h.sound.active()), (1, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn sound_stops_on_daemon_timeout() {
    let h = Harness::start_with_timeout(Some(glass()), Duration::from_millis(300)).await;
    h.backend.set_delay(Duration::from_secs(5));
    h.user(UserAction::Approve); // would approve, but too late
    assert!(is_denied(&h.call(get("pass://Test/Github/password")).await));
    assert_eq!((h.sound.plays(), h.sound.active()), (1, 0));
}
