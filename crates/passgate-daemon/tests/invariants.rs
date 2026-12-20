// SPDX-License-Identifier: GPL-3.0-or-later
#![allow(missing_docs, clippy::doc_markdown, clippy::unused_async)]
//! Daemon integration tests, one or more per invariant (section 7.4).

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use common::*;
use passgate_backend_fake::UserAction;
use passgate_domain::{ItemKind, ItemRef, Policy, PolicyChange, SystemSound};
use passgate_proto::{DaemonMsg, ErrorCode, FieldChange, NewItem, Request, ResolvePurpose, Response, SecretValue};
use passgate_testkit::canary::{AWS_SECRET, GITHUB_PASSWORD};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

fn r(s: &str) -> ItemRef {
    ItemRef::parse(s).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn inv1_read_without_approval_is_denied() {
    let h = Harness::start().await;
    h.user(UserAction::Cancel);
    assert!(is_denied(&h.call(get("pass://Test/Github/password")).await));
    h.user(UserAction::Ignore);
    assert!(is_denied(&h.call(get("pass://Test/Github/password")).await));
    // Unscripted fake user (no control file) also denies.
    assert!(is_denied(&h.call(get("pass://Test/Github/password")).await));
    assert_eq!(h.prompts(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn inv1_list_without_approval_is_denied() {
    let h = Harness::start().await;
    assert!(is_denied(&h.call(Request::ListVaults).await));
    assert!(is_denied(&h.call(Request::ListItems { vault: None }).await));
    h.user(UserAction::Approve);
    assert!(matches!(h.call(Request::ListVaults).await, Response::Vaults(v) if v.len() == 2));
}

#[tokio::test(flavor = "multi_thread")]
async fn inv1_status_and_policy_show_reveal_no_items_and_need_no_approval() {
    let h = Harness::start().await;
    let Response::Status(s) = h.call(Request::Status).await else { panic!() };
    assert!(s.logged_in && !s.unlocked);
    assert!(matches!(h.call(Request::PolicyShow).await, Response::Policy(_)));
    assert_eq!(h.prompts(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn slice1_get_returns_value_after_approval() {
    let h = Harness::start().await;
    h.user(UserAction::Approve);
    let (resp, msgs) = h.call_full(get("pass://Test/Github/password")).await;
    assert_eq!(value(&resp), GITHUB_PASSWORD);
    assert!(msgs.iter().any(|m| matches!(m, DaemonMsg::Progress(p) if p.contains("Touch ID"))));
}

#[tokio::test(flavor = "multi_thread")]
async fn inv4_grant_reused_by_same_requester_same_item() {
    let h = Harness::start().await;
    h.user(UserAction::Approve);
    h.call(get("pass://Test/Github/password")).await;
    for _ in 0..5 {
        assert_eq!(value(&h.call(get("pass://Test/Github/password")).await), GITHUB_PASSWORD);
    }
    assert_eq!(h.prompts(), 1, "one Touch ID per item in a loop");
    let Response::Status(s) = h.call(Request::Status).await else { panic!() };
    assert!(s.unlocked && s.grants == 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn inv4_grant_not_reused_by_other_process() {
    let h = Harness::start().await;
    h.user(UserAction::Approve);
    h.call(get("pass://Test/Github/password")).await;
    h.as_pid(101);
    assert!(is_denied(&h.call(get("pass://Test/Github/password")).await));
}

#[tokio::test(flavor = "multi_thread")]
async fn inv4_grant_not_reused_for_other_item() {
    let h = Harness::start().await;
    h.user(UserAction::Approve);
    h.call(get("pass://Test/Github/password")).await;
    assert!(is_denied(&h.call(get("pass://Test/Gitlab/password")).await));
    assert!(is_denied(&h.call(get("pass://Test/Github/totp")).await), "other field of same item");
}

#[tokio::test(flavor = "multi_thread")]
async fn inv4_grant_not_reused_after_expiry_and_key_is_dropped() {
    let h = Harness::start().await;
    h.user(UserAction::Approve);
    h.call(get("pass://Test/Github/password")).await;
    h.advance(Duration::from_secs(61)).await;
    let Response::Status(s) = h.call(Request::Status).await else { panic!() };
    assert!(!s.unlocked && s.grants == 0, "key forgotten when last grant expires");
    assert!(is_denied(&h.call(get("pass://Test/Github/password")).await));
}

#[tokio::test(flavor = "multi_thread")]
async fn inv4_grant_not_reused_for_writes() {
    let h = Harness::start().await;
    h.user(UserAction::Approve);
    h.call(Request::ItemView { reference: r("pass://Test/Github"), fields: None }).await;
    assert!(is_denied(&h.call(Request::Delete { reference: r("pass://Test/Github") }).await));
    let edit = Request::Edit {
        reference: r("pass://Test/Github"),
        changes: vec![FieldChange { field: "password".into(), value: SecretValue::new("new".into()) }],
    };
    assert!(is_denied(&h.call(edit).await));
    assert_eq!(h.prompts(), 3, "every write prompted");
}

#[tokio::test(flavor = "multi_thread")]
async fn inv4_ttl_zero_means_every_request_prompts() {
    let h = Harness::start_with(Some(Policy::new(0, true, true).unwrap())).await;
    h.user(UserAction::Approve);
    h.call(get("pass://Test/Github/password")).await;
    assert!(is_denied(&h.call(get("pass://Test/Github/password")).await));
    let Response::Status(s) = h.call(Request::Status).await else { panic!() };
    assert!(!s.unlocked);
}

#[tokio::test(flavor = "multi_thread")]
async fn inv5_approval_cannot_be_replayed() {
    let h = Harness::start_with(Some(Policy::new(0, true, true).unwrap())).await;
    h.user(UserAction::Approve);
    assert_eq!(value(&h.call(get("pass://Test/Github/password")).await), GITHUB_PASSWORD);
    // The same request again, and a request for another item, need new approvals.
    assert!(is_denied(&h.call(get("pass://Test/Github/password")).await));
    assert!(is_denied(&h.call(get("pass://Work/AWS/password")).await));
}

#[tokio::test(flavor = "multi_thread")]
async fn inv6_prompt_contains_requester_and_items() {
    let h = Harness::start().await;
    h.user(UserAction::Approve);
    let refs = vec![r("pass://Test/Github/password"), r("pass://Work/AWS/password")];
    h.call(Request::Resolve { references: refs, purpose: ResolvePurpose::Run { command: "terraform".into() } }).await;
    insta::assert_snapshot!(h.backend.prompts()[0]);
}

#[tokio::test(flavor = "multi_thread")]
async fn inv6_edit_prompt_shows_masked_diff() {
    let h = Harness::start().await;
    h.user(UserAction::Approve);
    let edit = Request::Edit {
        reference: r("pass://Test/Github"),
        changes: vec![FieldChange { field: "password".into(), value: SecretValue::new("s3cr3t-new-value".into()) }],
    };
    assert_eq!(h.call(edit).await, Response::Ok);
    let p = &h.backend.prompts()[0];
    assert!(p.contains("Edit \"Github\"") && p.contains("password"));
    assert!(!p.contains("s3cr3t-new-value"));
}

#[tokio::test(flavor = "multi_thread")]
async fn inv10_policy_change_requires_fresh_approval() {
    let h = Harness::start().await;
    h.user(UserAction::Approve);
    h.call(get("pass://Test/Github/password")).await; // grant alive
    assert!(is_denied(&h.call(Request::PolicySet(PolicyChange::GrantTtl(300))).await));
    h.user(UserAction::Approve);
    let Response::Policy(p) = h.call(Request::PolicySet(PolicyChange::AllowWrites(false))).await else { panic!() };
    assert!(!p.allow_writes);
    // Policy change revoked grants.
    assert!(is_denied(&h.call(get("pass://Test/Github/password")).await));
    // And writes are now refused without prompting.
    let before = h.prompts();
    assert!(is_denied(&h.call(Request::Delete { reference: r("pass://Test/Github") }).await));
    assert_eq!(h.prompts(), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn inv10_prompt_sound_change_requires_fresh_approval() {
    let h = Harness::start().await;
    h.user(UserAction::Cancel);
    assert!(is_denied(&h.call(Request::PolicySet(PolicyChange::PromptSound(Some(SystemSound::Glass)))).await));
    h.user(UserAction::Approve);
    h.call(Request::PolicySet(PolicyChange::PromptSound(Some(SystemSound::Glass)))).await;
    let Response::Policy(p) = h.call(Request::PolicyShow).await else { panic!() };
    assert_eq!(p.prompt_sound, Some(SystemSound::Glass));
}

#[tokio::test(flavor = "multi_thread")]
async fn policy_set_keeps_other_fields() {
    let h = Harness::start().await;
    h.user(UserAction::Approve);
    h.call(Request::PolicySet(PolicyChange::PromptSound(Some(SystemSound::Glass)))).await;
    h.user(UserAction::Approve);
    h.call(Request::PolicySet(PolicyChange::PromptSoundRepeat(15))).await;
    h.user(UserAction::Approve);
    h.call(Request::PolicySet(PolicyChange::GrantTtl(30))).await;
    let Response::Policy(p) = h.call(Request::PolicyShow).await else { panic!() };
    assert_eq!(p.grant_ttl_secs, 30);
    assert_eq!(p.prompt_sound, Some(SystemSound::Glass));
    assert_eq!(p.prompt_sound_repeat_secs, 15);
}

#[tokio::test(flavor = "multi_thread")]
async fn policy_set_rejects_repeat_out_of_range_without_prompting() {
    let h = Harness::start().await;
    let r = h.call(Request::PolicySet(PolicyChange::PromptSoundRepeat(3))).await;
    assert!(matches!(r, Response::Error { code: ErrorCode::BadRequest, .. }));
    assert_eq!(h.prompts(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn inv10_forged_policy_file_falls_back_to_strictest() {
    let h = Harness::start_with(Some(Policy::new(60, false, false).unwrap())).await;
    let path = h.state_dir().join("policy.json");
    let forged = std::fs::read_to_string(&path).unwrap().replace("false", "true");
    std::fs::write(&path, forged).unwrap();
    // Unverified file says run is allowed, so the user is asked ...
    h.user(UserAction::Approve);
    let run = Request::Resolve {
        references: vec![r("pass://Test/Github/password")],
        purpose: ResolvePurpose::Run { command: "x".into() },
    };
    // ... but after unlocking the MAC fails and the strictest policy denies.
    assert!(is_denied(&h.call(run).await));
    let Response::Policy(p) = h.call(Request::PolicyShow).await else { panic!() };
    assert_eq!((p.grant_ttl_secs, p.allow_run, p.allow_writes), (0, false, false));
}

#[tokio::test(flavor = "multi_thread")]
async fn inv10_deleted_policy_file_falls_back_to_strictest() {
    let h = Harness::start_with(None).await;
    h.user(UserAction::Approve);
    h.call(get("pass://Test/Github/password")).await;
    assert!(is_denied(&h.call(get("pass://Test/Github/password")).await), "no grants under strictest policy");
}

#[tokio::test(flavor = "multi_thread")]
async fn inv10_rolled_back_policy_file_falls_back_to_strictest() {
    let mut h = Harness::start().await;
    let path = h.state_dir().join("policy.json");
    // The attacker keeps a copy of the permissive policy written at login ...
    let permissive = std::fs::read(&path).unwrap();
    // ... the user tightens the policy with Touch ID ...
    h.user(UserAction::Approve);
    let Response::Policy(p) = h.call(Request::PolicySet(PolicyChange::AllowWrites(false))).await else { panic!() };
    assert!(!p.allow_writes);
    // ... and the attacker puts the old file back and kills the daemon.
    std::fs::write(&path, permissive).unwrap();
    h.restart();
    // The unverified file allows writes, so the user is asked ...
    h.user(UserAction::Approve);
    // ... but after unlocking the rollback is detected and writes are denied.
    assert!(is_denied(&h.call(Request::Delete { reference: r("pass://Test/Github") }).await));
    let Response::Policy(p) = h.call(Request::PolicyShow).await else { panic!() };
    assert_eq!((p.grant_ttl_secs, p.allow_run, p.allow_writes), (0, false, false));
    h.user(UserAction::Approve);
    let Response::Audit(lines) = h.call(Request::AuditTail { n: 50 }).await else { panic!() };
    assert!(lines.iter().any(|l| l.contains("rolled back")), "{lines:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn inv10_policy_survives_a_restart() {
    let mut h = Harness::start().await;
    h.user(UserAction::Approve);
    h.call(Request::PolicySet(PolicyChange::GrantTtl(120))).await;
    h.restart();
    h.user(UserAction::Approve);
    h.call(get("pass://Test/Github/password")).await;
    let Response::Policy(p) = h.call(Request::PolicyShow).await else { panic!() };
    assert_eq!(p.grant_ttl_secs, 120);
}

#[tokio::test(flavor = "multi_thread")]
async fn inv11_identification_failure_denies() {
    let h = Harness::start().await;
    h.identify_fails();
    h.user(UserAction::Approve);
    assert!(is_denied(&h.call(get("pass://Test/Github/password")).await));
    assert_eq!(h.prompts(), 0, "no prompt for an unidentified requester");
}

#[tokio::test(flavor = "multi_thread")]
async fn inv11_backend_error_denies() {
    let h = Harness::start().await;
    std::fs::write(h.state_dir().join("fake/local.key.wrapped"), b"corrupt-blob-xxxxxxxxxxxx").unwrap();
    h.user(UserAction::Approve);
    assert!(is_denied(&h.call(get("pass://Test/Github/password")).await));
}

#[tokio::test(flavor = "multi_thread")]
async fn inv11_timeout_dismisses_prompt_and_denies() {
    let h = Harness::start_with_timeout(None, Duration::from_millis(300)).await;
    h.backend.set_delay(Duration::from_secs(5));
    h.user(UserAction::Approve); // would approve, but too late
    let r = h.call(get("pass://Test/Github/password")).await;
    assert!(
        matches!(&r, Response::Error { code: ErrorCode::Denied, message } if message == "approval timed out"),
        "{r:?}"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(h.backend.cancellations(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn inv12_audit_records_decisions_and_detects_tampering() {
    let h = Harness::start().await;
    h.user(UserAction::Cancel);
    h.call(get("pass://Test/Github/password")).await; // denied while locked: buffered
    h.user(UserAction::Approve);
    h.call(get("pass://Test/Github/password")).await;
    h.user(UserAction::Approve);
    let Response::Audit(lines) = h.call(Request::AuditTail { n: 10 }).await else { panic!() };
    assert!(lines.iter().any(|l| l.contains("NotApproved")), "{lines:?}");
    assert!(lines.iter().any(|l| l.contains("Fresh")));
    assert!(!lines[0].starts_with("WARNING"));
    let log = h.state_dir().join("audit.log");
    let text = std::fs::read_to_string(&log).unwrap().replacen("NotApproved", "Timeout", 1);
    std::fs::write(&log, text).unwrap();
    h.user(UserAction::Approve);
    let Response::Audit(lines) = h.call(Request::AuditTail { n: 10 }).await else { panic!() };
    assert!(lines[0].starts_with("WARNING: audit log failed verification"), "{lines:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn inv13_oversize_frame_closes_connection() {
    let h = Harness::start().await;
    let mut s = UnixStream::connect(&h.socket).await.unwrap();
    s.write_all(&(2u32 << 20).to_be_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let n = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut buf)).await.unwrap().unwrap_or(0);
    assert_eq!(n, 0, "closed without response");
}

#[tokio::test(flavor = "multi_thread")]
async fn inv13_garbage_closes_connection() {
    let h = Harness::start().await;
    let mut s = UnixStream::connect(&h.socket).await.unwrap();
    s.write_all(&8u32.to_be_bytes()).await.unwrap();
    s.write_all(b"\xff\xff\xff\xff\xff\xff\xff\xff").await.unwrap();
    let mut buf = Vec::new();
    let n = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut buf)).await.unwrap().unwrap_or(0);
    assert_eq!(n, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn inv13_slowloris_times_out() {
    let h = Harness::start().await;
    let mut s = UnixStream::connect(&h.socket).await.unwrap();
    s.write_all(&[0, 0]).await.unwrap(); // half a length prefix, then silence
    let mut buf = Vec::new();
    let res = tokio::time::timeout(Duration::from_secs(8), s.read_to_end(&mut buf)).await;
    assert!(res.is_ok(), "daemon must close a silent connection within its 5 s read timeout");
}

#[tokio::test(flavor = "multi_thread")]
async fn prompt_flood_cancellations_are_rate_limited() {
    let h = Harness::start().await;
    for _ in 0..3 {
        h.user(UserAction::Cancel);
        h.call(get("pass://Test/Github/password")).await;
    }
    h.user(UserAction::Approve);
    let resp = h.call(get("pass://Test/Github/password")).await;
    assert!(
        matches!(&resp, Response::Error { code: ErrorCode::Denied, message } if message.contains("cancelled prompts")),
        "{resp:?}"
    );
    assert_eq!(h.prompts(), 3, "blocked requester gets no prompt");
    h.as_pid(555);
    assert_eq!(value(&h.call(get("pass://Test/Github/password")).await), GITHUB_PASSWORD, "others unaffected");
    h.as_pid(100);
    h.clock.advance(Duration::from_secs(61));
    h.user(UserAction::Approve);
    assert_eq!(value(&h.call(get("pass://Test/Github/password")).await), GITHUB_PASSWORD);
}

#[tokio::test(flavor = "multi_thread")]
async fn prompt_flood_queue_is_bounded() {
    let h = std::sync::Arc::new(Harness::start().await);
    h.backend.set_delay(Duration::from_millis(400));
    let mut tasks = Vec::new();
    for pid in 0..9 {
        let h = std::sync::Arc::clone(&h);
        tasks.push(tokio::spawn(async move {
            h.as_pid(1000 + pid);
            h.call(get("pass://Test/Github/password")).await
        }));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut queue_full = 0;
    for t in tasks {
        if let Response::Error { message, .. } = t.await.unwrap()
            && message.contains("too many approval prompts")
        {
            queue_full += 1;
        }
    }
    assert!(queue_full >= 3, "9 concurrent prompts, 1 shown + 4 queued: expected rejections, got {queue_full}");
}

#[tokio::test(flavor = "multi_thread")]
async fn writes_create_edit_delete_after_fresh_approval() {
    let h = Harness::start().await;
    h.user(UserAction::Approve);
    let new = NewItem {
        vault: "Work".into(),
        kind: ItemKind::Login,
        title: "DB".into(),
        username: Some("u".into()),
        url: None,
        password: Some(SecretValue::new("pw".into())),
        note: None,
        fields: vec![],
    };
    assert!(matches!(h.call(Request::Create(new)).await, Response::Created { .. }));
    h.user(UserAction::Approve);
    let edit = Request::Edit {
        reference: r("pass://Work/DB"),
        changes: vec![FieldChange { field: "password".into(), value: SecretValue::new("pw2".into()) }],
    };
    assert_eq!(h.call(edit).await, Response::Ok);
    h.user(UserAction::Approve);
    assert_eq!(value(&h.call(get("pass://Work/DB/password")).await), "pw2");
    h.user(UserAction::Approve);
    assert_eq!(h.call(Request::Delete { reference: r("pass://Work/DB") }).await, Response::Ok);
    assert_eq!(h.vault.trashed_titles().await, vec!["DB".to_owned()]);
    assert_eq!(h.prompts(), 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn resolve_returns_all_values_with_one_approval() {
    let h = Harness::start().await;
    h.user(UserAction::Approve);
    let refs = vec![r("pass://Test/Github/password"), r("pass://Work/AWS/password"), r("pass://Test/Github/username")];
    let Response::Resolved(v) =
        h.call(Request::Resolve { references: refs, purpose: ResolvePurpose::Run { command: "env".into() } }).await
    else {
        panic!()
    };
    let got: BTreeSet<&str> = v.iter().map(|x| x.value.expose()).collect();
    assert_eq!(got, BTreeSet::from([GITHUB_PASSWORD, AWS_SECRET, "octocat"]));
    assert_eq!(h.prompts(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn not_found_is_reported_after_approval() {
    let h = Harness::start().await;
    h.user(UserAction::Approve);
    assert!(matches!(
        h.call(get("pass://Test/Nope/password")).await,
        Response::Error { code: ErrorCode::NotFound, .. }
    ));
    assert!(
        matches!(h.call(get("pass://Test/Github/nofield")).await, Response::Error { code: ErrorCode::Denied, .. }),
        "other field needs approval first"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_wipes_and_login_relays_url() {
    let h = Harness::start().await;
    h.user(UserAction::Approve);
    assert_eq!(h.call(Request::Logout).await, Response::Ok);
    let Response::Status(s) = h.call(Request::Status).await else { panic!() };
    assert!(!s.logged_in && !s.unlocked);
    assert!(!h.state_dir().join("fake/local.key.wrapped").exists());
    assert!(matches!(
        h.call(get("pass://Test/Github/password")).await,
        Response::Error { code: ErrorCode::NotLoggedIn, .. }
    ));
    h.user(UserAction::Approve);
    let (resp, msgs) = h.call_full(Request::Login).await;
    assert_eq!(resp, Response::Ok);
    assert!(msgs.iter().any(|m| matches!(m, DaemonMsg::OpenUrl(u) if u.starts_with("https://account.proton.me/"))));
    assert!(h.state_dir().join("fake/local.key.wrapped").exists(), "new key enrolled");
    let Response::Policy(p) = h.call(Request::PolicyShow).await else { panic!() };
    assert_eq!(p.grant_ttl_secs, 60, "default policy written at login");
}

fn custom_item(fields: &[(&str, &str)]) -> NewItem {
    NewItem {
        vault: "Work".into(),
        kind: ItemKind::Custom,
        title: "env".into(),
        username: None,
        url: None,
        password: None,
        note: None,
        fields: fields
            .iter()
            .map(|(k, v)| FieldChange { field: (*k).into(), value: SecretValue::new((*v).into()) })
            .collect(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn inv6_create_with_fields_prompt_shows_names_not_values() {
    let h = Harness::start().await;
    h.user(UserAction::Approve);
    let r = h.call(Request::Create(custom_item(&[("API_KEY", "canary-field-value-1")]))).await;
    assert!(matches!(r, Response::Created { .. }), "{r:?}");
    let prompts = h.backend.prompts();
    let last = prompts.last().expect("a prompt");
    assert!(last.contains("API_KEY"), "{last}");
    assert!(!last.contains("canary-field-value-1"));
}

#[tokio::test(flavor = "multi_thread")]
async fn inv4_create_with_fields_needs_fresh_approval_and_allow_writes() {
    let h = Harness::start().await;
    // A live read grant must not let a create through unprompted.
    h.user(UserAction::Approve);
    h.call(get("pass://Test/Github/password")).await;
    let before = h.prompts();
    h.user(UserAction::Approve);
    let r = h.call(Request::Create(custom_item(&[("API_KEY", "v")]))).await;
    assert!(matches!(r, Response::Created { .. }), "{r:?}");
    assert_eq!(h.prompts(), before + 1, "create prompts despite the read grant");
    h.user(UserAction::Approve);
    let r = h.call(Request::PolicySet(PolicyChange::AllowWrites(false))).await;
    assert!(matches!(r, Response::Policy(_)), "{r:?}");
    let before = h.prompts();
    let r = h.call(Request::Create(custom_item(&[("API_KEY", "v")]))).await;
    assert!(is_denied(&r), "{r:?}");
    assert_eq!(h.prompts(), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn create_with_invalid_field_name_is_refused_before_prompt() {
    let h = Harness::start().await;
    for fields in [&[("a/b", "v")][..], &[("KEY", "1"), ("key", "2")][..], &[("password", "v")][..]] {
        h.user(UserAction::Approve);
        let item = NewItem { kind: ItemKind::Login, ..custom_item(fields) };
        let r = h.call(Request::Create(item)).await;
        assert!(matches!(r, Response::Error { code: ErrorCode::BadRequest, .. }), "{r:?}");
    }
    assert_eq!(h.prompts(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn create_with_too_many_fields_is_refused_before_prompt() {
    let h = Harness::start().await;
    h.user(UserAction::Approve);
    let names: Vec<String> = (0..201).map(|i| format!("F{i}")).collect();
    let pairs: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "v")).collect();
    let r = h.call(Request::Create(custom_item(&pairs))).await;
    assert!(matches!(r, Response::Error { code: ErrorCode::BadRequest, .. }), "{r:?}");
    assert_eq!(h.prompts(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn create_with_fields_the_kind_cannot_hold_is_refused_before_prompt() {
    let h = Harness::start().await;
    let login_with_note =
        NewItem { kind: ItemKind::Login, note: Some(SecretValue::new("n".into())), ..custom_item(&[]) };
    let custom_with_username = NewItem { username: Some("u".into()), ..custom_item(&[]) };
    let note_with_url = NewItem { kind: ItemKind::Note, url: Some("https://x".into()), ..custom_item(&[]) };
    let custom_with_password = NewItem { password: Some(SecretValue::new("p".into())), ..custom_item(&[]) };
    for item in [login_with_note, custom_with_username, note_with_url, custom_with_password] {
        h.user(UserAction::Approve);
        let r = h.call(Request::Create(item)).await;
        assert!(matches!(r, Response::Error { code: ErrorCode::BadRequest, .. }), "{r:?}");
    }
    assert_eq!(h.prompts(), 0);
}
