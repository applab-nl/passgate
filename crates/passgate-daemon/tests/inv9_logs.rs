// SPDX-License-Identifier: GPL-3.0-or-later
#![allow(missing_docs, clippy::doc_markdown, clippy::unused_async)]
//! INV-9: run every scenario that touches secrets with TRACE logging into a
//! buffer, then scan the logs, audit log, prompt log and policy file for the
//! canary secrets.

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};

use common::*;
use passgate_backend_fake::UserAction;
use passgate_domain::{ItemKind, ItemRef};
use passgate_proto::{FieldChange, NewItem, Request, ResolvePurpose, SecretValue};
use passgate_testkit::canary::{CANARIES, assert_no_canary};

#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);

impl Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn inv9_no_secret_in_logs() {
    let buf = Buf::default();
    let b2 = buf.clone();
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || b2.clone())
        .with_ansi(false)
        .init();

    let h = Harness::start().await;
    let r = |s: &str| ItemRef::parse(s).unwrap();
    let mut seen = Vec::new();
    for _ in 0..2 {
        h.user(UserAction::Approve);
        seen.push(h.call(get("pass://Test/Github/password")).await);
    }
    h.user(UserAction::Approve);
    seen.push(h.call(Request::ItemView { reference: r("pass://Test/Github"), fields: None }).await);
    h.user(UserAction::Approve);
    let refs: Vec<ItemRef> = [
        "pass://Test/Github/totp",
        "pass://Work/AWS/password",
        "pass://Test/Recovery codes/note",
        "pass://Test/Github/api-token",
    ]
    .iter()
    .map(|s| r(s))
    .collect();
    seen.push(
        h.call(Request::Resolve { references: refs, purpose: ResolvePurpose::Inject { output: "/tmp/x".into() } })
            .await,
    );
    h.user(UserAction::Approve);
    seen.push(
        h.call(Request::Create(NewItem {
            vault: "Work".into(),
            kind: ItemKind::Login,
            title: "New".into(),
            username: None,
            url: None,
            password: Some(SecretValue::new(CANARIES[0].into())),
            note: None,
            fields: vec![FieldChange { field: "API_KEY".into(), value: SecretValue::new(CANARIES[2].into()) }],
        }))
        .await,
    );
    h.user(UserAction::Approve);
    seen.push(
        h.call(Request::Edit {
            reference: r("pass://Test/Gitlab"),
            changes: vec![FieldChange { field: "password".into(), value: SecretValue::new(CANARIES[1].into()) }],
        })
        .await,
    );
    h.user(UserAction::Cancel);
    seen.push(h.call(get("pass://Work/AWS/password")).await);
    h.user(UserAction::Approve);
    seen.push(h.call(Request::AuditTail { n: 100 }).await);
    // Debug output of responses (as a careless log line would print them) must not leak either.
    let debug = format!("{seen:?}");

    let logs = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("grant"), "tracing output was captured");
    assert_no_canary("tracing output", &logs);
    assert_no_canary("Debug of responses", &debug);
    for f in ["audit.log", "audit.head", "policy.json", "fake/fake-prompts.log"] {
        let text = std::fs::read_to_string(h.state_dir().join(f)).unwrap_or_default();
        assert_no_canary(f, &text);
    }
}
