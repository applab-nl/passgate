// SPDX-License-Identifier: GPL-3.0-or-later
#![allow(missing_docs, clippy::doc_markdown)]
use passgate_backend_api::{KeyCell, LocalKey, NewItemSpec, VaultError, VaultPort};
use passgate_domain::ItemKind;
use passgate_domain::refs::ItemRef;
use passgate_proto::{FieldChange, SecretValue};
use passgate_testkit::FakeVault;

fn spec(kind: ItemKind, title: &str) -> NewItemSpec {
    NewItemSpec {
        vault: "Test".into(),
        kind,
        title: title.into(),
        username: None,
        url: None,
        password: None,
        note: None,
        fields: vec![],
    }
}

fn change(name: &str, value: &str) -> FieldChange {
    FieldChange { field: name.into(), value: SecretValue::new(value.into()) }
}

fn vault() -> FakeVault {
    let key = KeyCell::new();
    key.set(LocalKey::generate());
    FakeVault::seeded(key)
}

#[tokio::test]
async fn create_custom_item_stores_fields_and_note() {
    let v = vault();
    let mut s = spec(ItemKind::Custom, "proj .env");
    s.fields = vec![change("A", "dummy-a"), change("B", "dummy-b")];
    s.note = Some(SecretValue::new("dummy-note".into()));
    v.create(s).await.expect("create");
    let item = v.read_item(&ItemRef::parse("pass://Test/proj .env").unwrap()).await.expect("read");
    assert_eq!(item.kind, "custom");
    assert_eq!(item.field("A").expect("A").value.expose(), "dummy-a");
    assert_eq!(item.field("B").expect("B").value.expose(), "dummy-b");
    assert_eq!(item.field("note").expect("note").value.expose(), "dummy-note");
}

#[tokio::test]
async fn create_refuses_existing_title() {
    let v = vault();
    v.create(spec(ItemKind::Custom, "proj .env")).await.expect("first");
    let err = v.create(spec(ItemKind::Custom, "proj .env")).await.expect_err("second");
    assert!(matches!(&err, VaultError::Invalid(m) if m.contains("already exists")), "{err:?}");
    // The same title in another vault is fine.
    let mut other = spec(ItemKind::Custom, "proj .env");
    other.vault = "Work".into();
    v.create(other).await.expect("other vault");
}

#[tokio::test]
async fn create_login_with_fields_reads_extra_fields() {
    let v = vault();
    let mut s = spec(ItemKind::Login, "svc");
    s.username = Some("me".into());
    s.fields = vec![change("TOKEN", "dummy-t")];
    v.create(s).await.expect("create");
    let item = v.read_item(&ItemRef::parse("pass://Test/svc").unwrap()).await.expect("read");
    assert_eq!(item.field("TOKEN").expect("TOKEN").value.expose(), "dummy-t");
    assert!(item.field("password").is_none());
}

#[tokio::test]
async fn create_refuses_note_on_login_like_proton() {
    let v = vault();
    let mut s = spec(ItemKind::Login, "svc");
    s.note = Some(SecretValue::new("dummy-note".into()));
    let err = v.create(s).await.expect_err("login with note");
    assert!(matches!(&err, VaultError::Invalid(m) if m == "a login item takes no note"), "{err:?}");
}
