// SPDX-License-Identifier: GPL-3.0-or-later
use passgate_domain::refs::ItemRef;
use passgate_domain::{ItemKind, PolicyChange};
use proptest::prelude::*;

use super::*;
use crate::PROTOCOL_VERSION;
use crate::messages::*;
use crate::secret::SecretValue;

fn r(s: &str) -> ItemRef {
    ItemRef::parse(s).unwrap()
}

fn all_client_msgs() -> Vec<ClientMsg> {
    vec![
        ClientMsg::Request(Request::Status),
        ClientMsg::Request(Request::Login),
        ClientMsg::Request(Request::Logout),
        ClientMsg::Request(Request::ListVaults),
        ClientMsg::Request(Request::ListItems { vault: Some("V".into()) }),
        ClientMsg::Request(Request::Get { reference: r("pass://V/I/f") }),
        ClientMsg::Request(Request::ItemView { reference: r("pass://V/I"), fields: Some(vec!["a".into()]) }),
        ClientMsg::Request(Request::Resolve {
            references: vec![r("pass://V/I/f")],
            purpose: ResolvePurpose::Run { command: "env".into() },
        }),
        ClientMsg::Request(Request::Create(NewItem {
            vault: "V".into(),
            kind: ItemKind::Login,
            title: "T".into(),
            username: Some("u".into()),
            url: None,
            password: Some(SecretValue::new("pw".into())),
            note: None,
            fields: vec![],
        })),
        ClientMsg::Request(Request::Edit {
            reference: r("pass://V/I"),
            changes: vec![FieldChange { field: "password".into(), value: SecretValue::new("x".into()) }],
        }),
        ClientMsg::Request(Request::Delete { reference: r("pass://V/I") }),
        ClientMsg::Request(Request::PolicyShow),
        ClientMsg::Request(Request::PolicySet(PolicyChange::GrantTtl(10))),
        ClientMsg::Request(Request::AuditTail { n: 5 }),
        ClientMsg::PromptAnswer(SecretValue::new("123456".into())),
    ]
}

fn all_daemon_msgs() -> Vec<DaemonMsg> {
    let policy = PolicyInfo {
        grant_ttl_secs: 60,
        allow_run: true,
        allow_writes: false,
        prompt_sound: None,
        prompt_sound_repeat_secs: 0,
    };
    vec![
        DaemonMsg::Progress("waiting".into()),
        DaemonMsg::Prompt { kind: PromptKind::Totp, message: "code".into() },
        DaemonMsg::OpenUrl("https://example.invalid".into()),
        DaemonMsg::Response(Response::Ok),
        DaemonMsg::Response(Response::Status(StatusInfo {
            daemon_version: "0.1.0".into(),
            backend: "fake".into(),
            logged_in: true,
            unlocked: false,
            grants: 0,
            policy: policy.clone(),
        })),
        DaemonMsg::Response(Response::Policy(policy)),
        DaemonMsg::Response(Response::Vaults(vec![VaultInfo { id: "1".into(), name: "V".into() }])),
        DaemonMsg::Response(Response::Items(vec![ItemSummary {
            id: "1".into(),
            vault: "V".into(),
            title: "T".into(),
            kind: "login".into(),
        }])),
        DaemonMsg::Response(Response::Value(SecretValue::new("s".into()))),
        DaemonMsg::Response(Response::Fields(vec![FieldValue {
            name: "password".into(),
            secret: true,
            value: SecretValue::new("s".into()),
        }])),
        DaemonMsg::Response(Response::Resolved(vec![ResolvedValue {
            reference: r("pass://V/I/f"),
            value: SecretValue::new("s".into()),
        }])),
        DaemonMsg::Response(Response::Audit(vec!["line".into()])),
        DaemonMsg::Response(Response::Created { id: "x".into() }),
        DaemonMsg::Response(Response::Error { code: ErrorCode::Denied, message: "no".into() }),
    ]
}

#[test]
fn round_trips_every_message() {
    for m in all_client_msgs() {
        assert_eq!(decode::<ClientMsg>(&encode(&m).unwrap()).unwrap(), m);
    }
    for m in all_daemon_msgs() {
        assert_eq!(decode::<DaemonMsg>(&encode(&m).unwrap()).unwrap(), m);
    }
}

fn new_item_with(fields: Vec<FieldChange>) -> NewItem {
    NewItem {
        vault: "V".into(),
        kind: ItemKind::Custom,
        title: "T".into(),
        username: None,
        url: None,
        password: None,
        note: None,
        fields,
    }
}

#[test]
fn create_with_fields_round_trips() {
    let fields = vec![
        FieldChange { field: "API_KEY".into(), value: SecretValue::new("a".into()) },
        FieldChange { field: "DB_URL".into(), value: SecretValue::new("b".into()) },
    ];
    let m = ClientMsg::Request(Request::Create(new_item_with(fields)));
    assert_eq!(decode::<ClientMsg>(&encode(&m).unwrap()).unwrap(), m);
}

#[test]
fn v2_shaped_new_item_without_fields_decodes_to_empty() {
    use ciborium::Value;
    let t = |s: &str| Value::Text(s.into());
    let item = Value::Map(vec![
        (t("vault"), t("V")),
        (t("kind"), t("Login")),
        (t("title"), t("T")),
        (t("username"), Value::Null),
        (t("url"), Value::Null),
        (t("password"), Value::Null),
        (t("note"), Value::Null),
    ]);
    let msg = Value::Map(vec![(t("Request"), Value::Map(vec![(t("Create"), item)]))]);
    let payload = cbor(&Value::Map(vec![(t("v"), Value::Integer(PROTOCOL_VERSION.into())), (t("msg"), msg)]));
    let ClientMsg::Request(Request::Create(n)) = decode::<ClientMsg>(&payload).unwrap() else { panic!() };
    assert!(n.fields.is_empty());
}

fn cbor(v: &ciborium::Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(v, &mut out).unwrap();
    out
}

#[test]
fn inv13_rejects_wrong_version() {
    use ciborium::Value;
    let payload = cbor(&Value::Map(vec![
        (Value::Text("v".into()), Value::Integer((PROTOCOL_VERSION + 1).into())),
        (Value::Text("msg".into()), Value::Text("Status".into())),
    ]));
    assert!(matches!(decode::<ClientMsg>(&payload), Err(FrameError::WrongVersion(v)) if v == PROTOCOL_VERSION + 1));
}

#[test]
fn inv13_rejects_unknown_fields_and_variants() {
    use ciborium::Value;
    let env = |msg: Value, extra: bool| {
        let mut m =
            vec![(Value::Text("v".into()), Value::Integer(PROTOCOL_VERSION.into())), (Value::Text("msg".into()), msg)];
        if extra {
            m.push((Value::Text("x".into()), Value::Bool(true)));
        }
        cbor(&Value::Map(m))
    };
    assert!(
        decode::<ClientMsg>(&env(
            Value::Map(vec![(Value::Text("Request".into()), Value::Text("Status".into()))]),
            false
        ))
        .is_ok()
    );
    assert!(matches!(
        decode::<ClientMsg>(&env(
            Value::Map(vec![(Value::Text("Request".into()), Value::Text("Status".into()))]),
            true
        )),
        Err(FrameError::Malformed)
    ));
    assert!(matches!(
        decode::<ClientMsg>(&env(
            Value::Map(vec![(Value::Text("Request".into()), Value::Text("Bogus".into()))]),
            false
        )),
        Err(FrameError::Malformed)
    ));
    let list_items_extra = Value::Map(vec![(
        Value::Text("Request".into()),
        Value::Map(vec![(
            Value::Text("ListItems".into()),
            Value::Map(vec![(Value::Text("vault".into()), Value::Null), (Value::Text("evil".into()), Value::Null)]),
        )]),
    )]);
    assert!(matches!(decode::<ClientMsg>(&env(list_items_extra, false)), Err(FrameError::Malformed)));
}

#[test]
fn inv13_rejects_invalid_reference_on_the_wire() {
    use ciborium::Value;
    let get = Value::Map(vec![(
        Value::Text("Request".into()),
        Value::Map(vec![(
            Value::Text("Get".into()),
            Value::Map(vec![(Value::Text("reference".into()), Value::Text("pass://a/b\u{202E}/c".into()))]),
        )]),
    )]);
    let payload = cbor(&Value::Map(vec![
        (Value::Text("v".into()), Value::Integer(PROTOCOL_VERSION.into())),
        (Value::Text("msg".into()), get),
    ]));
    assert!(matches!(decode::<ClientMsg>(&payload), Err(FrameError::Malformed)));
}

#[test]
fn inv13_rejects_trailing_bytes_and_truncation() {
    let mut p = encode(&ClientMsg::Request(Request::Status)).unwrap();
    p.push(0);
    assert!(matches!(decode::<ClientMsg>(&p), Err(FrameError::Malformed)));
    let p = encode(&ClientMsg::Request(Request::ListVaults)).unwrap();
    assert!(matches!(decode::<ClientMsg>(&p[..p.len() - 1]), Err(FrameError::Malformed)));
    assert!(decode::<ClientMsg>(&vec![0u8; MAX_FRAME_LEN + 1]).is_err());
}

#[tokio::test]
async fn inv13_oversize_length_prefix_is_rejected_before_reading() {
    let mut bytes: &[u8] = &(u32::try_from(MAX_FRAME_LEN).unwrap() + 1).to_be_bytes();
    assert!(matches!(read_frame::<_, ClientMsg>(&mut bytes).await, Err(FrameError::TooLarge(_))));
}

#[tokio::test]
async fn frames_round_trip_over_a_stream() {
    let (mut a, mut b) = tokio::io::duplex(4096);
    write_frame(&mut a, &ClientMsg::Request(Request::Status)).await.unwrap();
    let got: ClientMsg = read_frame(&mut b).await.unwrap();
    assert_eq!(got, ClientMsg::Request(Request::Status));
    drop(a);
    assert!(matches!(read_frame::<_, ClientMsg>(&mut b).await, Err(FrameError::Io(_))));
}

#[test]
fn oversize_message_cannot_be_encoded() {
    let big = DaemonMsg::Progress("x".repeat(MAX_FRAME_LEN));
    assert!(matches!(encode(&big), Err(FrameError::TooLarge(_))));
}

proptest! {
    #[test]
    fn decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = decode::<ClientMsg>(&bytes);
        let _ = decode::<DaemonMsg>(&bytes);
    }
}
