// SPDX-License-Identifier: GPL-3.0-or-later
//! Fixtures and proptest strategies shared by the domain tests.

use std::collections::BTreeSet;
use std::path::PathBuf;

use proptest::prelude::*;

use crate::identity::{CodeSignature, ProcessIdentity, ProcessSummary};
use crate::operation::{AccessRequest, ItemKind, MaskedDiff, Operation, PolicyChange, RequestId};
use crate::refs::ItemRef;
use crate::sound::SystemSound;
use crate::time::Timestamp;

pub fn r(s: &str) -> ItemRef {
    ItemRef::parse(s).unwrap()
}

pub fn identity(pid: u32) -> ProcessIdentity {
    ProcessIdentity {
        pid,
        pid_version: 7,
        executable: PathBuf::from("/bin/bash"),
        code_signature: CodeSignature::Apple { signing_id: "com.apple.bash".into() },
        ancestors: vec![
            ProcessSummary { pid: 900, name: "claude".into() },
            ProcessSummary { pid: 800, name: "zsh".into() },
            ProcessSummary { pid: 700, name: "Terminal".into() },
        ],
    }
}

pub fn request(id: u64, requester: ProcessIdentity, operation: Operation) -> AccessRequest {
    AccessRequest { id: RequestId(id), requester, operation, received_at: Timestamp(0) }
}

pub fn read(refs: &[&str]) -> Operation {
    Operation::Read { targets: refs.iter().map(|s| r(s)).collect() }
}

pub fn arb_ref() -> impl Strategy<Value = ItemRef> {
    ("[a-c]", "[a-d]", proptest::option::of("[a-c]")).prop_map(|(v, i, f)| ItemRef::new(&v, &i, f.as_deref()).unwrap())
}

pub fn arb_targets() -> impl Strategy<Value = BTreeSet<ItemRef>> {
    proptest::collection::btree_set(arb_ref(), 1..5)
}

pub fn arb_operation() -> impl Strategy<Value = Operation> {
    prop_oneof![
        Just(Operation::ListVaults),
        proptest::option::of("[a-c]").prop_map(|vault| Operation::ListItems { vault }),
        arb_targets().prop_map(|targets| Operation::Read { targets }),
        arb_targets().prop_map(|targets| Operation::Run { targets, command: "env".into() }),
        arb_targets().prop_map(|targets| Operation::Inject { targets, output: "out".into() }),
        Just(Operation::Create { vault: "a".into(), kind: ItemKind::Login, title: "t".into(), fields: vec![] }),
        arb_ref().prop_map(|r| Operation::Edit {
            target: r.without_field(),
            diff: MaskedDiff { changed_fields: BTreeSet::from(["password".to_owned()]) }
        }),
        arb_ref().prop_map(|r| Operation::Delete { target: r.without_field() }),
        Just(Operation::Login),
        Just(Operation::Logout),
        Just(Operation::ReadAudit),
        (0u64..400).prop_map(|s| Operation::ChangePolicy { change: PolicyChange::GrantTtl(s) }),
        proptest::option::of(proptest::sample::select(SystemSound::ALL.to_vec()))
            .prop_map(|s| Operation::ChangePolicy { change: PolicyChange::PromptSound(s) }),
        (0u64..70).prop_map(|s| Operation::ChangePolicy { change: PolicyChange::PromptSoundRepeat(s) }),
    ]
}

pub fn arb_identity() -> impl Strategy<Value = ProcessIdentity> {
    let signature = prop_oneof![
        Just(CodeSignature::Apple { signing_id: "com.apple.bash".into() }),
        Just(CodeSignature::Signed { team_id: "ABCDE12345".into(), signing_id: "com.example.tool".into() }),
        // Malformed: must never be shown as Apple.
        Just(CodeSignature::Signed { team_id: String::new(), signing_id: "com.apple.fake".into() }),
        Just(CodeSignature::Unsigned),
    ];
    (1u32..4, 1u64..3, prop_oneof![Just("/bin/bash"), Just("/bin/zsh")], signature).prop_map(|(pid, v, exe, sig)| {
        ProcessIdentity { pid, pid_version: v, executable: PathBuf::from(exe), code_signature: sig, ..identity(pid) }
    })
}
