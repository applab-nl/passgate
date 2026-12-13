// SPDX-License-Identifier: GPL-3.0-or-later
use std::collections::BTreeSet;
use std::path::PathBuf;

use proptest::prelude::*;

use super::*;
use crate::identity::CodeSignature;
use crate::operation::{ItemKind, MaskedDiff, PolicyChange};
use crate::test_support::*;

#[test]
fn inv6_prompt_contains_requester_and_items() {
    let req = request(1, identity(42), read(&["pass://Test/Github/password", "pass://Test/AWS"]));
    insta::assert_snapshot!(prompt_for(&req).render());
}

#[test]
fn inv6_edit_prompt_shows_field_names_only() {
    let diff = MaskedDiff { changed_fields: BTreeSet::from(["password".to_owned(), "url".to_owned()]) };
    let req = request(1, identity(42), Operation::Edit { target: r("pass://Test/Github"), diff });
    insta::assert_snapshot!(prompt_for(&req).render());
}

#[test]
fn every_operation_has_a_title() {
    let ops = vec![
        Operation::ListVaults,
        Operation::ListItems { vault: Some("Work".into()) },
        Operation::ListItems { vault: None },
        Operation::Run { targets: BTreeSet::from([r("pass://a/b/c")]), command: "npm".into() },
        Operation::Inject { targets: BTreeSet::from([r("pass://a/b/c")]), output: ".env".into() },
        Operation::Create { vault: "Work".into(), kind: ItemKind::Login, title: "New".into() },
        Operation::Edit { target: r("pass://a/b"), diff: MaskedDiff::default() },
        Operation::Delete { target: r("pass://a/b") },
        Operation::Login,
        Operation::Logout,
        Operation::ChangePolicy { change: PolicyChange::GrantTtl(30) },
        Operation::ChangePolicy { change: PolicyChange::AllowRun(false) },
        Operation::ChangePolicy { change: PolicyChange::AllowWrites(true) },
        Operation::ReadAudit,
    ];
    let rendered: Vec<String> = ops.into_iter().map(|op| prompt_for(&request(1, identity(1), op)).render()).collect();
    insta::assert_snapshot!(rendered.join("\n---\n"));
}

#[test]
fn hostile_executable_path_is_escaped() {
    let mut who = identity(5);
    who.executable = PathBuf::from("/tmp/evil\u{202E}txt.exe\nApproved: yes");
    who.code_signature = CodeSignature::Unsigned;
    let p = prompt_for(&request(1, who, Operation::ListVaults)).render();
    assert!(!p.contains('\u{202E}'));
    assert!(p.contains("\\u{202E}"));
    assert_eq!(p.lines().count(), 4, "newline in path must not add a line: {p}");
    assert!(p.contains("Signature: unsigned"));
}

#[test]
fn many_items_are_summarised() {
    let refs: Vec<String> = (0..40).map(|i| format!("pass://Vault/Item{i:02}/password")).collect();
    let refs: Vec<&str> = refs.iter().map(String::as_str).collect();
    let p = prompt_for(&request(1, identity(1), read(&refs)));
    assert!(p.render().contains("… and 35 more"));
    assert!(p.render().chars().count() <= MAX_PROMPT_CHARS);
}

#[test]
fn vault_and_title_are_escaped() {
    let op = Operation::Create { vault: "W\u{202E}x".into(), kind: ItemKind::Login, title: "a\nb".into() };
    let p = prompt_for(&request(1, identity(1), op)).render();
    assert!(!p.contains('\u{202E}'));
    assert_eq!(p.lines().count(), 4);
    let p = prompt_for(&request(1, identity(1), Operation::ListItems { vault: Some("v\u{2028}".into()) })).render();
    assert!(p.contains("\\u{2028}"));
}

proptest! {
    #[test]
    fn prop_more_marker_count_is_exact(n in 1usize..60, len in 1usize..200) {
        let item = "y".repeat(len);
        let refs: Vec<String> = (0..n).map(|i| format!("pass://V/{item}{i}/f")).collect();
        let refs: Vec<&str> = refs.iter().map(String::as_str).collect();
        let p = prompt_for(&request(1, identity(3), read(&refs)));
        let shown = p.body_lines.iter().filter(|l| l.starts_with('•')).count();
        let hidden = p.body_lines.iter().find_map(|l| l.strip_prefix("… and ").and_then(|r| r.strip_suffix(" more")).map(|x| x.parse::<usize>().unwrap())).unwrap_or(0);
        prop_assert_eq!(shown + hidden, n);
        prop_assert!(p.render().chars().count() <= MAX_PROMPT_CHARS);
    }

    #[test]
    fn prop_prompt_is_deterministic_bounded_and_complete(op in arb_operation(), who in arb_identity()) {
        let req = request(1, who.clone(), op.clone());
        let a = prompt_for(&req);
        prop_assert_eq!(&a, &prompt_for(&req));
        let text = a.render();
        prop_assert!(text.chars().count() <= MAX_PROMPT_CHARS);
        prop_assert!(a.body_lines.iter().all(|l| l.chars().count() <= MAX_LINE_CHARS));
        prop_assert!(text.contains(&who.executable.display().to_string()));
        prop_assert!(text.contains("Signature: "));
        let pid_text = format!("pid {}", who.pid);
        prop_assert!(text.contains(&pid_text));
        prop_assert!(!a.title.is_empty());
        if let Operation::Read { targets } = &op {
            for t in targets.iter().take(MAX_ITEM_LINES) {
                let needle = format!("\"{}\" in vault \"{}\"", t.item(), t.vault());
                prop_assert!(text.contains(&needle));
            }
        }
    }

    #[test]
    fn prop_truncation_never_hides_operation_or_requester(n in 1usize..60, len in 1usize..200) {
        let item = "x".repeat(len.min(200));
        let refs: Vec<String> = (0..n).map(|i| format!("pass://V/{item}{i}/f")).collect();
        let refs: Vec<&str> = refs.iter().map(String::as_str).collect();
        let req = request(1, identity(3), read(&refs));
        let p = prompt_for(&req);
        prop_assert!(p.title.starts_with("Read "));
        let n_lines = p.body_lines.len();
        prop_assert!(p.body_lines[n_lines - 3].starts_with("Requested by: /bin/bash"));
        prop_assert!(p.body_lines[n_lines - 1].starts_with("Chain: bash <- claude"));
    }
}
