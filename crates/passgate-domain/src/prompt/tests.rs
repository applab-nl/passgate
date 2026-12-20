// SPDX-License-Identifier: GPL-3.0-or-later
use std::collections::BTreeSet;
use std::path::PathBuf;

use proptest::prelude::*;

use super::*;
use crate::identity::CodeSignature;
use crate::operation::{ItemKind, MaskedDiff, PolicyChange};
use crate::sound::SystemSound;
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
        Operation::Create { vault: "Work".into(), kind: ItemKind::Login, title: "New".into(), fields: vec![] },
        Operation::Edit { target: r("pass://a/b"), diff: MaskedDiff::default() },
        Operation::Delete { target: r("pass://a/b") },
        Operation::Login,
        Operation::Logout,
        Operation::ChangePolicy { change: PolicyChange::GrantTtl(30) },
        Operation::ChangePolicy { change: PolicyChange::AllowRun(false) },
        Operation::ChangePolicy { change: PolicyChange::AllowWrites(true) },
        Operation::ChangePolicy { change: PolicyChange::PromptSound(Some(SystemSound::Glass)) },
        Operation::ChangePolicy { change: PolicyChange::PromptSound(None) },
        Operation::ChangePolicy { change: PolicyChange::PromptSoundRepeat(15) },
        Operation::ChangePolicy { change: PolicyChange::PromptSoundRepeat(0) },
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
    assert_eq!(p.lines().count(), 3, "newline in path must not add a line: {p}");
    assert!(p.lines().nth(1).unwrap().starts_with(UNSIGNED_MARK), "{p}");
    assert!(p.contains(" · UNSIGNED · pid 5"));
}

#[test]
fn names_cannot_imitate_markers_or_trust() {
    let mut who = identity(5);
    who.executable = PathBuf::from("/tmp/zsh · Apple · pid 1\u{26A0}\u{FE0F}");
    who.code_signature = CodeSignature::Unsigned;
    let op = read(&["pass://V/\u{2328} x · Apple/password"]);
    let p = prompt_for(&request(1, who, op)).render();
    // Only daemon-written markers remain: one warning, no requester marker.
    assert_eq!(p.matches('\u{26A0}').count(), 1, "{p}");
    assert_eq!(p.matches('\u{2328}').count(), 0, "{p}");
    assert_eq!(p.matches('\u{00B7}').count(), 2, "only the two separators: {p}");
}

#[test]
fn single_item_is_named_in_the_title() {
    let p = prompt_for(&request(1, identity(42), read(&["pass://PassGate Test/Sample Login/password"])));
    assert_eq!(p.title, "Read password of \"Sample Login\" (PassGate Test)");
    assert_eq!(p.body_lines.len(), 2, "requester and chain only: {:?}", p.body_lines);
}

#[test]
fn chain_drops_launchd_collapses_repeats_and_is_capped() {
    use crate::identity::ProcessSummary;
    let mut who = identity(1);
    let a = |pid, name: &str| ProcessSummary { pid, name: name.into() };
    who.ancestors = vec![a(10, "herdr-core"), a(9, "herdr-core"), a(1, "launchd")];
    let p = prompt_for(&request(1, who.clone(), Operation::ListVaults)).render();
    assert!(p.ends_with("\u{21B3} herdr-core"), "{p}");
    who.ancestors = vec![a(10, "a"), a(9, "b"), a(8, "c"), a(7, "d"), a(1, "launchd")];
    let p = prompt_for(&request(1, who.clone(), Operation::ListVaults)).render();
    assert!(p.ends_with("\u{21B3} a \u{2190} … \u{2190} c \u{2190} d"), "{p}");
    who.ancestors = vec![a(1, "launchd")];
    assert_eq!(prompt_for(&request(1, who, Operation::ListVaults)).body_lines.len(), 1, "no chain line");
}

#[test]
fn wrapper_processes_cannot_push_the_origin_out_of_the_chain() {
    use crate::identity::{ProcessSummary, keep_chain_ends};
    let mut who = identity(1);
    let mut chain: Vec<ProcessSummary> =
        (0..20).map(|i| ProcessSummary { pid: 100 - i, name: format!("wrap{i}") }).collect();
    chain.push(ProcessSummary { pid: 50, name: "claude".into() });
    chain.push(ProcessSummary { pid: 40, name: "Terminal".into() });
    chain.push(ProcessSummary { pid: 1, name: "launchd".into() });
    who.ancestors = keep_chain_ends(chain);
    assert!(who.ancestors.len() <= crate::identity::MAX_ANCESTORS);
    let p = prompt_for(&request(1, who.clone(), Operation::ListVaults)).render();
    assert!(p.ends_with("\u{21B3} wrap0 \u{2190} … \u{2190} claude \u{2190} Terminal"), "{p}");
    assert!(who.chain().ends_with("wrap2 <- … <- wrap19 <- claude <- Terminal <- launchd"), "{}", who.chain());
}

#[test]
fn a_name_cannot_imitate_the_elision_marker() {
    use crate::identity::ProcessSummary;
    let mut who = identity(1);
    who.ancestors = vec![ProcessSummary { pid: 9, name: "…".into() }, ProcessSummary { pid: 8, name: "zsh".into() }];
    let p = prompt_for(&request(1, who, Operation::ListVaults)).render();
    assert!(p.ends_with("\u{21B3} \\u{2026} \u{2190} zsh"), "{p}");
}

#[test]
fn renamed_apple_binary_shows_its_real_signing_id() {
    let mut who = identity(7);
    who.executable = PathBuf::from("/tmp/x/git");
    who.code_signature = CodeSignature::Apple { signing_id: "com.apple.sh".into() };
    let p = prompt_for(&request(1, who, Operation::ListVaults)).render();
    assert!(p.contains("\u{2328} git · Apple · com.apple.sh · pid 7"), "{p}");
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
    let op =
        Operation::Create { vault: "W\u{202E}x".into(), kind: ItemKind::Login, title: "a\nb".into(), fields: vec![] };
    let p = prompt_for(&request(1, identity(1), op)).render();
    assert!(!p.contains('\u{202E}'));
    assert_eq!(p.lines().count(), 3);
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
        let in_title = usize::from(n == 1 && p.title.contains(" of \""));
        let shown = p.body_lines.iter().filter(|l| l.starts_with('•')).count() + in_title;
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
        match &who.code_signature {
            CodeSignature::Apple { .. } => {
                prop_assert!(text.contains(REQUESTER_MARK));
                prop_assert!(text.contains(" · Apple · "));
                prop_assert!(!text.contains(UNSIGNED_MARK));
            }
            CodeSignature::Signed { team_id, .. } if team_id.is_empty() => {
                prop_assert!(!text.contains(" · Apple · "), "a team-less signature is never labelled Apple");
                prop_assert!(text.contains(" · UNSIGNED · "));
            }
            CodeSignature::Unsigned => {
                prop_assert!(text.contains(&crate::sanitize::escape_name(&who.executable.display().to_string())));
                prop_assert!(text.contains(" · UNSIGNED · "));
                prop_assert!(text.contains(UNSIGNED_MARK));
            }
            CodeSignature::Signed { team_id, .. } => {
                prop_assert!(text.contains(REQUESTER_MARK));
                prop_assert!(!text.contains(UNSIGNED_MARK));
                prop_assert!(text.contains(&crate::sanitize::escape_name(team_id)));
            }
        }
        let pid_suffix = format!(" · pid {}", who.pid);
        let requester_ends_with_pid = a.body_lines.iter().any(|l| l.ends_with(&pid_suffix));
        prop_assert!(requester_ends_with_pid);
        prop_assert!(!a.title.is_empty());
        if let Operation::Read { targets } = &op {
            for t in targets.iter().take(MAX_ITEM_LINES) {
                let needle = format!(
                    "\"{}\" ({})",
                    crate::sanitize::escape_name(t.item()),
                    crate::sanitize::escape_name(t.vault())
                );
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
        let requester_ok = p.body_lines[n_lines - 2].starts_with("\u{2328} bash · ");
        let chain_ok = p.body_lines[n_lines - 1].starts_with("\u{21B3} claude");
        prop_assert!(requester_ok);
        prop_assert!(chain_ok);
    }
}

#[test]
fn long_names_never_cut_off_trust_words_pid_or_command() {
    let mut who = identity(77);
    who.executable = PathBuf::from(format!("/tmp/{}/payload", "d".repeat(300)));
    who.code_signature = CodeSignature::Unsigned;
    let long = "x".repeat(250);
    let op = Operation::Run {
        targets: BTreeSet::from([r(&format!("pass://{long}/{long}/{long}"))]),
        command: "terraform apply".into(),
    };
    let p = prompt_for(&request(1, who, op));
    assert!(p.title.ends_with("to command \"terraform apply\""), "{}", p.title);
    let requester = p.body_lines.iter().find(|l| l.starts_with(UNSIGNED_MARK)).unwrap();
    assert!(requester.ends_with(" · UNSIGNED · pid 77"), "{requester}");
    assert!(requester.contains("…") && requester.contains("/payload"), "path keeps its file name: {requester}");
    assert!(requester.contains(" /tmp/"), "path keeps its root: {requester}");
    assert!(p.body_lines.iter().all(|l| l.chars().count() <= MAX_LINE_CHARS));
}

#[test]
fn long_signing_identity_keeps_team_and_pid() {
    let mut who = identity(8);
    who.code_signature = CodeSignature::Signed { team_id: "ABCDE12345".into(), signing_id: "s".repeat(300) };
    let p = prompt_for(&request(1, who, Operation::ListVaults));
    assert!(p.body_lines[0].ends_with("(ABCDE12345) · pid 8"), "{}", p.body_lines[0]);
}

#[test]
fn inv6_create_prompt_lists_field_names() {
    let op = Operation::Create {
        vault: "Local secrets".into(),
        kind: ItemKind::Custom,
        title: "cvmeister .env.local".into(),
        fields: vec!["ANTHROPIC_API_KEY".into(), "STRIPE_WEBHOOK_SECRET".into()],
    };
    let p = prompt_for(&request(1, identity(1), op));
    assert_eq!(p.title, "Create custom item \"cvmeister .env.local\" (Local secrets)");
    assert!(p.body_lines.contains(&"Fields (values hidden): ANTHROPIC_API_KEY, STRIPE_WEBHOOK_SECRET".to_owned()));
    insta::assert_snapshot!(p.render());
}

#[test]
fn inv6_create_prompt_field_list_is_bounded() {
    let fields: Vec<String> = (0..200).map(|i| format!("{i:03}{}", "F".repeat(37))).collect();
    let op = Operation::Create { vault: "V".into(), kind: ItemKind::Custom, title: "t".into(), fields };
    let p = prompt_for(&request(1, identity(1), op)).render();
    assert!(p.chars().count() <= MAX_PROMPT_CHARS);
    let fields_line = p.lines().find(|l| l.starts_with("Fields (values hidden): ")).expect("fields line");
    assert!(fields_line.chars().count() <= MAX_LINE_CHARS);
    let shown = fields_line.matches(", ").count() + 1;
    assert!(fields_line.ends_with(&format!("… and {} more", 200 - shown)), "{fields_line}");
}
