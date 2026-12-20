// SPDX-License-Identifier: GPL-3.0-or-later
use std::collections::BTreeSet;
use std::time::Duration;

use proptest::prelude::*;

use super::*;
use crate::grants::Scope;
use crate::operation::{ItemKind, MaskedDiff, PolicyChange};
use crate::policy::Policy;
use crate::test_support::*;

const T0: Timestamp = Timestamp(1_000);

fn approve(req: &AccessRequest, policy: &Policy, grants: &mut GrantSet) -> Option<GrantId> {
    grant_after_approval(req, ApprovalTicket::issue(req.id), policy, T0).map(|g| grants.insert(g))
}

#[test]
fn inv1_read_without_grant_needs_approval() {
    let req = request(1, identity(10), read(&["pass://Test/Github/password"]));
    assert!(matches!(evaluate(&req, &GrantSet::new(), &Policy::default(), T0), Decision::NeedsApproval { .. }));
}

#[test]
fn inv1_list_without_grant_needs_approval() {
    let req = request(1, identity(10), Operation::ListVaults);
    assert!(matches!(evaluate(&req, &GrantSet::new(), &Policy::default(), T0), Decision::NeedsApproval { .. }));
}

#[test]
fn inv4_grant_reused_by_same_requester_same_item() {
    let policy = Policy::default();
    let mut grants = GrantSet::new();
    let first = request(1, identity(10), read(&["pass://Test/Github/password"]));
    let id = approve(&first, &policy, &mut grants).unwrap();
    let again = request(2, identity(10), read(&["pass://Test/Github/password"]));
    assert_eq!(
        evaluate(&again, &grants, &policy, T0.plus(Duration::from_secs(59))),
        Decision::Allow { via: AllowVia::Grant(id) }
    );
}

#[test]
fn inv4_grant_not_reused_by_other_process_item_or_after_expiry() {
    let policy = Policy::default();
    let mut grants = GrantSet::new();
    approve(&request(1, identity(10), read(&["pass://Test/Github/password"])), &policy, &mut grants);
    let other_proc = request(2, identity(11), read(&["pass://Test/Github/password"]));
    let other_item = request(3, identity(10), read(&["pass://Test/Gitlab/password"]));
    let other_field = request(4, identity(10), read(&["pass://Test/Github/totp"]));
    let superset = request(5, identity(10), read(&["pass://Test/Github/password", "pass://Test/Gitlab/password"]));
    let later = request(6, identity(10), read(&["pass://Test/Github/password"]));
    let mut reused_pid = identity(10);
    reused_pid.pid_version = 8;
    let pid_reuse = request(7, reused_pid, read(&["pass://Test/Github/password"]));
    for req in [&other_proc, &other_item, &other_field, &superset, &pid_reuse] {
        assert!(matches!(evaluate(req, &grants, &policy, T0), Decision::NeedsApproval { .. }), "{:?}", req.operation);
    }
    assert!(matches!(
        evaluate(&later, &grants, &policy, T0.plus(Duration::from_secs(60))),
        Decision::NeedsApproval { .. }
    ));
}

#[test]
fn inv4_whole_item_grant_covers_its_fields_only() {
    let policy = Policy::default();
    let mut grants = GrantSet::new();
    approve(&request(1, identity(10), read(&["pass://Test/Github"])), &policy, &mut grants);
    assert!(matches!(
        evaluate(&request(2, identity(10), read(&["pass://Test/Github/password"])), &grants, &policy, T0),
        Decision::Allow { .. }
    ));
    assert!(matches!(
        evaluate(&request(3, identity(10), read(&["pass://Test/Other/password"])), &grants, &policy, T0),
        Decision::NeedsApproval { .. }
    ));
}

#[test]
fn inv4_grants_for_writes_never_created() {
    let policy = Policy::default();
    let ops = [
        Operation::Create { vault: "Test".into(), kind: ItemKind::Login, title: "x".into(), fields: vec![] },
        Operation::Edit { target: r("pass://Test/Github"), diff: MaskedDiff::default() },
        Operation::Delete { target: r("pass://Test/Github") },
        Operation::Login,
        Operation::Logout,
        Operation::ReadAudit,
        Operation::ChangePolicy { change: PolicyChange::GrantTtl(10) },
    ];
    for op in ops {
        let req = request(1, identity(10), op);
        assert_eq!(grant_after_approval(&req, ApprovalTicket::issue(req.id), &policy, T0), None);
    }
}

#[test]
fn inv4_ttl_zero_creates_no_grant() {
    let policy = Policy::new(0, true, true).unwrap();
    let req = request(1, identity(10), read(&["pass://a/b/c"]));
    assert_eq!(grant_after_approval(&req, ApprovalTicket::issue(req.id), &policy, T0), None);
}

#[test]
fn inv5_ticket_for_other_request_creates_nothing() {
    let req = request(1, identity(10), read(&["pass://a/b/c"]));
    let ticket = ApprovalTicket::issue(RequestId(2));
    assert_eq!(ticket.request(), RequestId(2));
    assert_eq!(grant_after_approval(&req, ticket, &Policy::default(), T0), None);
}

#[test]
fn inv10_policy_disables_run_and_writes() {
    let policy = Policy::new(60, false, false).unwrap();
    let run =
        request(1, identity(10), Operation::Run { targets: BTreeSet::from([r("pass://a/b/c")]), command: "x".into() });
    let inject = request(
        1,
        identity(10),
        Operation::Inject { targets: BTreeSet::from([r("pass://a/b/c")]), output: "x".into() },
    );
    let del = request(2, identity(10), Operation::Delete { target: r("pass://a/b") });
    assert_eq!(evaluate(&run, &GrantSet::new(), &policy, T0), Decision::Deny { reason: DenyReason::RunDisabled });
    assert_eq!(evaluate(&inject, &GrantSet::new(), &policy, T0), Decision::Deny { reason: DenyReason::RunDisabled });
    assert_eq!(evaluate(&del, &GrantSet::new(), &policy, T0), Decision::Deny { reason: DenyReason::WritesDisabled });
    // Reads are unaffected.
    assert!(matches!(
        evaluate(&request(3, identity(10), read(&["pass://a/b/c"])), &GrantSet::new(), &policy, T0),
        Decision::NeedsApproval { .. }
    ));
}

#[test]
fn grant_set_bookkeeping() {
    let policy = Policy::default();
    let mut grants = GrantSet::new();
    assert!(grants.is_empty());
    assert_eq!(grants.next_expiry(), None);
    approve(&request(1, identity(10), read(&["pass://a/b/c"])), &policy, &mut grants);
    approve(&request(2, identity(11), Operation::ListVaults), &policy, &mut grants);
    assert_eq!(grants.len(), 2);
    assert_eq!(grants.next_expiry(), Some(T0.plus(Duration::from_secs(60))));
    assert_eq!(grants.revoke_for(&identity(11).requester_key()), 1);
    assert_eq!(grants.expire(T0), 0);
    assert_eq!(grants.expire(T0.plus(Duration::from_secs(60))), 1);
    assert!(grants.is_empty());
    approve(&request(3, identity(10), read(&["pass://a/b/c"])), &policy, &mut grants);
    grants.clear();
    assert!(grants.is_empty());
}

#[test]
fn inv4_grant_not_reused_across_read_run_inject() {
    let policy = Policy::default();
    let mut grants = GrantSet::new();
    let t = BTreeSet::from([r("pass://a/b/c")]);
    approve(&request(1, identity(10), Operation::Read { targets: t.clone() }), &policy, &mut grants);
    approve(
        &request(2, identity(10), Operation::Run { targets: t.clone(), command: "npm".into() }),
        &policy,
        &mut grants,
    );
    let run_other = request(3, identity(10), Operation::Run { targets: t.clone(), command: "curl".into() });
    let inject = request(4, identity(10), Operation::Inject { targets: t.clone(), output: "x".into() });
    let run_same = request(5, identity(10), Operation::Run { targets: t, command: "npm".into() });
    assert!(matches!(evaluate(&run_other, &grants, &policy, T0), Decision::NeedsApproval { .. }));
    assert!(matches!(evaluate(&inject, &grants, &policy, T0), Decision::NeedsApproval { .. }));
    assert!(matches!(evaluate(&run_same, &grants, &policy, T0), Decision::Allow { .. }));
}

#[test]
fn list_grants_are_exact() {
    let policy = Policy::default();
    let mut grants = GrantSet::new();
    approve(&request(1, identity(10), Operation::ListItems { vault: Some("a".into()) }), &policy, &mut grants);
    let same = request(2, identity(10), Operation::ListItems { vault: Some("a".into()) });
    let all = request(3, identity(10), Operation::ListItems { vault: None });
    let vaults = request(4, identity(10), Operation::ListVaults);
    assert!(matches!(evaluate(&same, &grants, &policy, T0), Decision::Allow { .. }));
    assert!(matches!(evaluate(&all, &grants, &policy, T0), Decision::NeedsApproval { .. }));
    assert!(matches!(evaluate(&vaults, &grants, &policy, T0), Decision::NeedsApproval { .. }));
    assert!(!Scope::VaultList.covers(&Scope::ItemList { vault: None }));
}

proptest! {
    #[test]
    fn prop_writes_and_admin_never_match_grants(
        seed_ops in proptest::collection::vec(arb_operation(), 0..6),
        op in arb_operation(),
        who in arb_identity(),
        dt in 0u64..400_000,
    ) {
        let policy = Policy::default();
        let mut grants = GrantSet::new();
        for (i, o) in seed_ops.into_iter().enumerate() {
            approve(&request(i as u64, who.clone(), o), &policy, &mut grants);
        }
        let req = request(99, who, op);
        let d = evaluate(&req, &grants, &policy, T0.plus(Duration::from_millis(dt)));
        if matches!(req.operation.kind(), OperationKind::Write | OperationKind::Admin) {
            let allowed = matches!(d, Decision::Allow { .. });
            prop_assert!(!allowed);
            prop_assert_eq!(grant_after_approval(&req, ApprovalTicket::issue(req.id), &policy, T0), None);
        }
    }

    #[test]
    fn prop_grant_only_matches_its_own_requester_kind_and_subset(
        op in arb_operation(),
        granted_to in arb_identity(),
        asker in arb_identity(),
        probe in arb_operation(),
        dt in 0u64..120_000,
    ) {
        let policy = Policy::default();
        let mut grants = GrantSet::new();
        let req = request(1, granted_to.clone(), op.clone());
        let Some(id) = approve(&req, &policy, &mut grants) else { return Ok(()); };
        let probe_req = request(2, asker.clone(), probe.clone());
        let now = T0.plus(Duration::from_millis(dt));
        if let Decision::Allow { via } = evaluate(&probe_req, &grants, &policy, now) {
            prop_assert_eq!(via, AllowVia::Grant(id));
            prop_assert_eq!(asker.requester_key(), granted_to.requester_key());
            prop_assert_eq!(probe.grant_class(), op.grant_class());
            prop_assert!(now < T0.plus(policy.grant_ttl()));
            let granted = op.scopes();
            prop_assert!(probe.scopes().iter().all(|s| granted.iter().any(|g| g.covers(s))));
        }
    }

    #[test]
    fn prop_expired_grants_never_match(op in arb_operation(), extra in 0u64..1_000_000, ttl in 0u64..=300) {
        let policy = Policy::new(ttl, true, true).unwrap();
        let mut grants = GrantSet::new();
        let who = identity(10);
        approve(&request(1, who.clone(), op.clone()), &policy, &mut grants);
        if ttl == 0 { prop_assert!(grants.is_empty()); }
        let now = T0.plus(Duration::from_secs(ttl)).plus(Duration::from_millis(extra));
        let allowed = matches!(evaluate(&request(2, who, op), &grants, &policy, now), Decision::Allow { .. });
        prop_assert!(!allowed);
    }
}
