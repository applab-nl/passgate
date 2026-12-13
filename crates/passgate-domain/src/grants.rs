// SPDX-License-Identifier: GPL-3.0-or-later
//! Short-lived reuse grants (D4, INV-4).
//!
//! A grant lets the *same* requesting process repeat a read or list of the
//! *same* items without a new Touch ID prompt until it expires. Grants are
//! matched on the normalized references the user approved, never on what an
//! item resolves to later; a request that names the same item differently
//! (id instead of title) does not match and needs a new approval.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::identity::RequesterKey;
use crate::operation::GrantClass;
use crate::refs::ItemRef;
use crate::time::Timestamp;

/// Something a grant can cover.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Scope {
    /// The list of vaults.
    VaultList,
    /// The list of items of one vault (`None`: all vaults).
    ItemList {
        /// Vault selector.
        vault: Option<String>,
    },
    /// One field of an item, or the whole item when the ref has no field.
    Item(ItemRef),
}

impl Scope {
    /// Whether this (granted) scope covers the requested scope. A whole-item
    /// scope covers every field of that item; nothing else is widened.
    pub fn covers(&self, requested: &Self) -> bool {
        match (self, requested) {
            (Self::Item(granted), Self::Item(req)) => {
                granted == req || (granted.field().is_none() && *granted == req.without_field())
            }
            _ => self == requested,
        }
    }
}

/// Identifier of a grant, for audit records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct GrantId(pub u64);

/// A reuse grant created by one approval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    /// Id for audit records.
    pub id: GrantId,
    /// The process the grant belongs to.
    pub requester: RequesterKey,
    /// What it covers.
    pub scopes: BTreeSet<Scope>,
    /// What the approval was for; writes and admin have no class.
    pub class: GrantClass,
    /// Expiry on the monotonic clock.
    pub expires_at: Timestamp,
}

impl Grant {
    /// True when this grant serves a request by `requester` of `class` for
    /// every scope in `wanted`, at time `now`.
    ///
    /// Never true for expired grants, other requesters, other classes, or an
    /// empty or larger set of scopes (INV-4). Writes and admin operations
    /// have no class and so cannot even ask.
    pub fn matches(
        &self,
        requester: &RequesterKey,
        class: &GrantClass,
        wanted: &BTreeSet<Scope>,
        now: Timestamp,
    ) -> bool {
        &self.class == class
            && now < self.expires_at
            && &self.requester == requester
            && !wanted.is_empty()
            && wanted.iter().all(|w| self.scopes.iter().any(|g| g.covers(w)))
    }
}

/// The live grants held by the daemon.
#[derive(Clone, Debug, Default)]
pub struct GrantSet {
    grants: Vec<Grant>,
    next_id: u64,
}

impl GrantSet {
    /// Empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a grant (its id is replaced by a fresh one) and returns the id.
    pub fn insert(&mut self, mut grant: Grant) -> GrantId {
        self.next_id += 1;
        grant.id = GrantId(self.next_id);
        let id = grant.id;
        self.grants.push(grant);
        id
    }

    /// The first grant matching the request, if any.
    pub fn find(
        &self,
        requester: &RequesterKey,
        class: &GrantClass,
        scopes: &BTreeSet<Scope>,
        now: Timestamp,
    ) -> Option<&Grant> {
        self.grants.iter().find(|g| g.matches(requester, class, scopes, now))
    }

    /// Drops expired grants; returns how many were removed.
    pub fn expire(&mut self, now: Timestamp) -> usize {
        let before = self.grants.len();
        self.grants.retain(|g| now < g.expires_at);
        before - self.grants.len()
    }

    /// Drops every grant of `requester`; returns how many were removed.
    pub fn revoke_for(&mut self, requester: &RequesterKey) -> usize {
        let before = self.grants.len();
        self.grants.retain(|g| &g.requester != requester);
        before - self.grants.len()
    }

    /// Drops all grants (logout, policy change, key loss).
    pub fn clear(&mut self) {
        self.grants.clear();
    }

    /// True when no grant is alive; the daemon then forgets the local key.
    pub fn is_empty(&self) -> bool {
        self.grants.is_empty()
    }

    /// Number of grants.
    pub fn len(&self) -> usize {
        self.grants.len()
    }

    /// Earliest expiry, so the daemon knows when to wake up.
    pub fn next_expiry(&self) -> Option<Timestamp> {
        self.grants.iter().map(|g| g.expires_at).min()
    }
}
