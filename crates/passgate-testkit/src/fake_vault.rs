// SPDX-License-Identifier: GPL-3.0-or-later
//! In-memory [`VaultPort`] used by every automated test above the Proton
//! adapter. It enforces the key cell like a real adapter: all data
//! operations fail with `Locked` when the daemon has not unlocked the key.

use async_trait::async_trait;
use passgate_backend_api::{Item, KeyCell, LoginUi, NewItemSpec, VaultError, VaultPort, VaultStatus};
use passgate_domain::ItemKind;
use passgate_domain::refs::ItemRef;
use passgate_proto::{FieldChange, FieldValue, ItemSummary, SecretValue, VaultInfo};
use tokio::sync::Mutex;

use crate::canary::{AWS_SECRET, CUSTOM_TOKEN, GITHUB_PASSWORD, GITHUB_TOTP, NOTE_TEXT};

#[derive(Clone)]
struct StoredItem {
    id: String,
    vault: String,
    title: String,
    kind: String,
    fields: Vec<(String, bool, String)>,
}

struct State {
    logged_in: bool,
    items: Vec<StoredItem>,
    vaults: Vec<String>,
    next_id: u64,
    trashed: Vec<StoredItem>,
}

/// In-memory vault.
pub struct FakeVault {
    key: KeyCell,
    state: Mutex<State>,
}

impl FakeVault {
    /// Empty vault, logged out.
    pub fn new(key: KeyCell) -> Self {
        Self {
            key,
            state: Mutex::new(State {
                logged_in: false,
                items: Vec::new(),
                vaults: Vec::new(),
                next_id: 1,
                trashed: Vec::new(),
            }),
        }
    }

    /// Logged in, with vaults `Test` and `Work` holding canary items.
    pub fn seeded(key: KeyCell) -> Self {
        let v = Self::new(key);
        {
            let mut s = v.state.try_lock().expect("fresh");
            s.logged_in = true;
            s.vaults = vec!["Test".into(), "Work".into()];
            let mk = |id: &str, vault: &str, title: &str, kind: &str, fields: &[(&str, bool, &str)]| StoredItem {
                id: id.into(),
                vault: vault.into(),
                title: title.into(),
                kind: kind.into(),
                fields: fields.iter().map(|(n, s, val)| ((*n).to_owned(), *s, (*val).to_owned())).collect(),
            };
            s.items = vec![
                mk(
                    "item-github",
                    "Test",
                    "Github",
                    "login",
                    &[
                        ("username", false, "octocat"),
                        ("password", true, GITHUB_PASSWORD),
                        ("url", false, "https://github.com"),
                        ("totp", true, GITHUB_TOTP),
                        ("api-token", true, CUSTOM_TOKEN),
                    ],
                ),
                mk(
                    "item-gitlab",
                    "Test",
                    "Gitlab",
                    "login",
                    &[("username", false, "tanuki"), ("password", true, "gitlab-pw")],
                ),
                mk("item-note", "Test", "Recovery codes", "note", &[("note", true, NOTE_TEXT)]),
                mk("item-aws", "Work", "AWS", "login", &[("username", false, "admin"), ("password", true, AWS_SECRET)]),
            ];
        }
        v
    }

    async fn unlocked(&self) -> Result<tokio::sync::MutexGuard<'_, State>, VaultError> {
        if !self.key.is_unlocked() {
            return Err(VaultError::Locked);
        }
        let s = self.state.lock().await;
        if !s.logged_in {
            return Err(VaultError::NotLoggedIn);
        }
        Ok(s)
    }

    /// Titles of trashed items (test inspection).
    pub async fn trashed_titles(&self) -> Vec<String> {
        self.state.lock().await.trashed.iter().map(|i| i.title.clone()).collect()
    }
}

fn find<'a>(items: &'a mut [StoredItem], r: &ItemRef) -> Result<&'a mut StoredItem, VaultError> {
    let matches: Vec<usize> = items
        .iter()
        .enumerate()
        .filter(|(_, i)| (i.vault == r.vault()) && (i.title == r.item() || i.id == r.item()))
        .map(|(n, _)| n)
        .collect();
    match matches.as_slice() {
        [] => Err(VaultError::NotFound(format!("item \"{}\" in vault \"{}\"", r.item(), r.vault()))),
        [n] => Ok(&mut items[*n]),
        _ => Err(VaultError::Ambiguous(format!("several items titled \"{}\"", r.item()))),
    }
}

#[async_trait]
impl VaultPort for FakeVault {
    async fn status(&self) -> Result<VaultStatus, VaultError> {
        Ok(VaultStatus { logged_in: self.state.lock().await.logged_in })
    }

    async fn login(&self, ui: &mut dyn LoginUi) -> Result<(), VaultError> {
        if !self.key.is_unlocked() {
            return Err(VaultError::Locked);
        }
        ui.open_url("https://account.proton.me/desktop/login?app=pass#fake").await?;
        let mut s = self.state.lock().await;
        s.logged_in = true;
        if s.vaults.is_empty() {
            s.vaults.push("Personal".into());
        }
        Ok(())
    }

    async fn logout(&self) -> Result<(), VaultError> {
        let mut s = self.state.lock().await;
        s.logged_in = false;
        s.items.clear();
        s.vaults.clear();
        Ok(())
    }

    async fn list_vaults(&self) -> Result<Vec<VaultInfo>, VaultError> {
        let s = self.unlocked().await?;
        Ok(s.vaults.iter().map(|v| VaultInfo { id: format!("share-{v}"), name: v.clone() }).collect())
    }

    async fn list_items(&self, vault: Option<&str>) -> Result<Vec<ItemSummary>, VaultError> {
        let s = self.unlocked().await?;
        if let Some(v) = vault
            && !s.vaults.iter().any(|x| x == v)
        {
            return Err(VaultError::NotFound(format!("vault \"{v}\"")));
        }
        Ok(s.items
            .iter()
            .filter(|i| vault.is_none_or(|v| v == i.vault))
            .map(|i| ItemSummary {
                id: i.id.clone(),
                vault: i.vault.clone(),
                title: i.title.clone(),
                kind: i.kind.clone(),
            })
            .collect())
    }

    async fn read_item(&self, reference: &ItemRef) -> Result<Item, VaultError> {
        let mut s = self.unlocked().await?;
        let i = find(&mut s.items, reference)?;
        Ok(Item {
            id: i.id.clone(),
            vault: i.vault.clone(),
            title: i.title.clone(),
            kind: i.kind.clone(),
            fields: i
                .fields
                .iter()
                .map(|(n, secret, v)| FieldValue {
                    name: n.clone(),
                    secret: *secret,
                    value: SecretValue::new(v.clone()),
                })
                .collect(),
        })
    }

    async fn create(&self, item: NewItemSpec) -> Result<String, VaultError> {
        let mut s = self.unlocked().await?;
        if item.kind == ItemKind::Login && item.note.is_some() {
            return Err(VaultError::Invalid("a login item takes no note".into()));
        }
        if matches!(item.kind, ItemKind::Note | ItemKind::Custom)
            && (item.username.is_some() || item.url.is_some() || item.password.is_some())
        {
            return Err(VaultError::Invalid("a note or custom item takes no username, url or password".into()));
        }
        if !s.vaults.contains(&item.vault) {
            return Err(VaultError::NotFound(format!("vault \"{}\"", item.vault)));
        }
        if s.items.iter().any(|i| i.vault == item.vault && i.title == item.title) {
            return Err(VaultError::Invalid(format!(
                "an item titled \"{}\" already exists in \"{}\"",
                item.title, item.vault
            )));
        }
        let id = format!("item-new-{}", s.next_id);
        s.next_id += 1;
        let mut fields = Vec::new();
        if let Some(u) = item.username {
            fields.push(("username".to_owned(), false, u));
        }
        if let Some(p) = &item.password {
            fields.push(("password".to_owned(), true, p.expose().to_owned()));
        }
        if let Some(u) = item.url {
            fields.push(("url".to_owned(), false, u));
        }
        if let Some(n) = &item.note {
            fields.push(("note".to_owned(), true, n.expose().to_owned()));
        }
        for f in &item.fields {
            fields.push((f.field.clone(), true, f.value.expose().to_owned()));
        }
        let kind = match item.kind {
            ItemKind::Login => "login",
            ItemKind::Note => "note",
            ItemKind::Custom => "custom",
        };
        s.items.push(StoredItem { id: id.clone(), vault: item.vault, title: item.title, kind: kind.into(), fields });
        Ok(id)
    }

    async fn edit(&self, reference: &ItemRef, changes: Vec<FieldChange>) -> Result<(), VaultError> {
        let mut s = self.unlocked().await?;
        let i = find(&mut s.items, reference)?;
        for c in changes {
            if let Some(f) = i.fields.iter_mut().find(|f| f.0 == c.field) {
                c.value.expose().clone_into(&mut f.2);
            } else {
                i.fields.push((c.field, true, c.value.expose().to_owned()));
            }
        }
        Ok(())
    }

    async fn delete(&self, reference: &ItemRef) -> Result<(), VaultError> {
        let mut s = self.unlocked().await?;
        let id = find(&mut s.items, reference)?.id.clone();
        let pos = s.items.iter().position(|i| i.id == id).expect("found above");
        let item = s.items.remove(pos);
        s.trashed.push(item);
        Ok(())
    }
}
