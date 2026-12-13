// SPDX-License-Identifier: GPL-3.0-or-later
//! Resolving the vault and item selectors of a reference.
//!
//! Vault: exact name or share id. Item: exact item id, else exact title
//! among active (non-trashed) items. Several title matches are an error
//! (stricter than pass-cli, which takes the first match), so a reference
//! never silently picks one of two same-named items.

use pass::domain::{Item, ItemState, Vault};
use passgate_backend_api::VaultError;

/// Finds the vault named or identified by `selector`.
pub fn select_vault<'a>(vaults: &'a [Vault], selector: &str) -> Result<&'a Vault, VaultError> {
    if let Some(v) = vaults.iter().find(|v| v.share_id.value() == selector) {
        return Ok(v);
    }
    let mut named = vaults.iter().filter(|v| v.content.name == selector);
    match (named.next(), named.next()) {
        (None, _) => Err(VaultError::NotFound(format!("vault \"{selector}\""))),
        (Some(v), None) => Ok(v),
        (Some(_), Some(_)) => Err(VaultError::Ambiguous(format!("several vaults named \"{selector}\""))),
    }
}

/// Whether an item is active (not in the trash).
pub fn is_active(item: &Item) -> bool {
    item.state == ItemState::Active
}

/// Finds the active item with id or title `selector` in `items`.
pub fn select_item<'a>(items: &'a [Item], selector: &str, vault_name: &str) -> Result<&'a Item, VaultError> {
    let mut active = items.iter().filter(|i| is_active(i));
    if let Some(i) = active.clone().find(|i| i.id.value() == selector) {
        return Ok(i);
    }
    let mut titled = active.by_ref().filter(|i| i.content.title == selector);
    match (titled.next(), titled.next()) {
        (None, _) => Err(VaultError::NotFound(format!("item \"{selector}\" in vault \"{vault_name}\""))),
        (Some(i), None) => Ok(i),
        (Some(_), Some(_)) => Err(VaultError::Ambiguous(format!("several items titled \"{selector}\""))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fields::tests::item;
    use pass::domain::{ItemContent, NoteItem, ShareId, VaultData, VaultDisplayPreferences, VaultId};

    fn vault(share: &str, name: &str) -> Vault {
        Vault {
            id: VaultId::new(format!("v-{share}")),
            share_id: ShareId::new(share.to_owned()),
            content: VaultData {
                name: name.to_owned(),
                description: String::new(),
                display_preferences: VaultDisplayPreferences::default(),
            },
        }
    }

    fn note(id: &str, title: &str, state: ItemState) -> Item {
        item(id, title, ItemContent::Note(NoteItem), state)
    }

    #[test]
    fn vault_by_name_or_share_id() {
        let vs = [vault("s1", "Test"), vault("s2", "Work")];
        assert_eq!(select_vault(&vs, "Work").expect("name").share_id.value(), "s2");
        assert_eq!(select_vault(&vs, "s1").expect("id").content.name, "Test");
        assert!(matches!(select_vault(&vs, "test"), Err(VaultError::NotFound(_))), "case-sensitive");
    }

    #[test]
    fn duplicate_vault_names_are_ambiguous() {
        let vs = [vault("s1", "Same"), vault("s2", "Same")];
        assert!(matches!(select_vault(&vs, "Same"), Err(VaultError::Ambiguous(_))));
        assert_eq!(select_vault(&vs, "s2").expect("id still works").share_id.value(), "s2");
    }

    #[test]
    fn item_by_title_or_id_active_only() {
        let items = [note("a", "Github", ItemState::Active), note("b", "Old", ItemState::Trashed)];
        assert_eq!(select_item(&items, "Github", "V").expect("title").id.value(), "a");
        assert_eq!(select_item(&items, "a", "V").expect("id").content.title, "Github");
        assert!(matches!(select_item(&items, "Old", "V"), Err(VaultError::NotFound(_))), "trashed by title");
        assert!(matches!(select_item(&items, "b", "V"), Err(VaultError::NotFound(_))), "trashed by id");
        assert!(matches!(select_item(&items, "github", "V"), Err(VaultError::NotFound(_))), "case-sensitive");
    }

    #[test]
    fn duplicate_titles_are_ambiguous_but_ids_resolve() {
        let items = [
            note("a", "Dup", ItemState::Active),
            note("b", "Dup", ItemState::Active),
            note("c", "Solo", ItemState::Active),
            note("d", "Solo", ItemState::Trashed),
        ];
        assert!(matches!(select_item(&items, "Dup", "V"), Err(VaultError::Ambiguous(_))));
        assert_eq!(select_item(&items, "b", "V").expect("id").id.value(), "b");
        assert_eq!(select_item(&items, "Solo", "V").expect("trashed twin ignored").id.value(), "c");
    }
}
