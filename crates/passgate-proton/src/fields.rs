// SPDX-License-Identifier: GPL-3.0-or-later
//! Mapping upstream items to [`passgate_backend_api::Item`].
//!
//! Field names follow the upstream `Item::fields()` naming so `pass://`
//! references stay compatible with pass-cli.

use pass::domain::{Field, Item as UpstreamItem, ItemContent};
use passgate_backend_api::Item;
use passgate_proto::{FieldValue, SecretValue};

/// Field names (compared case-insensitively, also on the part after the
/// last `.` of section-qualified names) whose values are secret. Includes
/// the upstream aliases (`cvv`, `ssn`, ...) that carry the same values.
pub const SECRET_FIELD_NAMES: &[&str] = &[
    "password",
    "note",
    "totp",
    "totp_uri",
    "number",
    "verification_number",
    "cvv",
    "cvc",
    "pin",
    "private_key",
    "private key",
    "social_security_number",
    "ssn",
    "passport_number",
    "passport",
    "license_number",
];

/// Lowercase kind name of an item.
pub fn kind_name(content: &ItemContent) -> &'static str {
    match content {
        ItemContent::Login(_) => "login",
        ItemContent::Note(_) => "note",
        ItemContent::Alias(_) => "alias",
        ItemContent::CreditCard(_) => "credit_card",
        ItemContent::Identity(_) => "identity",
        ItemContent::SshKey(_) => "ssh_key",
        ItemContent::Wifi(_) => "wifi",
        ItemContent::Custom(_) => "custom",
    }
}

/// Whether a field is secret: hidden and TOTP fields, and the names in
/// [`SECRET_FIELD_NAMES`].
pub fn is_secret(name: &str, field: &Field) -> bool {
    if matches!(field, Field::Hidden(_) | Field::Totp(_)) {
        return true;
    }
    let unqualified = name.rsplit('.').next().unwrap_or(name);
    SECRET_FIELD_NAMES.iter().any(|s| s.eq_ignore_ascii_case(name) || s.eq_ignore_ascii_case(unqualified))
}

/// Maps an upstream item. The `totp` field holds the current code computed
/// by `totp_code` from the stored URI (as pass-cli does); `totp_uri` keeps
/// the URI. If no code can be computed, `totp` is omitted.
pub fn map_item(item: &UpstreamItem, vault_name: &str, totp_code: impl Fn(&str) -> Option<String>) -> Item {
    let fields = item
        .fields()
        .into_iter()
        .filter_map(|(name, field)| {
            let secret = is_secret(&name, &field);
            let value = if name == "totp" && matches!(field, Field::Totp(_)) {
                let Some(code) = totp_code(&field.value()) else {
                    tracing::warn!("could not compute the TOTP code; omitting field `totp`");
                    return None;
                };
                code
            } else {
                field.value()
            };
            Some(FieldValue { name, secret, value: SecretValue::new(value) })
        })
        .collect();
    Item {
        id: item.id.value().to_owned(),
        vault: vault_name.to_owned(),
        title: item.content.title.clone(),
        kind: kind_name(&item.content.content).to_owned(),
        fields,
    }
}

/// The current TOTP code for an `otpauth://` URI or base32 secret.
pub fn current_totp(uri: &str) -> Option<String> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    pass::proton_pass_common::totp::TOTP::from_uri(uri).ok()?.generate_token(now).ok()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use pass::domain::{
        CardType, CreditCardItem, CustomItem, CustomSection, IdentityItem, ItemData, ItemExtraField,
        ItemExtraFieldContent, ItemId, ItemState, LoginItem, NoteItem, ShareId, SshKeyItem, VaultId,
    };

    pub(crate) fn item(id: &str, title: &str, content: ItemContent, state: ItemState) -> UpstreamItem {
        let t = jiff::civil::date(2026, 1, 1).at(0, 0, 0, 0);
        UpstreamItem {
            id: ItemId::new(id.to_owned()),
            share_id: ShareId::new("share".to_owned()),
            vault_id: VaultId::new("vault".to_owned()),
            content: ItemData {
                title: title.to_owned(),
                note: String::new(),
                item_uuid: String::new(),
                content,
                extra_fields: Vec::new(),
                platform_specific: None,
                custom_icon: None,
            },
            state,
            flags: Vec::new(),
            create_time: t,
            modify_time: t,
            last_use_time: None,
            folder_id: None,
            alias_email: None,
            pinned: false,
        }
    }

    fn login() -> UpstreamItem {
        let mut i = item(
            "id-1",
            "Github",
            ItemContent::Login(LoginItem {
                email: "me@example.com".into(),
                username: "octocat".into(),
                password: "hunter2".into(),
                urls: vec!["https://github.com".into(), "https://gist.github.com".into()],
                totp_uri: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP".into(),
                passkeys: Vec::new(),
                autofill_urls: Vec::new(),
            }),
            ItemState::Active,
        );
        i.content.note = "recovery".into();
        i.content.extra_fields = vec![
            ItemExtraField { name: "api-token".into(), content: ItemExtraFieldContent::Hidden("tok".into()) },
            ItemExtraField { name: "team".into(), content: ItemExtraFieldContent::Text("core".into()) },
        ];
        i
    }

    fn get<'a>(i: &'a Item, n: &str) -> &'a FieldValue {
        i.fields.iter().find(|f| f.name == n).unwrap_or_else(|| panic!("field {n}"))
    }

    #[test]
    fn login_fields_use_upstream_names() {
        let m = map_item(&login(), "Test", |_| Some("123456".into()));
        assert_eq!(
            (m.id.as_str(), m.vault.as_str(), m.title.as_str(), m.kind.as_str()),
            ("id-1", "Test", "Github", "login")
        );
        let names: Vec<&str> = m.fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(
            names,
            ["title", "note", "api-token", "team", "email", "username", "password", "totp", "totp_uri", "urls"]
        );
        assert_eq!(get(&m, "urls").value.expose(), "https://github.com, https://gist.github.com");
        assert_eq!(get(&m, "totp").value.expose(), "123456");
        assert_eq!(get(&m, "totp_uri").value.expose(), "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP");
        assert_eq!(m.field("PASSWORD").expect("ci lookup").value.expose(), "hunter2");
    }

    #[test]
    fn login_secret_marking() {
        let m = map_item(&login(), "Test", |_| Some("1".into()));
        for (n, s) in [
            ("title", false),
            ("note", true),
            ("api-token", true),
            ("team", false),
            ("email", false),
            ("username", false),
            ("password", true),
            ("totp", true),
            ("totp_uri", true),
            ("urls", false),
        ] {
            assert_eq!(get(&m, n).secret, s, "field {n}");
        }
    }

    #[test]
    fn totp_omitted_when_code_unavailable() {
        let m = map_item(&login(), "Test", |_| None);
        assert!(m.fields.iter().all(|f| f.name != "totp"));
        assert!(m.fields.iter().any(|f| f.name == "totp_uri"));
    }

    #[test]
    fn real_totp_code_is_six_digits() {
        let code = current_totp("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP").expect("code");
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
        assert!(current_totp("otpauth://totp/x?secret=").is_none(), "empty secret");
    }

    #[test]
    fn credit_card_and_identity_secrets_including_aliases() {
        let cc = item(
            "c",
            "Card",
            ItemContent::CreditCard(CreditCardItem {
                cardholder_name: "A".into(),
                number: "4111".into(),
                verification_number: "123".into(),
                expiration_date: "2030-01".into(),
                pin: "0000".into(),
                card_type: CardType::default(),
            }),
            ItemState::Active,
        );
        let m = map_item(&cc, "V", |_| None);
        assert_eq!(m.kind, "credit_card");
        for n in ["number", "verification_number", "cvv", "cvc", "pin"] {
            assert!(get(&m, n).secret, "{n}");
        }
        assert!(!get(&m, "cardholder_name").secret);

        let id = item(
            "i",
            "Me",
            ItemContent::Identity(Box::new(IdentityItem {
                full_name: "Me".into(),
                email: String::new(),
                phone_number: String::new(),
                first_name: String::new(),
                middle_name: String::new(),
                last_name: String::new(),
                birthdate: String::new(),
                gender: String::new(),
                organization: String::new(),
                street_address: String::new(),
                zip_or_postal_code: String::new(),
                city: String::new(),
                state_or_province: String::new(),
                country_or_region: String::new(),
                floor: String::new(),
                county: String::new(),
                social_security_number: "s".into(),
                passport_number: "p".into(),
                license_number: "l".into(),
                website: String::new(),
                x_handle: String::new(),
                second_phone_number: String::new(),
                linkedin: String::new(),
                reddit: String::new(),
                facebook: String::new(),
                yahoo: String::new(),
                instagram: String::new(),
                company: String::new(),
                job_title: String::new(),
                personal_website: String::new(),
                work_phone_number: String::new(),
                work_email: String::new(),
                extra_personal_details: Vec::new(),
                extra_address_details: Vec::new(),
                extra_contact_details: Vec::new(),
                extra_work_details: Vec::new(),
                extra_sections: Vec::new(),
            })),
            ItemState::Active,
        );
        let m = map_item(&id, "V", |_| None);
        assert_eq!(m.kind, "identity");
        for n in ["social_security_number", "ssn", "passport_number", "passport", "license_number"] {
            assert!(get(&m, n).secret, "{n}");
        }
        assert!(!get(&m, "full_name").secret);
    }

    #[test]
    fn ssh_custom_and_note_kinds() {
        let ssh = item(
            "s",
            "Key",
            ItemContent::SshKey(SshKeyItem {
                private_key: "PRIV".into(),
                public_key: "PUB".into(),
                sections: Vec::new(),
            }),
            ItemState::Active,
        );
        let m = map_item(&ssh, "V", |_| None);
        assert_eq!(m.kind, "ssh_key");
        assert!(get(&m, "private_key").secret && get(&m, "private key").secret);
        assert!(!get(&m, "public_key").secret);

        let custom = item(
            "x",
            "Custom",
            ItemContent::Custom(CustomItem {
                sections: vec![CustomSection {
                    section_name: "Db".into(),
                    section_fields: vec![
                        ItemExtraField { name: "password".into(), content: ItemExtraFieldContent::Text("pw".into()) },
                        ItemExtraField { name: "host".into(), content: ItemExtraFieldContent::Text("h".into()) },
                    ],
                }],
            }),
            ItemState::Active,
        );
        let m = map_item(&custom, "V", |_| None);
        assert_eq!(m.kind, "custom");
        assert!(get(&m, "Db.password").secret, "qualified names match on the last segment");
        assert!(!get(&m, "Db.host").secret);

        let mut note = item("n", "N", ItemContent::Note(NoteItem), ItemState::Active);
        note.content.note = "text".into();
        let m = map_item(&note, "V", |_| None);
        assert_eq!(m.kind, "note");
        assert!(get(&m, "note").secret);
    }
}
