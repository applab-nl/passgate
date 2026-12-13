// SPDX-License-Identifier: GPL-3.0-or-later
//! Secret references of the form `pass://<vault>/<item>[/<field>]` (D8).
//!
//! The syntax is compatible with Proton's `pass-cli`. Parsing is strict
//! because reference text is shown verbatim in approval prompts (INV-6):
//! anything that could make a prompt misleading is rejected.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::naming::REF_SCHEME;
use crate::sanitize::is_deceptive;

/// Maximum length of a whole reference in bytes.
pub const MAX_REF_LEN: usize = 1024;
/// Maximum length of one segment in characters.
pub const MAX_SEGMENT_CHARS: usize = 256;

/// A parsed, validated secret reference.
///
/// Vault and item are selectors: a name (title) or an upstream id. Field is
/// optional: `None` means "the whole item" (for `item view`), `Some` names a
/// single field (for `get`, `run`, `inject`).
///
/// Serialized as its `pass://` string; deserializing runs the same strict
/// parser, so references from the wire are always validated.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ItemRef {
    vault: String,
    item: String,
    field: Option<String>,
}

/// Why a reference was rejected.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RefError {
    /// The reference does not start with `pass://`.
    #[error("reference must start with pass://")]
    MissingScheme,
    /// The reference is longer than [`MAX_REF_LEN`] bytes.
    #[error("reference is longer than {MAX_REF_LEN} bytes")]
    TooLong,
    /// Wrong number of `/`-separated segments.
    #[error("reference must look like pass://<vault>/<item>[/<field>]")]
    WrongShape,
    /// A field was required but missing.
    #[error("reference must name a field: pass://<vault>/<item>/<field>")]
    FieldRequired,
    /// A segment is empty.
    #[error("reference contains an empty segment")]
    EmptySegment,
    /// A segment is `.` or `..`.
    #[error("reference segments may not be '.' or '..'")]
    DotSegment,
    /// A segment has leading or trailing whitespace.
    #[error("reference segments may not start or end with whitespace")]
    Whitespace,
    /// A segment is longer than [`MAX_SEGMENT_CHARS`].
    #[error("reference segment is longer than {MAX_SEGMENT_CHARS} characters")]
    SegmentTooLong,
    /// A segment contains control, bidi or invisible characters.
    #[error("reference contains control or invisible characters")]
    DeceptiveCharacter,
}

impl ItemRef {
    /// Parses `pass://vault/item` or `pass://vault/item/field`.
    pub fn parse(input: &str) -> Result<Self, RefError> {
        if input.len() > MAX_REF_LEN {
            return Err(RefError::TooLong);
        }
        let rest = input.strip_prefix(REF_SCHEME).ok_or(RefError::MissingScheme)?;
        let segments: Vec<&str> = rest.split('/').collect();
        if !(2..=3).contains(&segments.len()) {
            return Err(RefError::WrongShape);
        }
        for s in &segments {
            validate_segment(s)?;
        }
        Ok(Self {
            vault: segments[0].to_owned(),
            item: segments[1].to_owned(),
            field: segments.get(2).map(|s| (*s).to_owned()),
        })
    }

    /// Parses a reference that must name a field.
    pub fn parse_field(input: &str) -> Result<Self, RefError> {
        let r = Self::parse(input)?;
        if r.field.is_none() {
            return Err(RefError::FieldRequired);
        }
        Ok(r)
    }

    /// Builds a reference from validated parts.
    pub fn new(vault: &str, item: &str, field: Option<&str>) -> Result<Self, RefError> {
        validate_segment(vault)?;
        validate_segment(item)?;
        if let Some(f) = field {
            validate_segment(f)?;
        }
        Ok(Self { vault: vault.to_owned(), item: item.to_owned(), field: field.map(str::to_owned) })
    }

    /// Vault selector (name or id).
    pub fn vault(&self) -> &str {
        &self.vault
    }

    /// Item selector (title or id).
    pub fn item(&self) -> &str {
        &self.item
    }

    /// Field name, if any.
    pub fn field(&self) -> Option<&str> {
        self.field.as_deref()
    }

    /// The same reference without the field (the whole item).
    #[must_use]
    pub fn without_field(&self) -> Self {
        Self { vault: self.vault.clone(), item: self.item.clone(), field: None }
    }

    /// Finds every `pass://` reference embedded in `text`, for `inject`
    /// templates in the `{{ pass://vault/item/field }}` form used by
    /// `pass-cli`. Returns the byte range of each placeholder and its ref.
    pub fn find_placeholders(text: &str) -> Result<Vec<(std::ops::Range<usize>, Self)>, RefError> {
        let mut out = Vec::new();
        let mut pos = 0;
        while let Some(start) = text[pos..].find("{{") {
            let open = pos + start;
            let Some(len) = text[open + 2..].find("}}") else { break };
            let close = open + 2 + len;
            let inner = text[open + 2..close].trim();
            if inner.starts_with(REF_SCHEME) {
                out.push((open..close + 2, Self::parse_field(inner)?));
            }
            pos = close + 2;
        }
        Ok(out)
    }
}

fn validate_segment(s: &str) -> Result<(), RefError> {
    if s.is_empty() {
        return Err(RefError::EmptySegment);
    }
    if s == "." || s == ".." {
        return Err(RefError::DotSegment);
    }
    if s.chars().any(is_deceptive) {
        return Err(RefError::DeceptiveCharacter);
    }
    if s.starts_with(char::is_whitespace) || s.ends_with(char::is_whitespace) {
        return Err(RefError::Whitespace);
    }
    if s.contains('/') {
        return Err(RefError::WrongShape);
    }
    if s.chars().count() > MAX_SEGMENT_CHARS {
        return Err(RefError::SegmentTooLong);
    }
    Ok(())
}

impl fmt::Display for ItemRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{REF_SCHEME}{}/{}", self.vault, self.item)?;
        if let Some(field) = &self.field {
            write!(f, "/{field}")?;
        }
        Ok(())
    }
}

impl TryFrom<String> for ItemRef {
    type Error = RefError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s)
    }
}

impl From<ItemRef> for String {
    fn from(r: ItemRef) -> Self {
        r.to_string()
    }
}

impl std::str::FromStr for ItemRef {
    type Err = RefError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn parses_field_ref() {
        let r = ItemRef::parse("pass://Test/Github/password").unwrap();
        assert_eq!((r.vault(), r.item(), r.field()), ("Test", "Github", Some("password")));
        assert_eq!(r.to_string(), "pass://Test/Github/password");
    }

    #[test]
    fn parses_item_ref_with_spaces() {
        let r = ItemRef::parse("pass://My Vault/Work email").unwrap();
        assert_eq!(r.field(), None);
        assert_eq!(r.without_field(), r);
        assert!(ItemRef::parse_field("pass://My Vault/Work email").is_err());
    }

    #[test]
    fn rejects_bad_refs() {
        let cases = [
            ("http://a/b/c", RefError::MissingScheme),
            ("pass://a", RefError::WrongShape),
            ("pass://a/b/c/d", RefError::WrongShape),
            ("pass://a//c", RefError::EmptySegment),
            ("pass:///b/c", RefError::EmptySegment),
            ("pass://a/b/", RefError::EmptySegment),
            ("pass://../b/c", RefError::DotSegment),
            ("pass://a/./c", RefError::DotSegment),
            ("pass://a/b\n/c", RefError::DeceptiveCharacter),
            ("pass://a/b\u{202E}x/c", RefError::DeceptiveCharacter),
            ("pass://a/\u{200B}b/c", RefError::DeceptiveCharacter),
            ("pass://a/ b/c", RefError::Whitespace),
            ("pass://a/b /c", RefError::Whitespace),
        ];
        for (input, err) in cases {
            assert_eq!(ItemRef::parse(input), Err(err), "{input:?}");
        }
        assert_eq!(ItemRef::parse(&format!("pass://{}/b", "v".repeat(2000))), Err(RefError::TooLong));
        assert_eq!(
            ItemRef::parse(&format!("pass://{}/b", "v".repeat(300))),
            Err(RefError::SegmentTooLong)
        );
    }

    #[test]
    fn new_validates_parts() {
        assert!(ItemRef::new("a", "b", Some("c")).is_ok());
        assert_eq!(ItemRef::new("a/x", "b", None), Err(RefError::WrongShape));
        assert_eq!(ItemRef::new("a", "b", Some("")), Err(RefError::EmptySegment));
        assert_eq!(ItemRef::new("a", "", None), Err(RefError::EmptySegment));
        assert_eq!("pass://a/b".parse::<ItemRef>().unwrap().item(), "b");
    }

    #[test]
    fn finds_placeholders() {
        let t = "user={{ pass://V/I/username }}\npw={{pass://V/I/password}} {{ other }} {{";
        let found = ItemRef::find_placeholders(t).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(&t[found[0].0.clone()], "{{ pass://V/I/username }}");
        assert_eq!(found[1].1.field(), Some("password"));
        assert!(ItemRef::find_placeholders("{{ pass://V/I }}").is_err());
        assert!(ItemRef::find_placeholders("{{ unterminated").unwrap().is_empty());
    }

    fn segment() -> impl Strategy<Value = String> {
        "[A-Za-z0-9_ -]{0,30}[A-Za-z0-9_-]".prop_filter("not dot", |s| {
            s != "." && s != ".." && !s.starts_with(' ')
        })
    }

    proptest! {
        #[test]
        fn valid_refs_round_trip(v in segment(), i in segment(), f in proptest::option::of(segment())) {
            let r = ItemRef::new(&v, &i, f.as_deref()).unwrap();
            prop_assert_eq!(ItemRef::parse(&r.to_string()).unwrap(), r);
        }

        #[test]
        fn never_accepts_control_chars(prefix in segment(), c in proptest::char::range('\0', '\u{1F}')) {
            let input = format!("pass://{prefix}{c}/item/field");
            prop_assert!(ItemRef::parse(&input).is_err());
        }

        #[test]
        fn parse_never_panics(s in "\\PC{0,64}") {
            let _ = ItemRef::parse(&s);
            let _ = ItemRef::parse(&format!("pass://{s}"));
        }

        #[test]
        fn accepted_refs_have_no_deceptive_chars(s in "pass://[^/]{1,8}/[^/]{1,8}/[^/]{1,8}") {
            if let Ok(r) = ItemRef::parse(&s) {
                prop_assert!(!r.to_string().chars().any(is_deceptive));
            }
        }
    }
}
