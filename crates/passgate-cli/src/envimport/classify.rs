// SPDX-License-Identifier: GPL-3.0-or-later
//! Row classification for the import checklist: a shape hint and a
//! pre-selection decision per assignment. A `Row` never holds the value or any
//! part of it, only its length and a coarse shape.

use passgate_domain::{ItemKind, naming::new_field_problem};

use super::document::{Assignment, RowStatus};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    UrlWithCredentials,
    LocalUrl,
    Url,
    Number,
    Boolean,
    Path,
    LooksRandom,
    Text,
}

impl Shape {
    pub fn label(self) -> &'static str {
        match self {
            Shape::UrlWithCredentials => "URL with credentials",
            Shape::LocalUrl => "local URL",
            Shape::Url => "URL",
            Shape::Number => "number",
            Shape::Boolean => "boolean",
            Shape::Path => "path",
            Shape::LooksRandom => "looks random",
            Shape::Text => "text",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// 1-based line number of the assignment.
    pub line: usize,
    pub key: String,
    /// Character count of the value.
    pub len: usize,
    pub shape: Shape,
    pub preselected: bool,
    /// Why a row is not pre-ticked, e.g. "public by design".
    pub note: Option<&'static str>,
    /// Why the row cannot be imported at all.
    pub blocked: Option<&'static str>,
}

const SECRET_NAME_TOKENS: &[&str] = &[
    "KEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "PASS",
    "PWD",
    "PRIVATE",
    "DSN",
    "AUTH",
    "CREDENTIAL",
    "SALT",
    "SIGNING",
];
const RANDOM_PREFIXES: &[&str] = &["sk-", "ghp_", "xox", "AKIA", "eyJ"];
const PUBLIC_SUFFIXES: &[&str] = &["_ANON_KEY", "_PUBLISHABLE_KEY", "_PUBLISHABLE_DEFAULT_KEY"];
const PUBLIC_PREFIXES: &[&str] = &["NEXT_PUBLIC_", "PUBLIC_", "VITE_", "EXPO_PUBLIC_"];

pub fn classify(kind: ItemKind, a: &Assignment) -> Row {
    let value = a.value.expose();
    let shape = shape_of(value);
    let upper = a.key.to_ascii_uppercase();

    let blocked = match a.status {
        RowStatus::Importable => new_field_problem(kind, &a.key),
        RowStatus::Ambiguous => Some("ambiguous value"),
        RowStatus::Reference | RowStatus::Empty | RowStatus::Superseded => Some("not importable"),
    };

    let public_by_name =
        PUBLIC_SUFFIXES.iter().any(|s| upper.ends_with(s)) || PUBLIC_PREFIXES.iter().any(|p| upper.starts_with(p));
    let public_by_shape = matches!(shape, Shape::LocalUrl | Shape::Number | Shape::Boolean | Shape::Path);
    let secret_looking = matches!(shape, Shape::UrlWithCredentials | Shape::LooksRandom)
        || SECRET_NAME_TOKENS.iter().any(|t| upper.contains(t));

    Row {
        line: a.line,
        key: a.key.clone(),
        len: value.chars().count(),
        shape,
        preselected: blocked.is_none() && secret_looking && !public_by_name && !public_by_shape,
        note: public_by_name.then_some("public by design"),
        blocked,
    }
}

fn shape_of(v: &str) -> Shape {
    if let Some(shape) = url_shape(v) {
        return shape;
    }
    if is_number(v) {
        return Shape::Number;
    }
    if ["true", "false", "yes", "no", "on", "off"].iter().any(|b| v.eq_ignore_ascii_case(b)) {
        return Shape::Boolean;
    }
    if ["/", "./", "../", "~/"].iter().any(|p| v.starts_with(p)) {
        return Shape::Path;
    }
    if RANDOM_PREFIXES.iter().any(|p| v.starts_with(p)) || is_mixed_long(v) {
        return Shape::LooksRandom;
    }
    Shape::Text
}

fn url_shape(v: &str) -> Option<Shape> {
    let (scheme, rest) = v.split_once("://")?;
    if scheme.is_empty() || !scheme.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)) {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let (userinfo, host) = authority.rsplit_once('@').unwrap_or(("", authority));
    if userinfo.contains(':') {
        return Some(Shape::UrlWithCredentials);
    }
    let host = host.rsplit_once(':').map_or(host, |(h, _)| h).to_ascii_lowercase();
    Some(if host == "localhost" || host == "127.0.0.1" { Shape::LocalUrl } else { Shape::Url })
}

fn is_number(v: &str) -> bool {
    let digits = v.strip_prefix(['-', '+']).unwrap_or(v);
    let mut parts = digits.splitn(2, '.');
    let int = parts.next().unwrap_or("");
    let frac = parts.next();
    !int.is_empty()
        && int.chars().all(|c| c.is_ascii_digit())
        && frac.is_none_or(|f| !f.is_empty() && f.chars().all(|c| c.is_ascii_digit()))
}

fn is_mixed_long(v: &str) -> bool {
    if v.chars().count() < 20 {
        return false;
    }
    let classes = [
        v.chars().any(char::is_lowercase),
        v.chars().any(char::is_uppercase),
        v.chars().any(|c| c.is_ascii_digit()),
        v.chars().any(|c| !c.is_alphanumeric()),
    ];
    classes.into_iter().filter(|c| *c).count() >= 3
}

#[cfg(test)]
mod tests {
    use super::*;
    use passgate_proto::SecretValue;

    fn assignment(key: &str, value: &str, status: RowStatus) -> Assignment {
        Assignment { line: 7, key: key.into(), value: SecretValue::new(value.into()), status }
    }

    fn row(key: &str, value: &str) -> Row {
        classify(ItemKind::Custom, &assignment(key, value, RowStatus::Importable))
    }

    #[test]
    fn shapes_and_preselection() {
        let random = format!("sk-{}", "a1".repeat(15));
        let table: Vec<(&str, String, Shape, bool)> = vec![
            ("DATABASE_URL", "postgres://u:p@db.example.com/x".into(), Shape::UrlWithCredentials, true),
            ("APP_URL", "http://localhost:3000".into(), Shape::LocalUrl, false),
            ("API_BASE", "https://api.example.com/v1".into(), Shape::Url, false),
            ("PORT", "3000".into(), Shape::Number, false),
            ("DEBUG", "true".into(), Shape::Boolean, false),
            ("CERT", "./certs/x.pem".into(), Shape::Path, false),
            ("FOO", random, Shape::LooksRandom, true),
            ("FOO", "aB3dE6gH9jK2mN5pQ8sT1vX4".into(), Shape::LooksRandom, true),
            ("API_KEY", "hello".into(), Shape::Text, true),
            ("GREETING", "hello".into(), Shape::Text, false),
            ("MY_PASSWORD", "5432".into(), Shape::Number, false),
        ];
        for (key, value, shape, selected) in table {
            let r = row(key, &value);
            assert_eq!((r.shape, r.preselected), (shape, selected), "{key}");
            assert_eq!(r.len, value.chars().count());
            assert_eq!(r.blocked, None);
        }
    }

    #[test]
    fn public_by_design_names_are_unticked_with_a_note() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.c2lnbmF0dXJl";
        for key in
            ["SUPABASE_ANON_KEY", "X_PUBLISHABLE_KEY", "X_PUBLISHABLE_DEFAULT_KEY", "NEXT_PUBLIC_SECRET", "VITE_TOKEN"]
        {
            let r = row(key, jwt);
            assert!(!r.preselected, "{key}");
            assert_eq!(r.note, Some("public by design"), "{key}");
        }
        let r = row("NEXT_PUBLIC_SENTRY_DSN", "https://abc@o1.ingest.example.com/1");
        assert!(!r.preselected);
        assert_eq!(r.note, Some("public by design"));
    }

    #[test]
    fn blocked_rows() {
        let r = classify(ItemKind::Login, &assignment("PASSWORD", "hunter2", RowStatus::Importable));
        assert_eq!(r.blocked, Some("reserved field name"));
        assert!(!r.preselected);

        let r = classify(ItemKind::Custom, &assignment("API_KEY", "x", RowStatus::Ambiguous));
        assert_eq!(r.blocked, Some("ambiguous value"));
        assert!(!r.preselected);

        let r = classify(ItemKind::Custom, &assignment("API_KEY", "x", RowStatus::Superseded));
        assert_eq!(r.blocked, Some("not importable"));
    }

    #[test]
    fn labels() {
        assert_eq!(Shape::UrlWithCredentials.label(), "URL with credentials");
        assert_eq!(Shape::LooksRandom.label(), "looks random");
        assert_eq!(Shape::Text.label(), "text");
    }
}
