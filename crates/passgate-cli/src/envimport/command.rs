// SPDX-License-Identifier: GPL-3.0-or-later
//! `pgate env import`: the flow that ties parsing, the checklist, the create
//! request and the rewrite together.
//!
//! Every check that can fail runs before the Touch ID prompt; the file is only
//! rewritten after the daemon confirms the item exists with every selected
//! field. Values never reach stdout, stderr or argv (INV-9).

use std::collections::HashMap;
use std::io::IsTerminal as _;
use std::path::Path;

use passgate_domain::ItemKind;
use passgate_domain::naming::MAX_NEW_ITEM_FIELDS;
use passgate_domain::refs::ItemRef;
use passgate_proto::{FieldChange, NewItem, Request, Response, SecretValue};
use tokio::signal::unix::{SignalKind, signal};
use zeroize::Zeroizing;

use super::checklist::{DialoguerSelector, Selector};
use super::classify::{Row, classify};
use super::document::{Assignment, Document, RowStatus};
use super::write::{commit, ensure_unchanged, preflight};
use crate::exit::{self, Failure};

/// Test hook (insecure-dev builds only): `preselected` keeps the pre-ticked rows.
#[cfg(feature = "insecure-dev")]
const TEST_SELECT_ENV: &str = "PGATE_TEST_ENV_IMPORT_SELECT";

/// Runs `pgate env import`.
pub async fn run(
    socket: &Path,
    file: &Path,
    vault: String,
    title: Option<String>,
    kind: ItemKind,
) -> Result<(), Failure> {
    let selector = selector()?;
    let target = preflight(file)?;
    let bytes = Zeroizing::new(
        std::fs::read(&target.path)
            .map_err(|e| Failure::error(format!("cannot read {}: {e}", target.path.display())))?,
    );
    let (doc, assignments) = Document::parse(&bytes)?;
    let title = match title {
        Some(t) => t,
        None => default_title(&target.path)?,
    };
    let item_ref = ItemRef::new(&vault, &title, None)
        .map_err(|e| Failure::bad_request(format!("vault or title cannot form a reference: {e}")))?;

    // Offerable rows, each with the index of its assignment.
    let mut rows: Vec<(usize, Row)> = Vec::new();
    // Lower-cased key -> line of the first offered row: the daemon refuses
    // field names that repeat ignoring case, so later ones are not offered.
    let mut offered: HashMap<String, usize> = HashMap::new();
    for (i, a) in assignments.iter().enumerate() {
        match a.status {
            RowStatus::Reference | RowStatus::Empty => {}
            RowStatus::Superseded => eprintln!("line {}: {} earlier assignment left as is", a.line, a.key),
            RowStatus::Importable | RowStatus::Ambiguous => {
                let row = classify(kind, a);
                if let Some(reason) = row.blocked {
                    eprintln!("line {}: {} not importable ({reason})", a.line, a.key);
                } else if let Some(first) = offered.get(&a.key.to_ascii_lowercase()) {
                    eprintln!(
                        "line {}: {} clashes with line {first} (field names are matched ignoring case)",
                        a.line, a.key
                    );
                } else {
                    offered.insert(a.key.to_ascii_lowercase(), a.line);
                    rows.push((i, row));
                }
            }
        }
    }
    if rows.is_empty() {
        eprintln!("nothing to import in {}", target.path.display());
        return Ok(());
    }

    // Registered before the checklist: Ctrl-C then aborts it instead of
    // killing pgate with the terminal in raw mode, and later interrupts the
    // wait for the daemon cleanly.
    let mut interrupt = signal(SignalKind::interrupt())
        .map_err(|e| Failure::error(format!("cannot set up the Ctrl-C handler: {e}")))?;
    let header = format!(
        "Import from {}\ninto vault \"{vault}\", item \"{title}\" (type {})",
        target.path.display(),
        kind.as_str()
    );
    let only_rows: Vec<Row> = rows.iter().map(|(_, r)| r.clone()).collect();
    let Some(chosen) = selector.select(&header, &only_rows)? else {
        eprintln!("aborted, nothing changed");
        return Ok(());
    };
    if chosen.is_empty() {
        eprintln!("nothing selected, nothing changed");
        return Ok(());
    }
    if chosen.len() > MAX_NEW_ITEM_FIELDS {
        return Err(Failure::bad_request(format!(
            "{} values selected; one item holds at most {MAX_NEW_ITEM_FIELDS}. Select fewer, or split the file",
            chosen.len()
        )));
    }
    let mut selected: Vec<usize> = chosen.iter().filter_map(|&c| rows.get(c).map(|(i, _)| *i)).collect();
    selected.sort_unstable();
    selected.dedup();

    let mut replace = Vec::with_capacity(selected.len());
    for &i in &selected {
        let a = &assignments[i];
        let r = ItemRef::new(&vault, &title, Some(&a.key))
            .map_err(|e| Failure::bad_request(format!("{}: cannot form a reference: {e}", a.key)))?;
        replace.push((a.line, format!("\"{r}\"")));
    }
    // Built and checked before the prompt, so nothing can fail between
    // creating the item and writing the file except the write itself.
    let rewritten = doc.rewrite(&replace)?;
    check_rewritten(&rewritten, &replace)?;

    let count = selected.len();
    let fields = take_fields(assignments, &selected);
    // Proton Pass refuses a note on a login item.
    let note = (kind != ItemKind::Login).then(|| SecretValue::new(format!("Imported from {}", target.path.display())));
    let item = NewItem { vault, kind, title, username: None, url: None, password: None, note, fields };
    let response = tokio::select! {
        r = crate::commands::call(socket, Request::Create(item)) => r.map_err(|f| unchanged(f, &target.path, &item_ref))?,
        _ = interrupt.recv() => {
            return Err(Failure::error(format!(
                "interrupted; {} is unchanged. Check whether {item_ref} exists before you retry",
                target.path.display()
            )));
        }
    };
    let Response::Created { .. } = response else {
        return Err(unexpected_create_response(&response, &target.path, &item_ref));
    };

    ensure_unchanged(&target, &bytes)
        .and_then(|()| commit(&target, &bytes, &rewritten))
        .map_err(|f| Failure { code: f.code, message: format!("{item_ref} was created, but {}", f.message) })?;
    eprintln!(
        "Moved {count} value{} to {item_ref}. {} is now mode 0600. Backup: {}. Delete it once `pgate run --env-file {} -- …` works.",
        if count == 1 { "" } else { "s" },
        target.path.display(),
        target.backup.display(),
        file.display()
    );
    Ok(())
}

/// Adds to a failed create that the file was not touched, and, where the
/// daemon may have created the item anyway (lost response), where to look.
fn unchanged(mut f: Failure, path: &Path, item_ref: &ItemRef) -> Failure {
    let hint = match f.code {
        exit::ERROR | exit::UNAVAILABLE => format!("; check whether {item_ref} was created before you retry"),
        _ => String::new(),
    };
    f.message = format!("{} ({} is unchanged{hint})", f.message, path.display());
    f
}

/// An unexpected reply to the create: the item may exist, the file is untouched.
fn unexpected_create_response(response: &Response, path: &Path, item_ref: &ItemRef) -> Failure {
    unchanged(Failure::unexpected(response), path, item_ref)
}

/// The checklist to use. A release build has only the interactive one, and
/// refuses to run without a terminal on stdin and stderr.
fn selector() -> Result<Box<dyn Selector>, Failure> {
    #[cfg(feature = "insecure-dev")]
    if std::env::var(TEST_SELECT_ENV).as_deref() == Ok("preselected") {
        return Ok(Box::new(super::checklist::PresetSelector));
    }
    if !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
        return Err(Failure::usage("env import needs an interactive terminal; run it yourself"));
    }
    Ok(Box::new(DialoguerSelector))
}

/// `<parent directory name> <file name>`, e.g. `cvmeister .env.local`.
fn default_title(path: &Path) -> Result<String, Failure> {
    let name = path.file_name().map(|n| n.to_string_lossy());
    let dir = path.parent().and_then(Path::file_name).map(|n| n.to_string_lossy());
    match (dir, name) {
        (Some(d), Some(n)) => Ok(format!("{d} {n}")),
        (None, Some(n)) => Ok(n.into_owned()),
        _ => Err(Failure::bad_request(format!("{} has no file name; pass --title", path.display()))),
    }
}

/// Re-parses the rewritten file: it must still load with `pgate run` and
/// read back exactly the new references, or nothing is created.
fn check_rewritten(rewritten: &[u8], replace: &[(usize, String)]) -> Result<(), Failure> {
    let (_, after) = Document::parse(rewritten)
        .map_err(|f| Failure::bad_request(format!("the rewritten file would not load: {}", f.message)))?;
    for (line, quoted) in replace {
        let ok = after.iter().any(|a| {
            a.line == *line
                && a.status == RowStatus::Reference
                && quoted.get(1..quoted.len() - 1) == Some(a.value.expose())
        });
        if !ok {
            return Err(Failure::bad_request(format!(
                "line {line}: the reference would not read back as written; choose another --vault or --title"
            )));
        }
    }
    Ok(())
}

/// Moves the selected values out of the assignments into hidden fields.
fn take_fields(assignments: Vec<Assignment>, selected: &[usize]) -> Vec<FieldChange> {
    assignments
        .into_iter()
        .enumerate()
        .filter(|(i, _)| selected.binary_search(i).is_ok())
        .map(|(_, a)| FieldChange { field: a.key, value: a.value })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_title_is_dir_and_file_name() {
        assert_eq!(default_title(Path::new("/x/cvmeister/.env.local")).unwrap(), "cvmeister .env.local");
        assert_eq!(default_title(Path::new("/.env")).unwrap(), ".env");
    }

    #[test]
    fn unexpected_create_response_says_the_file_is_unchanged() {
        let r = ItemRef::new("V", "T", None).unwrap();
        let f = unexpected_create_response(&Response::Ok, Path::new("/p/.env"), &r);
        assert!(f.message.contains("/p/.env is unchanged"), "{}", f.message);
        assert!(f.message.contains("check whether pass://V/T was created"), "{}", f.message);
    }

    #[test]
    fn check_rewritten_accepts_references_and_refuses_changed_values() {
        let replace = vec![(1, "\"pass://V/T/A\"".to_owned())];
        check_rewritten(b"A=\"pass://V/T/A\"\n", &replace).unwrap();
        let err = check_rewritten(b"A=\"other\"\n", &replace).unwrap_err();
        assert!(err.message.contains("line 1"), "{}", err.message);
        assert!(err.message.contains("choose another --vault or --title"), "{}", err.message);
    }
}
