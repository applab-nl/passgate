// SPDX-License-Identifier: GPL-3.0-or-later
//! The interactive checklist of `pgate env import`. Rows carry names, value
//! lengths and shape hints only, so nothing shown here is part of a value.

use std::io::ErrorKind;

use dialoguer::MultiSelect;
use dialoguer::console::Term;

use super::classify::Row;
use crate::exit::Failure;

/// Lets the user pick rows to import.
pub trait Selector {
    /// Returns the indices of the chosen `rows`, or `None` when the user aborted.
    fn select(&self, header: &str, rows: &[Row]) -> Result<Option<Vec<usize>>, Failure>;
}

/// `NAME  len N  shape  [note]`.
pub fn label(r: &Row) -> String {
    let base = format!("{}  len {}  {}", r.key, r.len, r.shape.label());
    match r.note {
        Some(note) => format!("{base}  [{note}]"),
        None => base,
    }
}

/// The real checklist, drawn on stderr (stdout stays free for secrets only).
pub struct DialoguerSelector;

impl Selector for DialoguerSelector {
    fn select(&self, header: &str, rows: &[Row]) -> Result<Option<Vec<usize>>, Failure> {
        let term = Term::stderr();
        let shown = term
            .write_line(header)
            .and_then(|()| term.write_line("Space toggles, a toggles all, Enter confirms, Esc or Ctrl-C aborts."));
        shown.map_err(|e| Failure::error(format!("cannot draw the checklist: {e}")))?;
        let result = MultiSelect::new()
            .with_prompt("Values to move")
            .items_checked(rows.iter().map(|r| (label(r), r.preselected)))
            .report(false)
            .interact_on_opt(&term);
        match result {
            Ok(chosen) => Ok(chosen),
            // Ctrl-C: console raises SIGINT, which the command catches, and
            // the read fails with `Interrupted`. Treated like Esc.
            Err(dialoguer::Error::IO(e)) if e.kind() == ErrorKind::Interrupted => {
                let _ = term.show_cursor();
                Ok(None)
            }
            Err(e) => {
                let _ = term.show_cursor();
                Err(Failure::error(format!("checklist failed: {e}")))
            }
        }
    }
}

/// Test-only selector: keeps the pre-ticked rows. Exists only in
/// `insecure-dev` builds, so a release binary always needs a terminal.
#[cfg(feature = "insecure-dev")]
pub struct PresetSelector;

#[cfg(feature = "insecure-dev")]
impl Selector for PresetSelector {
    fn select(&self, header: &str, rows: &[Row]) -> Result<Option<Vec<usize>>, Failure> {
        eprintln!("{header}");
        for r in rows {
            eprintln!("[{}] {}", if r.preselected { "x" } else { " " }, label(r));
        }
        Ok(Some(rows.iter().enumerate().filter(|(_, r)| r.preselected).map(|(i, _)| i).collect()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envimport::classify::Shape;

    #[test]
    fn label_shows_name_length_shape_and_note() {
        let mut r = Row {
            line: 3,
            key: "NEXT_PUBLIC_X".into(),
            len: 12,
            shape: Shape::Text,
            preselected: false,
            note: Some("public by design"),
            blocked: None,
        };
        assert_eq!(label(&r), "NEXT_PUBLIC_X  len 12  text  [public by design]");
        r.note = None;
        assert_eq!(label(&r), "NEXT_PUBLIC_X  len 12  text");
    }
}
