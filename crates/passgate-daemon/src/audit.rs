// SPDX-License-Identifier: GPL-3.0-or-later
//! Tamper-evident audit log (INV-12).
//!
//! One JSON record per line: `{seq, event, prev, mac}` where
//! `mac = HMAC-SHA256(k_audit, seq || prev || event_json)` and `prev` is the
//! previous record's mac (all zeros for the first). A separate head file
//! holds the MAC of the last record so truncation is detected. The MAC key is
//! derived from the local key, so records can only be written and verified
//! while the daemon holds the key; decisions taken while locked are buffered
//! in memory and flushed at the next unlock (documented residual risk: they
//! are lost if the daemon dies first). Values are never logged.

use std::path::{Path, PathBuf};

use hmac::{Hmac, Mac};
use passgate_backend_api::LocalKey;
use passgate_domain::AuditEvent;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::store::{INFO_AUDIT, append_line, subkey, write_atomic};

/// Log file name.
pub const AUDIT_FILE: &str = "audit.log";
/// Head file name.
pub const AUDIT_HEAD_FILE: &str = "audit.head";

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    seq: u64,
    event: AuditEvent,
    prev: String,
    mac: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    seq: u64,
    last: String,
    mac: String,
}

/// The audit log.
pub struct AuditLog {
    path: PathBuf,
    head: PathBuf,
}

fn mac_for(key: &LocalKey, parts: &[&[u8]]) -> String {
    let k = subkey(key, INFO_AUDIT);
    let mut m = Hmac::<Sha256>::new_from_slice(k.as_slice()).expect("any key length");
    for p in parts {
        m.update(&(p.len() as u64).to_be_bytes());
        m.update(p);
    }
    hex::encode(m.finalize().into_bytes())
}

fn record_mac(key: &LocalKey, seq: u64, prev: &str, event: &AuditEvent) -> String {
    let ev = serde_json::to_vec(event).expect("event serializes");
    mac_for(key, &[b"record", &seq.to_be_bytes(), prev.as_bytes(), &ev])
}

fn head_mac(key: &LocalKey, seq: u64, last: &str) -> String {
    mac_for(key, &[b"head", &seq.to_be_bytes(), last.as_bytes()])
}

/// Result of verifying the log.
#[derive(Debug, PartialEq, Eq)]
pub struct Verified {
    /// Rendered records, oldest first.
    pub lines: Vec<String>,
    /// First problem found, if any.
    pub problem: Option<String>,
}

impl AuditLog {
    /// Log in `dir`.
    pub fn new(dir: &Path) -> Self {
        Self { path: dir.join(AUDIT_FILE), head: dir.join(AUDIT_HEAD_FILE) }
    }

    fn last_record(&self) -> Option<(u64, String)> {
        let text = std::fs::read_to_string(&self.path).ok()?;
        let last = text.lines().rev().find(|l| !l.trim().is_empty())?;
        let r: Record = serde_json::from_str(last).ok()?;
        Some((r.seq, r.mac))
    }

    /// Whether the head file authenticates the current end of the log.
    fn head_consistent(&self, key: &LocalKey, last: Option<&(u64, String)>) -> bool {
        let head: Option<Head> = std::fs::read(&self.head).ok().and_then(|b| serde_json::from_slice(&b).ok());
        match (head, last) {
            (None, None) => true,
            (Some(h), Some((seq, mac))) => h.mac == head_mac(key, h.seq, &h.last) && h.seq == *seq && &h.last == mac,
            _ => false,
        }
    }

    /// Appends events, chaining onto the last record on disk.
    ///
    /// The head is verified first. If it does not authenticate the current
    /// end of the log (truncation, deletion, replacement), a `Tampered`
    /// record is written before the new events, so re-MACing the head can
    /// never hide the damage. A corrupt record does not stop logging.
    pub fn append(&self, key: &LocalKey, events: &[AuditEvent]) -> std::io::Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let last = self.last_record();
        let mut all = Vec::with_capacity(events.len() + 1);
        if !self.head_consistent(key, last.as_ref()) {
            all.push(AuditEvent {
                at: events[0].at,
                request_id: None,
                requester: None,
                operation: None,
                outcome: passgate_domain::AuditOutcome::Tampered {
                    what: "audit log end does not match its authenticated head (truncated or replaced)".into(),
                },
            });
        }
        all.extend_from_slice(events);
        let (mut seq, mut prev) = last.map_or((0, GENESIS.to_owned()), |(s, m)| (s + 1, m));
        for event in &all {
            let mac = record_mac(key, seq, &prev, event);
            let rec = Record { seq, event: event.clone(), prev: prev.clone(), mac: mac.clone() };
            append_line(&self.path, &serde_json::to_string(&rec).expect("serializes"))?;
            prev = mac;
            seq += 1;
        }
        let head = Head { seq: seq - 1, mac: head_mac(key, seq - 1, &prev), last: prev };
        write_atomic(&self.head, &serde_json::to_vec(&head).expect("serializes"))
    }

    /// Verifies the whole chain and the head; renders every record.
    pub fn verify(&self, key: &LocalKey) -> Verified {
        let mut lines = Vec::new();
        let text = std::fs::read_to_string(&self.path).unwrap_or_default();
        let mut problem = None;
        let mut prev = GENESIS.to_owned();
        let mut expect_seq = 0u64;
        for (n, line) in text.lines().enumerate() {
            let Ok(r) = serde_json::from_str::<Record>(line) else {
                problem.get_or_insert(format!("line {}: unreadable record", n + 1));
                continue;
            };
            if r.seq != expect_seq || r.prev != prev {
                problem
                    .get_or_insert(format!("record {}: chain broken (deleted, inserted or reordered records)", r.seq));
            }
            if record_mac(key, r.seq, &r.prev, &r.event) != r.mac {
                problem.get_or_insert(format!("record {}: authentication failed (modified)", r.seq));
            }
            lines.push(render(&r));
            prev = r.mac;
            expect_seq = r.seq + 1;
        }
        let head: Option<Head> = std::fs::read(&self.head).ok().and_then(|b| serde_json::from_slice(&b).ok());
        match head {
            Some(h) if h.mac == head_mac(key, h.seq, &h.last) => {
                if lines.is_empty() || h.last != prev || h.seq + 1 != expect_seq {
                    problem.get_or_insert("log was truncated or replaced (head mismatch)".to_owned());
                }
            }
            Some(_) => {
                problem.get_or_insert("audit head authentication failed".to_owned());
            }
            None if !lines.is_empty() => {
                problem.get_or_insert("audit head missing".to_owned());
            }
            None => {}
        }
        Verified { lines, problem }
    }

    /// Deletes the log (logout).
    pub fn wipe(&self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(&self.head);
    }
}

fn render(r: &Record) -> String {
    let e = &r.event;
    let outcome = serde_json::to_string(&e.outcome).unwrap_or_default();
    format!(
        "#{} at={} req={} outcome={} op={} by={}",
        r.seq,
        e.at.0,
        e.request_id.map_or_else(|| "-".to_owned(), |i| i.to_string()),
        outcome,
        e.operation.as_deref().unwrap_or("-"),
        e.requester.as_deref().unwrap_or("-"),
    )
}

#[cfg(test)]
mod tests {
    use passgate_domain::{AllowVia, AuditOutcome, DenyReason, Timestamp};

    use super::*;

    fn ev(i: u64) -> AuditEvent {
        AuditEvent {
            at: Timestamp(i),
            request_id: Some(i),
            requester: Some("/bin/sh (pid 1)".into()),
            operation: Some(format!("read pass://V/I{i}/password")),
            outcome: if i.is_multiple_of(2) {
                AuditOutcome::Allowed { via: AllowVia::Fresh }
            } else {
                AuditOutcome::Denied { reason: DenyReason::NotApproved }
            },
        }
    }

    fn setup() -> (tempfile::TempDir, AuditLog, LocalKey) {
        let d = tempfile::tempdir().unwrap();
        let log = AuditLog::new(d.path());
        let k = LocalKey::generate();
        log.append(&k, &[ev(0), ev(1), ev(2)]).unwrap();
        log.append(&k, &[ev(3)]).unwrap();
        (d, log, k)
    }

    fn rewrite(d: &tempfile::TempDir, f: impl FnOnce(Vec<String>) -> Vec<String>) {
        let p = d.path().join(AUDIT_FILE);
        let lines: Vec<String> = std::fs::read_to_string(&p).unwrap().lines().map(str::to_owned).collect();
        std::fs::write(&p, f(lines).join("\n") + "\n").unwrap();
    }

    #[test]
    fn intact_chain_verifies() {
        let (_d, log, k) = setup();
        let v = log.verify(&k);
        assert_eq!(v.problem, None);
        assert_eq!(v.lines.len(), 4);
        assert!(v.lines[3].starts_with("#3 "));
        assert!(log.verify(&LocalKey::generate()).problem.is_some(), "other key cannot verify");
    }

    #[test]
    fn inv12_audit_chain_detects_modification() {
        let (d, log, k) = setup();
        rewrite(&d, |mut l| {
            l[1] = l[1].replace("NotApproved", "Timeout");
            l
        });
        assert!(log.verify(&k).problem.unwrap().contains("record 1"));
    }

    #[test]
    fn inv12_audit_chain_detects_deletion() {
        let (d, log, k) = setup();
        rewrite(&d, |mut l| {
            l.remove(1);
            l
        });
        assert!(log.verify(&k).problem.unwrap().contains("chain broken"));
    }

    #[test]
    fn inv12_audit_chain_detects_reordering() {
        let (d, log, k) = setup();
        rewrite(&d, |mut l| {
            l.swap(1, 2);
            l
        });
        assert!(log.verify(&k).problem.unwrap().contains("chain broken"));
    }

    #[test]
    fn inv12_audit_chain_detects_truncation() {
        let (d, log, k) = setup();
        rewrite(&d, |mut l| {
            l.pop();
            l
        });
        assert!(log.verify(&k).problem.unwrap().contains("truncated"));
        std::fs::remove_file(d.path().join(AUDIT_HEAD_FILE)).unwrap();
        assert!(log.verify(&k).problem.is_some());
    }

    #[test]
    fn inv12_truncation_stays_visible_after_more_appends() {
        let (d, log, k) = setup();
        rewrite(&d, |mut l| {
            l.pop();
            l
        });
        log.append(&k, &[ev(10)]).unwrap();
        let v = log.verify(&k);
        assert!(v.lines.iter().any(|l| l.contains("Tampered")), "{:?}", v.lines);
        std::fs::remove_file(d.path().join(AUDIT_FILE)).unwrap();
        log.append(&k, &[ev(11)]).unwrap();
        assert!(log.verify(&k).lines[0].contains("Tampered"), "deleted log with existing head is recorded");
    }

    #[test]
    fn logging_continues_after_tampering() {
        let (d, log, k) = setup();
        std::fs::write(d.path().join(AUDIT_FILE), "junk\n").unwrap();
        log.append(&k, &[ev(9)]).unwrap();
        let v = log.verify(&k);
        assert!(v.problem.is_some());
        assert_eq!(v.lines.len(), 2, "tamper record plus the new event");
        assert!(v.lines[0].contains("Tampered"));
    }
}
