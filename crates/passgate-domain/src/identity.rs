// SPDX-License-Identifier: GPL-3.0-or-later
//! Identity of the process that asked for access (D10, section 6.3).
//!
//! The requester is the caller of `pgate` (its parent process), because
//! `pgate` itself lives for one request only.

use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::sanitize::escape_for_display;

/// Code-signing status of an executable.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CodeSignature {
    /// An Apple platform binary. Only a platform backend may produce this,
    /// after the code satisfied the `anchor apple` requirement.
    Apple {
        /// Code-signing identifier (for example `com.apple.zsh`).
        signing_id: String,
    },
    /// Validly signed by a Developer ID team. A `Signed` value with an empty
    /// `team_id` is malformed and is shown as unsigned.
    Signed {
        /// Apple team identifier.
        team_id: String,
        /// Code-signing identifier.
        signing_id: String,
    },
    /// Not signed, ad-hoc signed or the signature is invalid.
    Unsigned,
}

impl fmt::Display for CodeSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Apple { signing_id } => write!(f, "signed by Apple: {}", escape_for_display(signing_id)),
            Self::Signed { team_id, .. } if team_id.is_empty() => f.write_str("unsigned (no team id)"),
            Self::Signed { team_id, signing_id } => {
                write!(f, "signed {} ({})", escape_for_display(signing_id), escape_for_display(team_id))
            }
            Self::Unsigned => f.write_str("unsigned"),
        }
    }
}

/// Short description of an ancestor process, for display only.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessSummary {
    /// Process id.
    pub pid: u32,
    /// Short name (executable file name).
    pub name: String,
}

/// Full identity of a requesting process, established by the daemon from the
/// socket peer (never from anything the client claims).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessIdentity {
    /// Process id of the requester.
    pub pid: u32,
    /// pidversion (macOS) or start time (Linux); protects against pid reuse.
    pub pid_version: u64,
    /// Absolute path of the requester's executable.
    pub executable: PathBuf,
    /// Code-signing status of the requester.
    pub code_signature: CodeSignature,
    /// Ancestors, nearest first (parent of the requester first), at most 8.
    pub ancestors: Vec<ProcessSummary>,
}

/// The part of an identity that grants are bound to (INV-4).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RequesterKey {
    /// Process id.
    pub pid: u32,
    /// pidversion or start time.
    pub pid_version: u64,
    /// Executable path.
    pub executable: PathBuf,
}

/// Maximum number of ancestors kept for display.
pub const MAX_ANCESTORS: usize = 8;
/// Upper bound on how far a backend walks up the process tree (a guard
/// against cycles; real chains are far shorter).
pub const MAX_ANCESTOR_WALK: usize = 1024;
/// Pid of the entry that stands in for ancestors left out of the middle of a
/// long chain (see [`keep_chain_ends`]). No walked ancestor has pid 0.
pub const ELIDED_PID: u32 = 0;

/// Shortens a full ancestor chain (nearest first) to at most
/// [`MAX_ANCESTORS`] entries. It keeps both ends: the nearest ancestors, and
/// the farthest ones, which hold the real origin (such as `Terminal`). A
/// requester cannot push its origin out of view by starting a few wrapper
/// processes first. The left-out middle becomes one [`ELIDED_PID`] entry.
pub fn keep_chain_ends(mut chain: Vec<ProcessSummary>) -> Vec<ProcessSummary> {
    if chain.len() <= MAX_ANCESTORS {
        return chain;
    }
    let near = (MAX_ANCESTORS - 1) / 2;
    let far = MAX_ANCESTORS - 1 - near;
    let tail = chain.split_off(chain.len() - far);
    chain.truncate(near);
    chain.push(ProcessSummary { pid: ELIDED_PID, name: "…".into() });
    chain.extend(tail);
    chain
}

impl ProcessIdentity {
    /// The key used to match grants: pid, pid version and executable.
    pub fn requester_key(&self) -> RequesterKey {
        RequesterKey { pid: self.pid, pid_version: self.pid_version, executable: self.executable.clone() }
    }

    /// Short name of the requester executable.
    pub fn name(&self) -> String {
        self.executable
            .file_name()
            .map_or_else(|| self.executable.display().to_string(), |n| n.to_string_lossy().into_owned())
    }

    /// Chain such as `bash <- claude <- zsh <- Terminal`, starting with the
    /// requester itself.
    pub fn chain(&self) -> String {
        std::iter::once(self.name())
            .map(|n| escape_for_display(&n))
            .chain(
                self.ancestors
                    .iter()
                    .take(MAX_ANCESTORS)
                    .map(|a| if a.pid == ELIDED_PID { "…".to_owned() } else { escape_for_display(&a.name) }),
            )
            .collect::<Vec<_>>()
            .join(" <- ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> ProcessIdentity {
        ProcessIdentity {
            pid: 10,
            pid_version: 3,
            executable: PathBuf::from("/bin/bash"),
            code_signature: CodeSignature::Apple { signing_id: "com.apple.bash".into() },
            ancestors: vec![
                ProcessSummary { pid: 9, name: "claude".into() },
                ProcessSummary { pid: 8, name: "zsh".into() },
                ProcessSummary { pid: 7, name: "Terminal".into() },
            ],
        }
    }

    #[test]
    fn chain_lists_requester_first() {
        assert_eq!(id().chain(), "bash <- claude <- zsh <- Terminal");
    }

    #[test]
    fn signature_display() {
        assert_eq!(id().code_signature.to_string(), "signed by Apple: com.apple.bash");
        let s = CodeSignature::Signed { team_id: "ABCDE12345".into(), signing_id: "com.x".into() };
        assert_eq!(s.to_string(), "signed com.x (ABCDE12345)");
        assert_eq!(CodeSignature::Unsigned.to_string(), "unsigned");
    }

    #[test]
    fn key_and_name() {
        let k = id().requester_key();
        assert_eq!((k.pid, k.pid_version), (10, 3));
        assert_eq!(id().name(), "bash");
        let root = ProcessIdentity { executable: PathBuf::from("/"), ..id() };
        assert_eq!(root.name(), "/");
    }
}
