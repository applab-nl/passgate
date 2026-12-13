// SPDX-License-Identifier: GPL-3.0-or-later
//! Default locations shared by `pgate` and `pgated`.

use std::path::PathBuf;

use passgate_domain::naming;

/// Default state directory: `~/Library/Application Support/Passgate` on
/// macOS, `$XDG_DATA_HOME/passgate` (or `~/.local/share/passgate`) elsewhere.
pub fn default_state_dir() -> Option<PathBuf> {
    let home = std::env::home_dir()?;
    if cfg!(target_os = "macos") {
        Some(home.join("Library/Application Support").join(naming::STATE_DIR_NAME))
    } else {
        let base = std::env::var_os("XDG_DATA_HOME").map_or_else(|| home.join(".local/share"), PathBuf::from);
        Some(base.join("passgate"))
    }
}

/// Default socket path.
pub fn default_socket() -> Option<PathBuf> {
    default_state_dir().map(|d| d.join(naming::SOCKET_FILE_NAME))
}
