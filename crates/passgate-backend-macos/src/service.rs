// SPDX-License-Identifier: GPL-3.0-or-later
//! Launch agent registration through `SMAppService` (ADR 0007).
//!
//! The agent plist lives inside the signed bundle at
//! `Contents/Library/LaunchAgents/`. Registering it through the app (rather
//! than writing a plist to `~/Library/LaunchAgents`) makes macOS attribute
//! the background item to Passgate.app instead of the signing certificate's
//! name, and keeps the plist covered by the code signature.
//!
//! These calls use the *main bundle* of the calling process, so they only
//! work when run as `Passgate.app/Contents/MacOS/pgated`.

use objc2_foundation::NSString;
use objc2_service_management::{SMAppService, SMAppServiceStatus};

/// File name of the agent plist inside `Contents/Library/LaunchAgents/`
/// (`<bundle id>.plist`; checked against `naming::BUNDLE_ID` by a test).
pub const AGENT_PLIST: &str = "nl.applab.passgate.plist";

/// Registration state of the background agent, as macOS reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentStatus {
    /// Not registered.
    NotRegistered,
    /// Registered and allowed to run.
    Enabled,
    /// Registered, but the user must allow it in Login Items & Extensions.
    RequiresApproval,
    /// macOS cannot find the plist in the bundle (not run from the app?).
    NotFound,
    /// A status this build does not know.
    Unknown(isize),
}

impl std::fmt::Display for AgentStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotRegistered => f.write_str("not registered"),
            Self::Enabled => f.write_str("enabled"),
            Self::RequiresApproval => {
                f.write_str("requires approval in System Settings > General > Login Items & Extensions")
            }
            Self::NotFound => f.write_str("agent plist not found in the app bundle"),
            Self::Unknown(n) => write!(f, "unknown status {n}"),
        }
    }
}

fn service() -> objc2::rc::Retained<SMAppService> {
    let name = NSString::from_str(AGENT_PLIST);
    // SAFETY: `name` is a valid NSString for the duration of the call; the
    // class method only reads it and returns a retained object.
    #[allow(unsafe_code)]
    unsafe {
        SMAppService::agentServiceWithPlistName(&name)
    }
}

fn status_of(service: &SMAppService) -> AgentStatus {
    // SAFETY: `service` is a valid, retained SMAppService.
    #[allow(unsafe_code)]
    let s = unsafe { service.status() };
    match s {
        SMAppServiceStatus::NotRegistered => AgentStatus::NotRegistered,
        SMAppServiceStatus::Enabled => AgentStatus::Enabled,
        SMAppServiceStatus::RequiresApproval => AgentStatus::RequiresApproval,
        SMAppServiceStatus::NotFound => AgentStatus::NotFound,
        other => AgentStatus::Unknown(other.0),
    }
}

/// Current registration state of the agent.
pub fn agent_status() -> AgentStatus {
    status_of(&service())
}

fn describe(e: &objc2_foundation::NSError) -> String {
    format!("{} (code {})", e.localizedDescription(), e.code())
}

/// Registers (or re-registers, to pick up a new bundle) the agent. launchd
/// starts it immediately because the plist has `RunAtLoad`.
pub fn register_agent() -> Result<AgentStatus, String> {
    let svc = service();
    if matches!(status_of(&svc), AgentStatus::Enabled | AgentStatus::RequiresApproval) {
        // SAFETY: valid retained service; synchronous call.
        #[allow(unsafe_code)]
        unsafe { svc.unregisterAndReturnError() }.map_err(|e| format!("unregistering old agent: {}", describe(&e)))?;
    }
    // SAFETY: valid retained service; synchronous call.
    #[allow(unsafe_code)]
    unsafe { svc.registerAndReturnError() }.map_err(|e| format!("registering agent: {}", describe(&e)))?;
    Ok(status_of(&svc))
}

/// Unregisters the agent; launchd stops it.
pub fn unregister_agent() -> Result<(), String> {
    let svc = service();
    if status_of(&svc) == AgentStatus::NotRegistered {
        return Ok(());
    }
    // SAFETY: valid retained service; synchronous call.
    #[allow(unsafe_code)]
    unsafe { svc.unregisterAndReturnError() }.map_err(|e| format!("unregistering agent: {}", describe(&e)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use passgate_domain::naming::BUNDLE_ID;

    #[test]
    fn plist_name_matches_bundle_id() {
        assert_eq!(AGENT_PLIST, format!("{BUNDLE_ID}.plist"));
    }

    #[test]
    fn status_outside_the_bundle_is_not_enabled() {
        // A test binary has no Contents/Library/LaunchAgents: never Enabled.
        assert_ne!(agent_status(), AgentStatus::Enabled);
    }
}
