// SPDX-License-Identifier: GPL-3.0-or-later
//! Code-signing checks: the requester's signature (INV-6), the daemon's
//! identity as seen by `pgate` (INV-8) and by itself at startup.

use std::ptr::{self, NonNull};

use objc2_core_foundation::{CFDictionary, CFRetained, CFString};
use objc2_security::{
    SecCSFlags, SecCode, SecCodeSignatureFlags, SecRequirement, SecStaticCode, kSecCSSigningInformation,
};
use passgate_backend_api::{DaemonVerifier, PeerInfo, VerifyError};
use passgate_domain::CodeSignature;
use passgate_domain::naming::DAEMON_SIGNING_ID;

use crate::ffi::{self, AuditToken, ERR_SEC_SUCCESS, cf};

/// Requirement that can never be satisfied; used when the configured team
/// id is malformed so that verification fails closed (INV-11).
pub(crate) const NEVER: &str = "never";

/// Whether `team_id` looks like an Apple team identifier (ten upper-case
/// ASCII letters or digits). Anything else is rejected before it can be
/// spliced into a requirement string.
pub fn is_valid_team_id(team_id: &str) -> bool {
    team_id.len() == 10 && team_id.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// The designated requirement of the genuine daemon (INV-3, INV-8): signed
/// through Apple's CA by the Passgate team, with the daemon's identifier.
/// Errors if `team_id` is malformed, so nothing can be injected.
pub fn daemon_requirement(team_id: &str) -> Result<String, String> {
    if !is_valid_team_id(team_id) {
        return Err("team id must be ten upper-case letters or digits".into());
    }
    Ok(format!(
        "anchor apple generic and certificate leaf[subject.OU] = \"{team_id}\" and identifier \"{DAEMON_SIGNING_ID}\""
    ))
}

fn requirement(text: &str) -> Result<CFRetained<SecRequirement>, String> {
    let text = CFString::from_str(text);
    let mut out: *mut SecRequirement = ptr::null_mut();
    #[allow(unsafe_code)]
    // SAFETY: `text` is a valid CFString and `out` a valid out pointer.
    let st = unsafe { SecRequirement::create_with_string(&text, SecCSFlags::DefaultFlags, NonNull::from(&mut out)) };
    if st != ERR_SEC_SUCCESS {
        return Err(format!("invalid code requirement (OSStatus {st})"));
    }
    let out = NonNull::new(out).ok_or("no requirement returned")?;
    #[allow(unsafe_code)]
    // SAFETY: a "Create" function returned the object with +1 retain count,
    // which we take over exactly once.
    Ok(unsafe { CFRetained::from_raw(out) })
}

fn guest_code(attrs: &CFDictionary) -> Result<CFRetained<SecCode>, i32> {
    let mut out: *mut SecCode = ptr::null_mut();
    #[allow(unsafe_code)]
    // SAFETY: `attrs` is a valid dictionary with CFString keys and the value
    // types documented for those keys; `out` is a valid out pointer.
    let st = unsafe {
        SecCode::copy_guest_with_attributes(None, Some(attrs), SecCSFlags::DefaultFlags, NonNull::from(&mut out))
    };
    if st != ERR_SEC_SUCCESS {
        return Err(st);
    }
    let out = NonNull::new(out).ok_or(-1)?;
    #[allow(unsafe_code)]
    // SAFETY: "Copy" function, +1 retain count taken over exactly once.
    Ok(unsafe { CFRetained::from_raw(out) })
}

/// The running code identified by `pid`. Racy on its own against pid reuse;
/// callers re-check the pidversion afterwards.
fn code_for_pid(pid: i32) -> Result<CFRetained<SecCode>, i32> {
    let c = ffi::sec();
    let pid = ffi::cf_i32(pid);
    guest_code(ffi::dict(&[(cf(c.guest_pid), cf(&*pid))]).as_opaque())
}

/// The running code identified by an audit token (pid + pidversion, so not
/// subject to pid reuse).
fn code_for_token(token: AuditToken) -> Result<CFRetained<SecCode>, i32> {
    let c = ffi::sec();
    let data = token.to_cf_data();
    guest_code(ffi::dict(&[(cf(c.guest_audit), cf(&*data))]).as_opaque())
}

fn check(code: &SecCode, req: Option<&SecRequirement>) -> i32 {
    #[allow(unsafe_code)]
    // SAFETY: `code` and `req` are valid, retained objects.
    unsafe {
        code.check_validity(SecCSFlags::DefaultFlags, req)
    }
}

fn satisfies(code: &SecCode, req: &str) -> bool {
    requirement(req).is_ok_and(|r| check(code, Some(&r)) == ERR_SEC_SUCCESS)
}

fn signing_info(code: &SecCode) -> Option<CFRetained<CFDictionary>> {
    #[allow(unsafe_code)]
    // SAFETY: a SecCodeRef is documented to be accepted wherever a
    // SecStaticCodeRef is (SecCode is a subtype of SecStaticCode in the CF
    // type hierarchy); passing the dynamic code makes the information
    // describe the running process rather than the file on disk.
    let as_static: &SecStaticCode = unsafe { &*ptr::from_ref(code).cast::<SecStaticCode>() };
    let mut out: *const CFDictionary = ptr::null();
    #[allow(unsafe_code)]
    // SAFETY: valid code object and out pointer.
    let st = unsafe {
        SecCode::copy_signing_information(as_static, SecCSFlags(kSecCSSigningInformation), NonNull::from(&mut out))
    };
    if st != ERR_SEC_SUCCESS {
        return None;
    }
    let out = NonNull::new(out.cast_mut())?;
    #[allow(unsafe_code)]
    // SAFETY: "Copy" function, +1 retain count taken over exactly once.
    Some(unsafe { CFRetained::from_raw(out) })
}

/// Classifies a running code object (INV-6). Fails towards `Unsigned`:
/// invalid, ad-hoc, or not chained to Apple's CA all count as unsigned.
/// `team_id` is empty only for code that satisfies `anchor apple`
/// (Apple's own platform binaries).
fn signature_of(code: &SecCode) -> CodeSignature {
    if check(code, None) != ERR_SEC_SUCCESS {
        return CodeSignature::Unsigned;
    }
    let Some(info) = signing_info(code) else { return CodeSignature::Unsigned };
    let c = ffi::sec();
    let flags = ffi::dict_i64(&info, c.info_flags).and_then(|f| u32::try_from(f).ok()).unwrap_or(0);
    if SecCodeSignatureFlags(flags).contains(SecCodeSignatureFlags::Adhoc) {
        return CodeSignature::Unsigned;
    }
    let Some(signing_id) = ffi::dict_string(&info, c.info_identifier).filter(|s| !s.is_empty()) else {
        return CodeSignature::Unsigned;
    };
    match ffi::dict_string(&info, c.info_team).filter(|t| !t.is_empty()) {
        Some(team_id) => {
            let req = format!("anchor apple generic and certificate leaf[subject.OU] = \"{team_id}\"");
            if is_valid_team_id(&team_id) && satisfies(code, &req) {
                CodeSignature::Signed { team_id, signing_id }
            } else {
                CodeSignature::Unsigned
            }
        }
        None if satisfies(code, "anchor apple") => CodeSignature::Signed { team_id: String::new(), signing_id },
        None => CodeSignature::Unsigned,
    }
}

/// Code signature of the running process `pid`. `Err` only when no code
/// object can be obtained at all (process gone); the caller denies then.
pub(crate) fn code_signature_for_pid(pid: i32) -> Result<CodeSignature, i32> {
    code_for_pid(pid).map(|code| signature_of(&code))
}

/// Verifies, in `pgate`, that the peer of the daemon socket is the genuine,
/// Apple-signed Passgate daemon of the configured team (INV-8). Uses the
/// kernel audit token of the peer, so a process cannot pass by forging its
/// pid, and a re-signed or ad-hoc signed binary never matches.
#[derive(Debug, Clone)]
pub struct MacDaemonVerifier {
    requirement: String,
}

impl MacDaemonVerifier {
    /// Builds the verifier for `team_id`. A malformed team id produces a
    /// verifier that rejects every peer (fail closed).
    pub fn new(team_id: &str) -> Self {
        Self { requirement: daemon_requirement(team_id).unwrap_or_else(|_| NEVER.to_owned()) }
    }

    /// The code requirement the peer must satisfy.
    pub fn requirement(&self) -> &str {
        &self.requirement
    }
}

impl DaemonVerifier for MacDaemonVerifier {
    fn verify(&self, peer: &PeerInfo<'_>) -> Result<(), VerifyError> {
        let me = ffi::current_uid();
        if peer.uid != me {
            return Err(VerifyError::WrongUser);
        }
        let token = ffi::peer_audit_token(peer.fd)
            .map_err(|e| VerifyError::Other(format!("cannot read the peer audit token: {e}")))?;
        if token.euid() != me {
            return Err(VerifyError::WrongUser);
        }
        if peer.pid.is_some_and(|p| p != token.pid()) {
            return Err(VerifyError::NotGenuine("peer pid does not match its audit token".into()));
        }
        let req = requirement(&self.requirement).map_err(VerifyError::Other)?;
        let code = code_for_token(token)
            .map_err(|st| VerifyError::NotGenuine(format!("cannot obtain the peer's code (OSStatus {st})")))?;
        match check(&code, Some(&req)) {
            ERR_SEC_SUCCESS => Ok(()),
            st => Err(VerifyError::NotGenuine(format!("code signature requirement not satisfied (OSStatus {st})"))),
        }
    }
}

/// Refuses (returns `Err`) unless the calling process is signed by Apple's
/// CA for `team_id` with the daemon identifier. The daemon calls this at
/// startup so a rebuilt or re-signed binary never runs as `pgated` (INV-3).
pub fn verify_own_signature(team_id: &str) -> Result<(), String> {
    let req = requirement(&daemon_requirement(team_id)?)?;
    let mut out: *mut SecCode = ptr::null_mut();
    #[allow(unsafe_code)]
    // SAFETY: valid out pointer.
    let st = unsafe { SecCode::copy_self(SecCSFlags::DefaultFlags, NonNull::from(&mut out)) };
    if st != ERR_SEC_SUCCESS {
        return Err(format!("cannot obtain own code object (OSStatus {st})"));
    }
    let out = NonNull::new(out).ok_or("no code object returned")?;
    #[allow(unsafe_code)]
    // SAFETY: "Copy" function, +1 retain count taken over exactly once.
    let code = unsafe { CFRetained::from_raw(out) };
    match check(&code, Some(&req)) {
        ERR_SEC_SUCCESS => Ok(()),
        st => Err(format!("this binary is not the genuine Passgate daemon (OSStatus {st})")),
    }
}
