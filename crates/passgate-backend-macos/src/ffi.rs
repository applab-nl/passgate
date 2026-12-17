// SPDX-License-Identifier: GPL-3.0-or-later
//! Thin, safe wrappers around the C and Core Foundation calls this crate
//! needs. Every `unsafe` block of the crate that is not specific to one
//! feature lives here.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::path::PathBuf;
use std::ptr::NonNull;

use objc2_core_foundation::{CFBoolean, CFData, CFDictionary, CFError, CFNumber, CFRetained, CFString, CFType};
use objc2_security::SecKeyAlgorithm;

/// `OSStatus` value for success.
pub(crate) const ERR_SEC_SUCCESS: i32 = 0;
/// `errSecItemNotFound`.
pub(crate) const ERR_SEC_ITEM_NOT_FOUND: i32 = -25_300;

/// A kernel audit token (`audit_token_t`): eight 32-bit words.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AuditToken {
    val: [u32; 8],
}

#[allow(unsafe_code)]
// SAFETY: these libbsm accessors take the token by value, have no
// preconditions and only read its fields, so declaring them `safe` is sound.
// The signatures match <bsm/libbsm.h>.
#[link(name = "bsm", kind = "dylib")]
unsafe extern "C" {
    safe fn audit_token_to_pid(token: AuditToken) -> libc::pid_t;
    safe fn audit_token_to_pidversion(token: AuditToken) -> libc::c_int;
    safe fn audit_token_to_euid(token: AuditToken) -> libc::uid_t;
}

impl AuditToken {
    /// Process id recorded by the kernel.
    pub(crate) fn pid(self) -> i32 {
        audit_token_to_pid(self)
    }

    /// pidversion recorded by the kernel (changes on every exec/fork that
    /// reuses a pid, so pid + pidversion names exactly one process image).
    pub(crate) fn pid_version(self) -> i32 {
        audit_token_to_pidversion(self)
    }

    /// Effective uid of the peer.
    pub(crate) fn euid(self) -> u32 {
        audit_token_to_euid(self)
    }

    /// The token as bytes, for `kSecGuestAttributeAudit`.
    pub(crate) fn to_cf_data(self) -> CFRetained<CFData> {
        let bytes: Vec<u8> = self.val.iter().flat_map(|v| v.to_ne_bytes()).collect();
        CFData::from_bytes(&bytes)
    }
}

/// The audit token of the process on the other end of a connected Unix
/// socket, from the kernel (`LOCAL_PEERTOKEN`). Cannot be forged by the peer.
pub(crate) fn peer_audit_token(fd: BorrowedFd<'_>) -> io::Result<AuditToken> {
    let mut token = AuditToken::default();
    let expected = libc::socklen_t::try_from(size_of::<AuditToken>()).map_err(io::Error::other)?;
    let mut len = expected;
    #[allow(unsafe_code)]
    // SAFETY: `fd` is a valid open descriptor for the duration of the call
    // (BorrowedFd), the out pointer refers to a live `AuditToken` of `len`
    // bytes, and `len` is a valid in/out length pointer.
    let rc = unsafe {
        libc::getsockopt(fd.as_raw_fd(), libc::SOL_LOCAL, libc::LOCAL_PEERTOKEN, (&raw mut token).cast(), &raw mut len)
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len != expected {
        return Err(io::Error::other("short audit token"));
    }
    Ok(token)
}

/// `struct proc_uniqidentifierinfo` from `<sys/proc_info.h>`
/// (`PROC_PIDUNIQIDENTIFIERINFO`, flavor 17). Not exported by `libc`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct UniqIdentifierInfo {
    /// UUID of the main executable.
    pub uuid: [u8; 16],
    /// 64-bit id unique for the boot session (never reused).
    pub unique_id: u64,
    /// `unique_id` of the process that created this one (not updated on
    /// reparenting).
    pub parent_unique_id: u64,
    /// pidversion of this process.
    pub id_version: i32,
    /// pidversion of the original parent.
    pub orig_parent_id_version: i32,
    reserved2: u64,
    reserved3: u64,
}

const PROC_PIDUNIQIDENTIFIERINFO: libc::c_int = 17;

fn proc_pidinfo_into<T: Copy>(pid: i32, flavor: libc::c_int, out: &mut T) -> io::Result<()> {
    let size = libc::c_int::try_from(size_of::<T>()).map_err(io::Error::other)?;
    #[allow(unsafe_code)]
    // SAFETY: `out` is a live, exclusively borrowed buffer of `size` bytes;
    // the kernel writes at most `size` bytes into it. All callers use plain
    // C structs for which any byte pattern is valid.
    let n = unsafe { libc::proc_pidinfo(pid, flavor, 0, std::ptr::from_mut(out).cast(), size) };
    if n == size {
        Ok(())
    } else if n <= 0 {
        Err(io::Error::last_os_error())
    } else {
        Err(io::Error::other("short proc_pidinfo result"))
    }
}

/// Unique identifiers (incl. pidversion) of `pid`.
pub(crate) fn uniq_info(pid: i32) -> io::Result<UniqIdentifierInfo> {
    let mut info = UniqIdentifierInfo::default();
    proc_pidinfo_into(pid, PROC_PIDUNIQIDENTIFIERINFO, &mut info)?;
    Ok(info)
}

/// Parent pid and short name (`PROC_PIDT_SHORTBSDINFO`, allowed for
/// processes of any user, unlike `PROC_PIDTBSDINFO`).
pub(crate) fn short_info(pid: i32) -> io::Result<(i32, String)> {
    #[allow(unsafe_code)]
    // SAFETY: `proc_bsdshortinfo` is a plain C struct of integers and a char
    // array, for which the all-zero bit pattern is valid.
    let mut info: libc::proc_bsdshortinfo = unsafe { std::mem::zeroed() };
    proc_pidinfo_into(pid, libc::PROC_PIDT_SHORTBSDINFO, &mut info)?;
    if i64::from(info.pbsi_pid) != i64::from(pid) {
        return Err(io::Error::other("proc_pidinfo returned another process"));
    }
    let comm: Vec<u8> = info.pbsi_comm.iter().take_while(|c| **c != 0).map(|c| c.to_ne_bytes()[0]).collect();
    let parent = i32::try_from(info.pbsi_ppid).map_err(io::Error::other)?;
    Ok((parent, String::from_utf8_lossy(&comm).into_owned()))
}

/// Absolute executable path of `pid` (`proc_pidpath`).
pub(crate) fn pid_path(pid: i32) -> io::Result<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut buf = vec![0u8; usize::try_from(libc::PROC_PIDPATHINFO_MAXSIZE).map_err(io::Error::other)?];
    let cap = u32::try_from(buf.len()).map_err(io::Error::other)?;
    #[allow(unsafe_code)]
    // SAFETY: `buf` is a live buffer of `cap` bytes; the kernel writes at
    // most `cap` bytes and returns the length written.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), cap) };
    let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
    if n == 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(n);
    Ok(PathBuf::from(std::ffi::OsStr::from_bytes(&buf)))
}

/// Builds an immutable `CFDictionary` from key/value pairs.
pub(crate) fn dict(pairs: &[(&CFType, &CFType)]) -> CFRetained<CFDictionary<CFType, CFType>> {
    let keys: Vec<&CFType> = pairs.iter().map(|(k, _)| *k).collect();
    let values: Vec<&CFType> = pairs.iter().map(|(_, v)| *v).collect();
    CFDictionary::from_slices(&keys, &values)
}

/// `kCFBooleanTrue` as a `CFType`.
pub(crate) fn cf_true() -> &'static CFType {
    CFBoolean::new(true)
}

/// A `CFNumber` holding `v`.
pub(crate) fn cf_i32(v: i32) -> CFRetained<CFNumber> {
    CFNumber::new_i32(v)
}

/// Reads a string value from an untyped `CFDictionary`.
pub(crate) fn dict_string(d: &CFDictionary, key: &CFString) -> Option<String> {
    #[allow(unsafe_code)]
    // SAFETY: every key of the dictionaries passed here (Security framework
    // results) is a CFString and every value a CFType; the value type is
    // checked with a downcast below.
    let d: &CFDictionary<CFString, CFType> = unsafe { d.cast_unchecked() };
    d.get(key)?.downcast::<CFString>().ok().map(|s| s.to_string())
}

/// Reads an integer value from an untyped `CFDictionary`.
pub(crate) fn dict_i64(d: &CFDictionary, key: &CFString) -> Option<i64> {
    #[allow(unsafe_code)]
    // SAFETY: as in `dict_string`.
    let d: &CFDictionary<CFString, CFType> = unsafe { d.cast_unchecked() };
    d.get(key)?.downcast::<CFNumber>().ok()?.as_i64()
}

/// Takes ownership of a `CFErrorRef` out-parameter (+1 reference) and
/// returns its domain and code. Never includes the description, which could
/// echo data.
pub(crate) fn take_cf_error(err: *mut CFError) -> Option<(String, isize)> {
    let err = NonNull::new(err)?;
    #[allow(unsafe_code)]
    // SAFETY: Security framework "Create" functions return the error with a
    // +1 retain count that the caller owns; we take it exactly once.
    let err = unsafe { CFRetained::from_raw(err) };
    let domain = err.domain().map(|d| d.to_string()).unwrap_or_default();
    Some((domain, err.code()))
}

/// Constants exported by Security.framework.
#[allow(clippy::struct_field_names)]
pub(crate) struct SecConsts {
    pub class: &'static CFString,
    pub class_key: &'static CFString,
    pub class_generic_password: &'static CFString,
    pub service: &'static CFString,
    pub account: &'static CFString,
    pub return_data: &'static CFString,
    pub value_data: &'static CFString,
    pub accessible: &'static CFString,
    pub key_type: &'static CFString,
    pub key_type_ec: &'static CFString,
    pub key_size: &'static CFString,
    pub token_id: &'static CFString,
    pub token_id_se: &'static CFString,
    pub private_key_attrs: &'static CFString,
    pub is_permanent: &'static CFString,
    pub application_tag: &'static CFString,
    pub access_control: &'static CFString,
    pub access_group: &'static CFString,
    pub data_protection: &'static CFString,
    pub key_class: &'static CFString,
    pub key_class_private: &'static CFString,
    pub return_ref: &'static CFString,
    pub match_limit: &'static CFString,
    pub match_limit_one: &'static CFString,
    pub auth_context: &'static CFString,
    pub accessible_this_device: &'static CFString,
    pub ecies: &'static SecKeyAlgorithm,
    pub guest_pid: &'static CFString,
    pub guest_audit: &'static CFString,
    pub info_identifier: &'static CFString,
    pub info_team: &'static CFString,
    pub info_flags: &'static CFString,
}

/// Loads the Security.framework constants.
pub(crate) fn sec() -> SecConsts {
    use objc2_security as s;
    #[allow(unsafe_code)]
    // SAFETY: these are immutable `extern` statics exported by
    // Security.framework, which the dynamic linker binds and initialises
    // before `main`; reading them has no other precondition.
    unsafe {
        SecConsts {
            class: s::kSecClass,
            class_key: s::kSecClassKey,
            class_generic_password: s::kSecClassGenericPassword,
            service: s::kSecAttrService,
            account: s::kSecAttrAccount,
            return_data: s::kSecReturnData,
            value_data: s::kSecValueData,
            accessible: s::kSecAttrAccessible,
            key_type: s::kSecAttrKeyType,
            key_type_ec: s::kSecAttrKeyTypeECSECPrimeRandom,
            key_size: s::kSecAttrKeySizeInBits,
            token_id: s::kSecAttrTokenID,
            token_id_se: s::kSecAttrTokenIDSecureEnclave,
            private_key_attrs: s::kSecPrivateKeyAttrs,
            is_permanent: s::kSecAttrIsPermanent,
            application_tag: s::kSecAttrApplicationTag,
            access_control: s::kSecAttrAccessControl,
            access_group: s::kSecAttrAccessGroup,
            data_protection: s::kSecUseDataProtectionKeychain,
            key_class: s::kSecAttrKeyClass,
            key_class_private: s::kSecAttrKeyClassPrivate,
            return_ref: s::kSecReturnRef,
            match_limit: s::kSecMatchLimit,
            match_limit_one: s::kSecMatchLimitOne,
            auth_context: s::kSecUseAuthenticationContext,
            accessible_this_device: s::kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            ecies: s::kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM,
            guest_pid: s::kSecGuestAttributePid,
            guest_audit: s::kSecGuestAttributeAudit,
            info_identifier: s::kSecCodeInfoIdentifier,
            info_team: s::kSecCodeInfoTeamIdentifier,
            info_flags: s::kSecCodeInfoFlags,
        }
    }
}

/// Real uid of this process.
pub(crate) fn current_uid() -> u32 {
    #[allow(unsafe_code)]
    // SAFETY: getuid(2) has no preconditions and cannot fail.
    unsafe {
        libc::getuid()
    }
}

/// Views any Core Foundation object as a `CFType`.
pub(crate) fn cf<T: AsRef<CFType> + ?Sized>(x: &T) -> &CFType {
    x.as_ref()
}
