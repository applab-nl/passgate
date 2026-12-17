// SPDX-License-Identifier: GPL-3.0-or-later
//! Secure Enclave key guard (INV-2, INV-3, INV-5; section 6.6).

use std::fs;
use std::io;
use std::ptr;
use std::sync::mpsc;

use block2::RcBlock;
use objc2::rc::Retained;
use objc2::runtime::Bool;
use objc2_core_foundation::{CFData, CFDictionary, CFError, CFRetained, CFString, CFType};
use objc2_foundation::{NSError, NSString};
use objc2_local_authentication::{LAAccessControlOperation, LAContext};
use objc2_security::{SecAccessControl, SecAccessControlCreateFlags, SecItemCopyMatching, SecItemDelete, SecKey};
use passgate_backend_api::key::LOCAL_KEY_LEN;
use passgate_backend_api::{KeyError, KeyGuard, LocalKey, PromptCancel};
use passgate_domain::ApprovalPrompt;
use zeroize::Zeroizing;

use crate::MacBackend;
use crate::ffi::{self, ERR_SEC_ITEM_NOT_FOUND, ERR_SEC_SUCCESS, cf};
use crate::fsutil::write_atomic;

/// File name of the wrapped local key inside the state directory.
pub const WRAPPED_FILE: &str = "local.key.wrapped";

/// Size of an ECIES (P-256, cofactor, variable IV, X9.63 SHA-256, AES-GCM)
/// ciphertext of a 32-byte key: 65-byte ephemeral point, 32 bytes of
/// ciphertext, 16-byte tag.
pub(crate) const WRAPPED_LEN: usize = 65 + LOCAL_KEY_LEN + 16;

const LA_DOMAIN: &str = "com.apple.LocalAuthentication";
const OSSTATUS_DOMAIN: &str = "NSOSStatusErrorDomain";
const TOKEN_DOMAIN: &str = "CryptoTokenKit";

/// Maps a Security, `LocalAuthentication` or `CryptoTokenKit` error to a
/// [`KeyError`]. Only domain and code are used, never descriptions, so no
/// data can leak into messages. Every outcome is a denial (INV-11).
pub(crate) fn map_key_error(domain: &str, code: isize, wrapped_exists: bool) -> KeyError {
    match (domain, code) {
        // LAError authenticationFailed, userCancel, userFallback,
        // systemCancel, appCancel; errSecUserCanceled; TKErrorCode
        // canceledByUser, authenticationFailed.
        (LA_DOMAIN, -1 | -2 | -3 | -4 | -9) | (OSSTATUS_DOMAIN, -128) | (TOKEN_DOMAIN, -4 | -5) => KeyError::Cancelled,
        (LA_DOMAIN, c) => KeyError::Backend(format!("biometric authentication unavailable (LAError {c})")),
        // errSecItemNotFound without a wrapped key: never enrolled.
        (OSSTATUS_DOMAIN, -25_300) if !wrapped_exists => KeyError::NotEnrolled,
        // errSecItemNotFound with a wrapped key on disk: the hardware key was
        // invalidated (biometry changed) or removed. errSecAuthFailed: the
        // key's biometric set no longer matches. TKErrorCode objectNotFound,
        // tokenNotFound.
        (OSSTATUS_DOMAIN, -25_300 | -25_293) | (TOKEN_DOMAIN, -6 | -7) => KeyError::Invalidated,
        // errSecParam, errSecDecode; TKErrorCode corruptedData, badParameter:
        // the blob does not decrypt.
        (OSSTATUS_DOMAIN, -50 | -26_275) | (TOKEN_DOMAIN, -3 | -8) => KeyError::Corrupt,
        (OSSTATUS_DOMAIN, -34_018) => {
            KeyError::Backend("missing keychain entitlement (errSecMissingEntitlement); unsigned build?".into())
        }
        (OSSTATUS_DOMAIN, c) => KeyError::Backend(format!("Security framework error (OSStatus {c})")),
        (d, c) => KeyError::Backend(format!("key operation failed ({d} {c})")),
    }
}

pub(crate) fn status_error(op: &str, st: i32) -> KeyError {
    match map_key_error(OSSTATUS_DOMAIN, st as isize, false) {
        KeyError::Backend(m) => KeyError::Backend(format!("{op}: {m}")),
        other => other,
    }
}

fn cf_error(op: &str, err: *mut CFError, wrapped_exists: bool) -> KeyError {
    match ffi::take_cf_error(err) {
        Some((domain, code)) => match map_key_error(&domain, code, wrapped_exists) {
            KeyError::Backend(m) => KeyError::Backend(format!("{op}: {m}")),
            other => other,
        },
        None => KeyError::Backend(format!("{op}: failed without error")),
    }
}

fn io_error(op: &str, e: &io::Error) -> KeyError {
    KeyError::Backend(format!("{op}: {}", e.kind()))
}

/// A fresh `LAContext` showing `reason`, with no reuse of an earlier Touch
/// ID match (INV-5) and no passcode fallback button.
///
/// The context is invalidated when `cancel` is cancelled, which dismisses
/// its Touch ID dialog (INV-11). This is registered before the context is
/// returned, so a cancel that arrives before the dialog is shown leaves an
/// invalidated context whose evaluation fails at once.
pub(crate) fn fresh_context(reason: &str, cancel: &PromptCancel) -> Retained<LAContext> {
    let reason = NSString::from_str(reason);
    let empty = NSString::from_str("");
    #[allow(unsafe_code)]
    // SAFETY: plain Objective-C message sends on a freshly created, owned
    // LAContext with valid NSString arguments.
    let ctx = unsafe {
        let ctx = LAContext::new();
        ctx.setLocalizedReason(&reason);
        ctx.setTouchIDAuthenticationAllowableReuseDuration(0.0);
        ctx.setLocalizedFallbackTitle(Some(&empty));
        ctx
    };
    let canceller = Canceller(ctx.clone());
    cancel.on_cancel(move || canceller.invalidate());
    ctx
}

/// A reference to an `LAContext`, moved to whichever thread cancels the
/// prompt.
struct Canceller(Retained<LAContext>);

#[allow(unsafe_code)]
// SAFETY: `LAContext` is not a main-thread-only class, and the only thing
// done with it on the other thread is `invalidate`, which Apple documents
// as the way to end an evaluation that is in progress, that is, while
// another thread is blocked waiting for its reply; invalidating twice has
// no effect. Retain and release (cloning and dropping the `Retained`) are
// thread-safe for every Objective-C object.
unsafe impl Send for Canceller {}

impl Canceller {
    /// Ends the evaluation; the pending call fails with `LAErrorAppCancel`
    /// (or `LAErrorInvalidContext` if it had not started yet).
    // A method, not a field access in the closure: a closure that used
    // `self.0` directly would capture the non-`Send` field alone.
    fn invalidate(&self) {
        #[allow(unsafe_code)]
        // SAFETY: plain message send on a valid, retained LAContext; see the
        // `Send` impl above for why this is fine on any thread.
        unsafe {
            self.0.invalidate();
        }
    }
}

/// The operation the unwrap performs with the Secure Enclave key, for
/// `evaluateAccessControl`.
///
/// ECIES decryption with a Secure Enclave key is an ECDH key exchange inside
/// the enclave (the KDF and AES-GCM run in the Security framework). An access
/// control created with `privateKeyUsage` only has constraints for sign,
/// key exchange (`ock`), KEM decapsulation, attest and delete, not for
/// decrypt (`od`); `UseKeyDecrypt` is refused with "ACL operation is not
/// allowed: 'od'". See ADR 0014.
const UNWRAP_OPERATION: LAAccessControlOperation = LAAccessControlOperation::UseKeyKeyExchange;

/// The access control of the Secure Enclave key, read from the key itself so
/// it cannot drift from what `create_key` set.
fn key_access_control(key: &SecKey) -> Result<CFRetained<SecAccessControl>, KeyError> {
    let c = ffi::sec();
    #[allow(unsafe_code)]
    // SAFETY: `key` is a valid SecKey; "Copy" function, the returned
    // dictionary is owned by the `CFRetained`.
    let attrs = unsafe { key.attributes() }.ok_or_else(|| KeyError::Backend("no key attributes".into()))?;
    #[allow(unsafe_code)]
    // SAFETY: SecKeyCopyAttributes returns a dictionary keyed by CFString
    // attribute names with CFType values; the value type is checked with a
    // downcast below.
    let attrs: &CFDictionary<CFString, CFType> = unsafe { attrs.cast_unchecked() };
    attrs
        .get(c.access_control)
        .and_then(|v| v.downcast::<SecAccessControl>().ok())
        .ok_or_else(|| KeyError::Backend("Secure Enclave key has no access control".into()))
}

/// The denial for a failed `evaluateAccessControl`, from its `NSError`
/// (domain and code), or `None` if it reported failure without one.
pub(crate) fn evaluation_error(err: Option<(&str, isize)>) -> KeyError {
    match err {
        Some((domain, code)) => match map_key_error(domain, code, true) {
            KeyError::Backend(m) => KeyError::Backend(format!("evaluate key access control: {m}")),
            other => other,
        },
        None => KeyError::Backend("evaluate key access control: failed without error".into()),
    }
}

/// Shows the Touch ID dialog with `reason` for the use of `access` and
/// blocks until it is answered or the context is invalidated. On success
/// `ctx` authorises the key operation.
fn evaluate_access_control(ctx: &LAContext, access: &SecAccessControl, reason: &str) -> Result<(), KeyError> {
    // LocalAuthentication throws an Objective-C exception for an empty
    // reason; refuse instead.
    if reason.is_empty() {
        return Err(KeyError::Backend("empty approval prompt".into()));
    }
    let reason = NSString::from_str(reason);
    let (tx, rx) = mpsc::channel::<Result<(), Option<(String, isize)>>>();
    let reply = RcBlock::new(move |ok: Bool, err: *mut NSError| {
        let outcome = if ok.as_bool() {
            Ok(())
        } else {
            #[allow(unsafe_code)]
            // SAFETY: LocalAuthentication passes either nil or a valid
            // NSError that lives for the duration of the callback.
            let err = unsafe { err.as_ref() };
            Err(err.map(|e| (e.domain().to_string(), e.code())))
        };
        // The receiver only disappears if the caller already returned.
        let _ = tx.send(outcome);
    });
    #[allow(unsafe_code)]
    // SAFETY: valid context, access control, operation and non-empty reason
    // (checked above); the reply block only captures
    // an `mpsc::Sender`, which is `Send`, so it may run on
    // LocalAuthentication's private queue.
    unsafe {
        ctx.evaluateAccessControl_operation_localizedReason_reply(access, UNWRAP_OPERATION, &reason, &reply);
    }
    // LocalAuthentication copies the block it keeps for the asynchronous
    // reply (`Block_copy`, a retain for this heap block), so dropping our
    // reference is safe. Once LocalAuthentication releases its copy, the
    // block and its `Sender` are dropped, so a reply that never comes ends
    // `recv` with an error instead of hanging.
    drop(reply);
    rx.recv()
        .map_err(|_| KeyError::Backend("no reply from LocalAuthentication".into()))?
        .map_err(|e| evaluation_error(e.as_ref().map(|(d, c)| (d.as_str(), *c))))
}

impl MacBackend {
    fn wrapped_path(&self) -> std::path::PathBuf {
        self.config.state_dir.join(WRAPPED_FILE)
    }

    /// Deletes the Secure Enclave key (by tag and access group). Missing is
    /// not an error.
    fn delete_key(&self) -> Result<(), KeyError> {
        let c = ffi::sec();
        let tag = CFData::from_bytes(self.config.key_tag.as_bytes());
        let group = CFString::from_str(&self.config.access_group);
        let query = ffi::dict(&[
            (cf(c.class), cf(c.class_key)),
            (cf(c.application_tag), cf(&*tag)),
            (cf(c.access_group), cf(&*group)),
            (cf(c.data_protection), ffi::cf_true()),
        ]);
        #[allow(unsafe_code)]
        // SAFETY: valid query dictionary with documented key/value types.
        let st = unsafe { SecItemDelete(query.as_opaque()) };
        match st {
            ERR_SEC_SUCCESS | ERR_SEC_ITEM_NOT_FOUND => Ok(()),
            st => Err(status_error("delete Secure Enclave key", st)),
        }
    }

    fn create_key(&self) -> Result<CFRetained<SecKey>, KeyError> {
        let c = ffi::sec();
        let tag = CFData::from_bytes(self.config.key_tag.as_bytes());
        let group = CFString::from_str(&self.config.access_group);
        let mut err: *mut CFError = ptr::null_mut();
        #[allow(unsafe_code)]
        // SAFETY: `accessible_this_device` is a valid protection class
        // constant and `err` a valid out pointer.
        let access = unsafe {
            SecAccessControl::with_flags(
                None,
                cf(c.accessible_this_device),
                SecAccessControlCreateFlags::PrivateKeyUsage | SecAccessControlCreateFlags::BiometryCurrentSet,
                &raw mut err,
            )
        }
        .ok_or_else(|| cf_error("create access control", err, false))?;
        let size = ffi::cf_i32(256);
        let private = ffi::dict(&[
            (cf(c.is_permanent), ffi::cf_true()),
            (cf(c.application_tag), cf(&*tag)),
            (cf(c.access_control), cf(&*access)),
            (cf(c.access_group), cf(&*group)),
        ]);
        let params = ffi::dict(&[
            (cf(c.key_type), cf(c.key_type_ec)),
            (cf(c.key_size), cf(&*size)),
            (cf(c.token_id), cf(c.token_id_se)),
            (cf(c.access_group), cf(&*group)),
            (cf(c.data_protection), ffi::cf_true()),
            (cf(c.private_key_attrs), cf(&*private)),
        ]);
        let mut err: *mut CFError = ptr::null_mut();
        #[allow(unsafe_code)]
        // SAFETY: valid parameter dictionary and out pointer.
        unsafe { SecKey::new_random_key(params.as_opaque(), &raw mut err) }
            .ok_or_else(|| cf_error("create Secure Enclave key", err, false))
    }

    /// Looks up the Secure Enclave private key, bound to `ctx` so its use is
    /// authorised by that context.
    fn load_key(&self, ctx: &LAContext, wrapped_exists: bool) -> Result<CFRetained<SecKey>, KeyError> {
        let c = ffi::sec();
        let tag = CFData::from_bytes(self.config.key_tag.as_bytes());
        let group = CFString::from_str(&self.config.access_group);
        #[allow(unsafe_code)]
        // SAFETY: Objective-C objects are valid CFTypeRefs (CF retain/release
        // work on them), which is how `kSecUseAuthenticationContext` takes
        // the LAContext; the reference does not outlive `ctx`.
        let ctx_cf: &CFType = unsafe { &*ptr::from_ref(ctx).cast::<CFType>() };
        let query = ffi::dict(&[
            (cf(c.class), cf(c.class_key)),
            (cf(c.key_class), cf(c.key_class_private)),
            (cf(c.application_tag), cf(&*tag)),
            (cf(c.access_group), cf(&*group)),
            (cf(c.data_protection), ffi::cf_true()),
            (cf(c.return_ref), ffi::cf_true()),
            (cf(c.match_limit), cf(c.match_limit_one)),
            (cf(c.auth_context), ctx_cf),
        ]);
        let mut out: *const CFType = ptr::null();
        #[allow(unsafe_code)]
        // SAFETY: valid query dictionary and out pointer.
        let st = unsafe { SecItemCopyMatching(query.as_opaque(), &raw mut out) };
        if st != ERR_SEC_SUCCESS {
            return Err(match map_key_error(OSSTATUS_DOMAIN, st as isize, wrapped_exists) {
                KeyError::Backend(m) => KeyError::Backend(format!("load Secure Enclave key: {m}")),
                other => other,
            });
        }
        let out = ptr::NonNull::new(out.cast_mut()).ok_or_else(|| KeyError::Backend("no key returned".into()))?;
        #[allow(unsafe_code)]
        // SAFETY: "Copy" function, +1 retain count taken over exactly once.
        let item: CFRetained<CFType> = unsafe { CFRetained::from_raw(out) };
        item.downcast::<SecKey>().map_err(|_| KeyError::Backend("keychain returned a non-key item".into()))
    }

    fn wrap_and_store(&self, key: &SecKey) -> Result<LocalKey, KeyError> {
        let c = ffi::sec();
        #[allow(unsafe_code)]
        // SAFETY: `key` is a valid SecKey.
        let public = unsafe { key.public_key() }.ok_or_else(|| KeyError::Backend("no public key".into()))?;
        let local = LocalKey::generate();
        // CF copies the plaintext into a buffer we cannot zeroize; it is
        // released right after encryption (see ADR 0010).
        let plaintext = CFData::from_bytes(local.expose());
        let mut err: *mut CFError = ptr::null_mut();
        #[allow(unsafe_code)]
        // SAFETY: valid public key, algorithm constant, data and out pointer.
        let wrapped = unsafe { public.encrypted_data(c.ecies, &plaintext, &raw mut err) }
            .ok_or_else(|| cf_error("wrap local key", err, false))?;
        drop(plaintext);
        let blob = wrapped.to_vec();
        if blob.len() != WRAPPED_LEN {
            return Err(KeyError::Backend("unexpected wrapped key size".into()));
        }
        write_atomic(&self.config.state_dir, WRAPPED_FILE, &blob).map_err(|e| io_error("write wrapped key", &e))?;
        Ok(local)
    }

    /// Unwraps `blob` with the Secure Enclave key, authorised through `ctx`.
    ///
    /// The Touch ID dialog is shown by `LocalAuthentication`
    /// (`evaluateAccessControl` on the key's own access control), not by the
    /// Security framework during the decrypt: on hardware, invalidating the
    /// context did not dismiss the dialog `SecKeyCreateDecryptedData` shows,
    /// but it does dismiss one shown by `LAContext` (INV-11). The decrypt
    /// then runs with the evaluated context and is expected not to prompt
    /// again (pending hardware verification, `MANUAL_TESTS` A1); the Secure
    /// Enclave still enforces the key's access control on it (INV-2, INV-5).
    fn unwrap_local_key(
        &self,
        ctx: &LAContext,
        reason: &str,
        blob: &[u8],
        cancel: &PromptCancel,
    ) -> Result<LocalKey, KeyError> {
        // Looking up the key reference does not prompt: the access control
        // guards use of the private key, not the reference.
        let access = key_access_control(&*self.load_key(ctx, true)?)?;
        evaluate_access_control(ctx, &access, reason)?;
        if cancel.is_cancelled() {
            // A cancel that landed after the evaluation: do not start the
            // Security-owned operation, whose dialog (should one appear)
            // `invalidate` cannot dismiss (INV-11).
            return Err(KeyError::Timeout);
        }
        // Look the key up again with the context that now holds the
        // biometric authorisation, the order Apple documents ("after
        // successful access control evaluation, the LAContext can be used
        // with keychain operations").
        let key = self.load_key(ctx, true)?;
        let c = ffi::sec();
        let ciphertext = CFData::from_bytes(blob);
        let mut err: *mut CFError = ptr::null_mut();
        #[allow(unsafe_code)]
        // SAFETY: valid private key, algorithm constant, data and out pointer.
        let plain = unsafe { key.decrypted_data(c.ecies, &ciphertext, &raw mut err) }
            .ok_or_else(|| cf_error("unwrap local key", err, true))?;
        let mut bytes = Zeroizing::new([0u8; LOCAL_KEY_LEN]);
        if plain.len() != LOCAL_KEY_LEN {
            return Err(KeyError::Corrupt);
        }
        #[allow(unsafe_code)]
        // SAFETY: `plain` is an immutable CFData we own; nothing mutates it
        // while the borrowed slice is alive.
        bytes.copy_from_slice(unsafe { plain.as_bytes_unchecked() });
        drop(plain);
        Ok(LocalKey::from_bytes(*bytes))
    }
}

impl KeyGuard for MacBackend {
    fn is_enrolled(&self) -> bool {
        self.wrapped_path().is_file()
    }

    fn enroll(&self) -> Result<LocalKey, KeyError> {
        self.delete_key()?;
        // A fresh key starts without a policy generation (ADR 0013).
        self.delete_generation()?;
        let key = self.create_key()?;
        let result = self.wrap_and_store(&key);
        if result.is_err() {
            // Leave no half-enrolled state behind.
            let _ = self.delete_key();
        }
        result
    }

    fn unlock(&self, prompt: &ApprovalPrompt, cancel: &PromptCancel) -> Result<LocalKey, KeyError> {
        let blob = match fs::read(self.wrapped_path()) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(KeyError::NotEnrolled),
            Err(e) => return Err(io_error("read wrapped key", &e)),
        };
        if blob.len() != WRAPPED_LEN || blob[0] != 0x04 {
            return Err(KeyError::Corrupt);
        }
        let text = crate::dialog_text(prompt);
        let ctx = fresh_context(&text, cancel);
        let result = self.unwrap_local_key(&ctx, &text, &blob, cancel);
        drop(ctx);
        if cancel.is_cancelled() {
            // The invalidated context makes the LocalAuthentication and
            // Security calls fail with
            // codes that would otherwise read as "cancelled" or "key
            // invalidated"; a timed-out unlock is a timeout, and never
            // yields the key (INV-11).
            return Err(KeyError::Timeout);
        }
        result
    }

    fn destroy(&self) -> Result<(), KeyError> {
        let generation_result = self.delete_generation();
        let key_result = self.delete_key();
        let file_result = match fs::remove_file(self.wrapped_path()) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_error("remove wrapped key", &e)),
        };
        key_result.and(file_result).and(generation_result)
    }

    fn policy_generation(&self) -> Result<Option<u64>, KeyError> {
        self.read_generation()
    }

    fn set_policy_generation(&self, generation: u64) -> Result<(), KeyError> {
        self.write_generation(generation)
    }
}
