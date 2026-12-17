// SPDX-License-Identifier: GPL-3.0-or-later
//! Touch ID confirmation of a daemon-built prompt (INV-1, INV-5, INV-6).

use std::sync::mpsc;

use block2::RcBlock;
use objc2::runtime::Bool;
use objc2_foundation::{NSError, NSString};
use objc2_local_authentication::LAPolicy;
use passgate_backend_api::{ApprovalBackend, ApprovalError, PromptCancel};
use passgate_domain::ApprovalPrompt;

use crate::MacBackend;
use crate::keyguard::fresh_context;

const LA_DOMAIN: &str = "com.apple.LocalAuthentication";

/// Maps an `LAError` (domain, code) to an [`ApprovalError`]. Every outcome
/// is a denial (INV-11).
pub(crate) fn map_la_error(domain: &str, code: isize) -> ApprovalError {
    match (domain, code) {
        // authenticationFailed, userCancel, userFallback (no fallback is
        // offered, but treat it as a refusal), systemCancel, appCancel.
        (LA_DOMAIN, -1 | -2 | -3 | -4 | -9) => ApprovalError::Cancelled,
        // passcodeNotSet, biometryNotAvailable, biometryNotEnrolled,
        // biometryLockout, companion/paired/disconnected, notInteractive.
        (LA_DOMAIN, -5 | -6 | -7 | -8 | -11 | -12 | -13 | -1004) => {
            ApprovalError::Unavailable(format!("LAError {code}"))
        }
        (d, c) => ApprovalError::Backend(format!("biometric evaluation failed ({d} {c})")),
    }
}

impl ApprovalBackend for MacBackend {
    /// Shows `prompt.render()` verbatim in the OS Touch ID dialog and blocks
    /// until the user answers. Biometry only (no passcode fallback), no reuse
    /// of an earlier match: every call needs a fresh finger. Cancelling
    /// `cancel` dismisses the dialog and ends the call with a timeout.
    fn confirm(&self, prompt: &ApprovalPrompt, cancel: &PromptCancel) -> Result<(), ApprovalError> {
        let text = crate::dialog_text(prompt);
        let ctx = fresh_context(&text, cancel);
        let reason = NSString::from_str(&text);
        let (tx, rx) = mpsc::channel::<Result<(), (String, isize)>>();
        let reply = RcBlock::new(move |ok: Bool, err: *mut NSError| {
            let outcome = if ok.as_bool() {
                Ok(())
            } else {
                #[allow(unsafe_code)]
                // SAFETY: LocalAuthentication passes either nil or a valid
                // NSError that lives for the duration of the callback.
                let err = unsafe { err.as_ref() };
                Err(err.map_or_else(|| (String::new(), 0), |e| (e.domain().to_string(), e.code())))
            };
            // The receiver only disappears if `confirm` already returned.
            let _ = tx.send(outcome);
        });
        #[allow(unsafe_code)]
        // SAFETY: valid context, policy and reason; the reply block only
        // captures an `mpsc::Sender`, which is `Send`, so it may run on
        // LocalAuthentication's private queue.
        unsafe {
            ctx.evaluatePolicy_localizedReason_reply(
                LAPolicy::DeviceOwnerAuthenticationWithBiometrics,
                &reason,
                &reply,
            );
        }
        // As in `keyguard::evaluate_access_control`: LocalAuthentication
        // copies (retains) the block it keeps, so dropping our reference is
        // safe, and if it releases the block without calling it the
        // `Sender` is dropped and `recv` fails instead of hanging.
        drop(reply);
        let outcome = rx.recv();
        drop(ctx);
        if cancel.is_cancelled() {
            // Whatever LocalAuthentication answered (normally appCancel or
            // invalidContext), a cancelled prompt is a timeout (INV-11).
            return Err(ApprovalError::Timeout);
        }
        outcome
            .map_err(|_| ApprovalError::Backend("no reply from LocalAuthentication".into()))?
            .map_err(|(domain, code)| map_la_error(&domain, code))
    }

    fn name(&self) -> &'static str {
        "macos"
    }

    fn is_production(&self) -> bool {
        true
    }
}
