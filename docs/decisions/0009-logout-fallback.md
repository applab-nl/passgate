# 0009: Logout falls back to a plain biometric confirmation

- Status: accepted (2026-12-13)

## Context
With `.biometryCurrentSet`, changing fingerprints makes the Secure Enclave key unusable. The user must still be able to log out and log in again.

## Decision
Logout first tries to unwrap the key. This also enables the best-effort remote logout. If the unwrap fails for any reason other than a cancel or a timeout, logout asks for a plain biometric confirmation (`ApprovalBackend::confirm`) and wipes local state.

## Consequences
Logout reveals no data, so a confirmation without the key is enough. If the remote logout could not run, the user is told to revoke the session in their Proton account settings.
