# 0010: Crates for the macOS backend

- Status: accepted (2026-12-13)

## Context
`passgate-backend-macos` needs Security.framework (Secure Enclave keys, keychain items, access control, ECIES, `SecCode`/`SecRequirement` code-signing checks), LocalAuthentication (`LAContext`, Touch ID) and a few BSD calls (`getsockopt(LOCAL_PEERTOKEN)`, `proc_pidinfo`, `proc_pidpath`, libbsm audit-token accessors). HANDOVER 6.6 listed candidates: `security-framework`, `core-foundation`, `objc2` and its framework crates, `block2`, `libc`. All `unsafe` must stay in this crate.

Checked in December 2026:
- `security-framework` 3.7 covers `SecKey`, access control and Secure Enclave key generation well, but has no `SecCode`/`SecRequirement` guest APIs and no way to pass an `LAContext` as `kSecUseAuthenticationContext`. We would need raw Security bindings next to it anyway, plus a second CF wrapper (`core-foundation`).
- `objc2-security` 0.3.2, `objc2-core-foundation` 0.3.2, `objc2-local-authentication` 0.3.2, `objc2-foundation` 0.3.2, `objc2` 0.6.5 and `block2` 0.6.2 are generated from the SDK headers, released together and actively maintained. They cover every call above, including `SecCodeCopyGuestWithAttributes`, `SecCodeCopySigningInformation`, `SecRequirementCreateWithString`, `SecKeyCreateRandomKey`, `SecKeyCreate{En,De}cryptedData`, `SecItemCopyMatching`/`SecItemDelete` and `LAContext`. Licenses are MIT or Zlib/Apache-2.0/MIT, all accepted by `deny.toml`.
- `libc` 0.2 (already in the workspace) has `getsockopt`, `LOCAL_PEERTOKEN`, `proc_pidinfo`, `proc_bsdshortinfo` and `proc_pidpath`. It has no `audit_token_t`, no libbsm accessors and no `proc_uniqidentifierinfo`.

## Decision
Use one family: `objc2-security`, `objc2-core-foundation`, `objc2-foundation`, `objc2-local-authentication`, `objc2` and `block2`, all with `default-features = false` and only the framework features we call. Add `libc` for the BSD calls. Declare the few missing items ourselves in `src/ffi.rs`:
- `audit_token_t` as `[u32; 8]`, with `audit_token_to_pid`, `audit_token_to_pidversion` and `audit_token_to_euid` linked from libbsm and declared `safe` (by-value accessors);
- `struct proc_uniqidentifierinfo` (`PROC_PIDUNIQIDENTIFIERINFO` = 17). Its layout is checked at runtime: the client's `p_idversion` has to equal the pidversion in its audit token, or identification fails.

`security-framework` and `core-foundation` are not used. The dependencies are target-specific (`cfg(target_os = "macos")`), so the crate is empty on other platforms.

How the backend uses them:
- **Requester pidversion**: `PROC_PIDUNIQIDENTIFIERINFO` returns `p_idversion` (the pidversion), `p_uniqueid`, `p_puniqueid` and `p_orig_ppidversion`. The parent is accepted only if its `p_uniqueid` equals the client's `p_puniqueid` and its `p_idversion` equals the client's `p_orig_ppidversion`. After a reparent to launchd or a pid reuse, those no longer match. The parent pid comes from `PROC_PIDT_SHORTBSDINFO`, which also works for ancestors owned by root (`login`, `launchd`).
- **Requester signature**: `SecCodeCopyGuestWithAttributes(kSecGuestAttributePid)`. On its own that is racy, so the client and parent identities are checked again after collection. Then `SecCodeCheckValidity`, and `SecCodeCopySigningInformation` on the dynamic code object. Ad-hoc or invalid code counts as `Unsigned`. A team id is reported only if the code satisfies `anchor apple generic and certificate leaf[subject.OU] = "<team>"`. An empty team id ("signed by Apple") is reported only if the code satisfies `anchor apple`.
- **Daemon verification**: `kSecGuestAttributeAudit` with the kernel audit token, so the check cannot be fooled by pid reuse.
- **Prompt text**: set through `LAContext.localizedReason`, and the context is passed as `kSecUseAuthenticationContext`. `kSecUseOperationPrompt` is deprecated in favour of exactly this, so we do not set it.

## Consequences
- More `unsafe` call sites than a high-level wrapper would need. Each block is small, has a `// SAFETY:` comment and a narrowly scoped `#[allow(unsafe_code)]`. Shared helpers (CF dictionaries, extern constants, BSD calls) are kept in `ffi.rs`.
- The objc2 crates follow the SDK closely and their 0.x APIs change between minor releases (for example, functions renamed to methods). Upgrades are deliberate.
- The plaintext local key passes through two CF buffers that we cannot zeroize: the `CFData` given to `SecKeyCreateEncryptedData` at enrolment, and the `CFData` returned by `SecKeyCreateDecryptedData`. Both are released right after use, and the copies we own are `Zeroizing`. This is accepted as a residual risk. An attacker who can read daemon memory has the in-memory key anyway.
- If Apple changes `proc_uniqidentifierinfo`, the runtime layout check makes identification fail closed (INV-11). It cannot silently misidentify a process.
