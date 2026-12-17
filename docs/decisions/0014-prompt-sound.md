# 0014: Prompt sound

- Status: accepted (2026-12-17).

## Context
The Touch ID prompt is silent and the request is denied after 60 s (`APPROVAL_TIMEOUT`). An owner away from the laptop misses it. An optional chime, repeated while the prompt waits, fixes that. The first prompt after a daemon restart is the main case, and then the daemon is locked and has no verified policy in memory.

## Decision
- Two settings in the authenticated policy: `prompt-sound` (a closed enum of built-in macOS sounds, or `off`) and `prompt-sound-repeat` (`0`, or 5 to 55 seconds). Defaults are `off` and `0`. They are `#[serde(default)]` and skipped when at default, so an existing `policy.json` and its MAC stay valid. Changing them needs Touch ID like every other policy field.
- The daemon reads them through `precheck_policy()`: the verified in-memory policy if there is one, else `peek_unverified()`, else the default (off). While locked the values are therefore unverified. Tampering can only silence or change the chime, which any same-user process can do anyway by muting audio. The values never feed an access decision.
- The daemon plays `/usr/bin/afplay /System/Library/Sounds/<Name>.aiff` by absolute path, with no shell and null stdio, through a `SoundPlayer` seam. Playback runs for the life of `run_backend` and is stopped, child killed, when the approval ends in any way. A playback failure is logged and never changes the outcome.
- The sound lasts as long as the dialog. Before, the 60 s timeout denied the request but left the dialog on screen. Now a timeout, a `PromptCancel`, or an abandoned request invalidates the `LAContext` (both `confirm` and the key unlock). Cancelling still ends in denial (INV-11).
- `PROTOCOL_VERSION` is 2, because `PolicyInfo` and the `policy set` names changed. Decoding stays strict (INV-13).
- Rejected: custom sound files, because a user-writable file could be swapped for silence and would widen what the daemon executes. Rejected: keeping the settings in a keychain item beside the policy generation, which keeps INV-10 for a chime but widens `KeyGuard`, the conformance suite and the fake backend. Rejected: in-memory only, which is silent on the first prompt after a restart.

## Consequences
- An attacker who can edit `policy.json` can silence the chime while the daemon is locked. A forged file still gets the strictest policy once the daemon is unlocked, and the sound settings then come from the verified policy.
- Hardware finding: `LAContext.invalidate()` from another thread dismisses an `evaluatePolicy` dialog, but not the dialog `SecKeyCreateDecryptedData` shows for a key bound to the context through `kSecUseAuthenticationContext`. The unlock therefore shows its prompt through `LAContext.evaluateAccessControl` on the Secure Enclave key's own access control, with operation `UseKeyKeyExchange` (ECIES decryption is an ECDH exchange in the enclave, and a `privateKeyUsage` access control has no decrypt constraint), and decrypts with the evaluated context, which is expected not to prompt again (to be verified on hardware, MANUAL_TESTS A1). The enclave still enforces the key's access control on the decrypt. Manual tests A1 to A3, C8, C11 and C12 verify it.
- Linux accepts the settings and plays nothing.
