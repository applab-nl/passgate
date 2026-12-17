# 0013: Policy generation against rollback

- Status: accepted (2026-12-14). Amends 0006.

## Context
ADR 0006 authenticates `policy.json` with an HMAC under a subkey of the local key. The MAC covered only the policy, and the local key stays the same until logout. So every policy file the daemon wrote since login stayed valid. A same-user attacker could keep a copy of a permissive file, wait for the user to tighten the policy, put the copy back and kill `pgated`. launchd restarts it (`KeepAlive`), and the restarted daemon accepted the old file with no warning and no audit record. That breaks INV-10: the user's `grant-ttl 0`, `allow-run false` or `allow-writes false` was undone silently. Every request still needed a Touch ID approval, so this weakened the policy but did not bypass approval.

## Decision
- The policy file carries a `generation`, and the MAC (HKDF info `passgate v2 policy-mac`) covers the generation and the policy.
- The generation last written is kept by the `KeyGuard` (`policy_generation`, `set_policy_generation`). On macOS that is a generic-password item in the data-protection keychain, in the daemon's access group, readable without a prompt. Only binaries signed by the Passgate team with the entitlement can read or write it (INV-3), so the attacker cannot roll it back together with the file.
- A file is trusted only if its MAC verifies and its generation equals the stored one. An authentic file with another generation is `RolledBack`. It is handled like a forged file: strictest policy, a `Tampered` audit record ("policy file (rolled back)"), until `pgate policy set`.
- Saving advances the stored generation first and writes the file second. If the write fails or the daemon dies in between, the file is stale and loads as `RolledBack`, which means the strictest policy, never an older one (INV-11).
- `enroll` and `destroy` delete the stored generation. A new key cannot verify old files anyway.
- If the stored generation cannot be read (keychain error), the request uses the strictest policy. Nothing is cached or audited, because this is not evidence of tampering.
- Migration: a file from before this change has no generation and a MAC over the policy alone. If its MAC verifies and no generation is stored yet, it is adopted once: committed as generation 1. After that, a file without a generation is `RolledBack`.

## Consequences
- Putting back an older policy file makes the daemon stricter, never weaker.
- Rollback exposure before this change remains until each install's first unlock after upgrading, when the file is adopted.
- The audit log can still be rolled back together with its head (THREAT_MODEL residual risk). The same keychain mechanism could anchor the audit head later.
- A backend must implement the two generation methods. The conformance suite checks them (`policy_generation_is_kept_and_reset`).
