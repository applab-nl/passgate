# 0006: Authenticated policy with strictest fallback

- Status: accepted (2026-12-13), amended by 0013 (policy generation against rollback)

## Context
INV-10: policy must not be weakenable by editing files. `pgate policy show` and `status` must work without Touch ID.

## Decision
- `policy.json` stores the policy plus an HMAC-SHA256 under an HKDF subkey of the local key.
- Before the first unlock the daemon reads the file unverified. It uses that content only to deny without prompting, never to allow or to size grants.
- After each unlock the MAC is verified. If the file is missing or forged, the daemon uses the strictest policy (TTL 0, no run or inject, no writes), records a `Tampered` audit event, and waits for `pgate policy set`, which needs a fresh approval.
- Login writes the default policy.

## Consequences
An attacker can make the daemon stricter, never weaker. `policy show` before the first unlock may show unverified values.
