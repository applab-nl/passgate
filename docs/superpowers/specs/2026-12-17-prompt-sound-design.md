# Prompt sound: design

Date: 2026-12-17. Status: proposed.

## Why
The owner misses Touch ID prompts when away from the laptop. The prompt is
silent and times out after 60 s (`APPROVAL_TIMEOUT`), so the request is
denied. An optional sound, optionally repeated, makes a waiting prompt
noticeable from across the room.

## Goals
- Play a built-in macOS sound whenever the daemon shows a Touch ID prompt
  (both `ApprovalMode::UnlockKey` and `ConfirmOnly`).
- Optionally repeat it at a configurable interval until the prompt ends
  (approved, denied, cancelled or timed out).
- Configured through the existing policy:
  - `pgate policy set prompt-sound <Basso|Blow|Bottle|Frog|Funk|Glass|Hero|Morse|Ping|Pop|Purr|Sosumi|Submarine|Tink|off>`
  - `pgate policy set prompt-sound-repeat <0|5..=55>` (seconds; 0 = once)
  - `pgate policy show` lists both.
- Default: `off` and `0`. Existing installs behave exactly as today.

## Non-goals
- Custom sound files (a user-writable file could be swapped for silence).
- Changing the 60 s approval timeout (its length; dismissing the dialog when it fires is in scope).
- Notifications other than sound (banners, phone push).
- Linux backend support (setting is accepted; playback is a no-op there).

## Anti-goals
- Any change that weakens approval or INV-10 for the security-relevant
  policy fields. The sound must never influence whether access is granted.
- Breaking existing `policy.json` files (MAC mismatch → strictest policy).

## Approaches considered
- **A. Read sound settings unverified while locked (chosen).** Use the
  verified in-memory policy when available, else `peek_unverified()`, else
  default (off). Tampering can only silence or change the chime, which any
  same-user process can do anyway by muting system audio. Follows the
  existing `peek_unverified` precedent. Recorded in a new ADR.
- B. Keep sound settings in a keychain item beside the policy generation.
  Fully consistent with INV-10 but widens the `KeyGuard` trait, conformance
  suite and fake backend to protect a chime. Rejected as disproportionate.
- C. In-memory only. Silent on the first prompt after daemon restart —
  exactly the case being fixed. Rejected.

## Decided
- Sound names are a closed enum in `passgate-domain` (validated on set and
  on deserialize); the file played is `/System/Library/Sounds/<Name>.aiff`
  (SIP-protected).
- Playback (my call): the daemon spawns `/usr/bin/afplay <path>` by absolute
  path, no shell, stdin/stdout/stderr null. Repeats run in a tokio task that
  is aborted, and its child killed, when `run_backend`'s approval future
  finishes or times out. A playback failure is logged at `debug`/`warn` and
  never affects the approval outcome.
- **The sound lasts exactly as long as the dialog.** Today, when
  `APPROVAL_TIMEOUT` fires, the daemon denies the request but the blocking
  backend call keeps running and the Touch ID dialog stays on screen (no
  `LAContext.invalidate()`), so a late touch does nothing. As part of this
  change, on timeout the daemon dismisses the dialog by invalidating its
  `LAContext` (covers both `confirm` and the key unwrap that uses
  `kSecUseAuthenticationContext`), and stops the sound at the same moment.
  The sound also stops immediately on approve, deny/cancel, or error. Dialog
  visible ⇔ approval pending ⇔ sound may play.
- Changing either setting goes through `pgate policy set`, i.e. a fresh
  Touch ID approval, like every other policy field.
- Serialization compatibility: new fields use `#[serde(default)]` and are
  skipped when at their default, so a policy with the sound off serializes
  byte-identically to today and existing MACs still verify.
- Repeat bound 55 s keeps at least one repeat meaningful inside the 60 s
  window; 1..=4 is rejected to avoid a near-continuous alarm.
- New ADR `0014-prompt-sound.md` documents the unverified read and why it is
  acceptable.

## Left to the builder
- Where exactly the playback hook lives (likely `Access::run_backend` in
  `passgate-daemon`, behind a small `Notifier` seam so tests can assert
  "played N times" without audio).
- How the daemon reaches the in-flight `LAContext` to cancel it: the
  backend traits are blocking (ADR 0004), so this likely needs a small
  cancel handle passed into or returned alongside `confirm`/`unlock`
  (no-op in the fake and Linux backends; the fake should record that it was
  cancelled so a daemon test can assert it). Cancellation must still end in
  denial (INV-11), and a late callback after invalidation must be ignored.
- Proto changes for `PolicyInfo` and the `policy set` names, keeping strict
  decoding (INV-13).
- Tests: domain validation, serialization byte-compat with an existing
  policy file, CLI parse/show, daemon notifier called on prompt and stopped
  on completion/timeout, backend cancelled on timeout, and `MANUAL_TESTS.md`
  entries for hearing it and for the dialog closing at 60 s.
