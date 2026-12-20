# Prompt Sound Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An optional built-in macOS sound, optionally repeated, plays while a Touch ID prompt is on screen; on the 60 s timeout the daemon dismisses the dialog and stops the sound.

**Architecture:** Two new policy fields (`prompt_sound`, `prompt_sound_repeat_secs`) in `passgate-domain`, set via `pgate policy set` like other policy. The daemon's `Access::run_backend` starts a sound task (behind a `SoundPlayer` seam) for the life of the backend call, and on timeout fires a `PromptCancel` handle that the macOS backend wires to `LAContext.invalidate()`.

**Tech Stack:** Rust 2024, tokio, serde/serde_json, CBOR proto, objc2-local-authentication, `/usr/bin/afplay`, nextest, insta.

**Spec:** `docs/superpowers/specs/2026-12-17-prompt-sound-design.md`

**Status:** Shipped in v0.3.0 (PR #10, merge 87b2ce5). All steps are done; the boxes were ticked afterwards, on 2026-12-20, from the merged code.

## Global Constraints

- Sounds: exactly `Basso Blow Bottle Frog Funk Glass Hero Morse Ping Pop Purr Sosumi Submarine Tink`, played from `/System/Library/Sounds/<Name>.aiff`. No custom files.
- CLI: `pgate policy set prompt-sound <Name|off>` (name case-insensitive), `pgate policy set prompt-sound-repeat <secs>`; secs is `0` (play once) or `5..=55`.
- Defaults: sound off, repeat 0. A policy at defaults must serialize byte-identically to today (existing MACs keep verifying).
- Sound must never influence an access decision; playback failure is logged and ignored (INV-11 unaffected).
- Timeout cancellation still ends in denial (`DenyReason::Timeout`); a late backend result after cancel is dropped.
- `afplay` is spawned by absolute path, no shell, stdio null.
- Repo conventions (HANDOVER §11): `unsafe` only in `passgate-backend-macos` with `// SAFETY:`; clippy pedantic `-D warnings`; doc comments on public API; tests touching an invariant carry its `INV-n` in the name.
- Local gate (run before every commit that touches Rust):
  `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo clippy --all-targets --features passgate-daemon/insecure-dev,passgate-cli/insecure-dev -- -D warnings && cargo nextest run --workspace --features passgate-daemon/insecure-dev,passgate-cli/insecure-dev`

## Review Focus

1. **Upgrade with an existing `policy.json`** (sound never set): must still verify, not load as Tampered/strictest. → Task 1 byte-compat test + Task 2 store test.
2. **Changing one policy field silently resets another** (e.g. `grant-ttl` set wipes `prompt-sound`): `set_policy` today rebuilds via `Policy::new(3 args)`. → Task 2 test `policy_set_keeps_other_fields`.
3. **Daemon locked / freshly restarted**: the first prompt must still chime, from the unverified file. → Task 4 test `sound_plays_while_locked_from_unverified_policy`.
4. **Prompt answered quickly with repeat on**: no stray chime after the answer. → Task 4 test `sound_stops_when_prompt_answered`.
5. **Hand-edited file with out-of-range repeat (e.g. 2)**: must fail deserialization like any invalid policy (strictest policy, never a 2 s alarm). → Task 1 test `policy_rejects_repeat_out_of_range_on_deserialize`.

---

### Task 1: Domain — `SystemSound`, policy fields, policy changes

**Files:**
- Create: `crates/passgate-domain/src/sound.rs`
- Modify: `crates/passgate-domain/src/lib.rs` (export), `crates/passgate-domain/src/policy.rs`, `crates/passgate-domain/src/operation.rs:46-53`, `crates/passgate-domain/src/prompt.rs:153-157`, `crates/passgate-domain/src/test_support.rs:64`
- Test: `policy.rs` tests module, `sound.rs` tests, `prompt/tests.rs` (+ snapshot `every_operation_has_a_title`)

**Interfaces:**
- Produces:
  - `pub enum SystemSound { Basso, Blow, Bottle, Frog, Funk, Glass, Hero, Morse, Ping, Pop, Purr, Sosumi, Submarine, Tink }` — `Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize` (serde as the capitalized name).
  - `SystemSound::ALL: [SystemSound; 14]`, `fn name(self) -> &'static str` (e.g. `"Glass"`), `fn path(self) -> &'static str` (`"/System/Library/Sounds/Glass.aiff"`), `impl FromStr` (case-insensitive, `Err = UnknownSound`), `UnknownSound` error listing valid names.
  - `policy::MIN_SOUND_REPEAT_SECS = 5`, `policy::MAX_SOUND_REPEAT_SECS = 55`.
  - `PolicyError::RepeatOutOfRange` (message: `"prompt-sound-repeat must be 0 or between 5 and 55 seconds"`).
  - `Policy::prompt_sound(&self) -> Option<SystemSound>`, `Policy::prompt_sound_repeat(&self) -> Option<Duration>` (`None` when 0), `Policy::with_prompt_sound(self, Option<SystemSound>) -> Self`, `Policy::with_prompt_sound_repeat(self, u64) -> Result<Self, PolicyError>`. `Policy::new(ttl, run, writes)` unchanged (sound defaults).
  - `PolicyChange::PromptSound(Option<SystemSound>)`, `PolicyChange::PromptSoundRepeat(u64)` (enum stays `Copy`).

- [x] **Step 1: Write failing tests**

```rust
// policy.rs tests
#[test]
fn default_policy_serializes_as_before() {
    assert_eq!(serde_json::to_string(&Policy::default()).unwrap(),
               r#"{"grant_ttl_secs":60,"allow_run":true,"allow_writes":true}"#);
}
#[test]
fn policy_with_sound_round_trips() {
    let p = Policy::default().with_prompt_sound(Some(SystemSound::Glass)).with_prompt_sound_repeat(15).unwrap();
    let s = serde_json::to_string(&p).unwrap();
    assert!(s.contains(r#""prompt_sound":"Glass""#) && s.contains(r#""prompt_sound_repeat_secs":15"#));
    assert_eq!(serde_json::from_str::<Policy>(&s).unwrap(), p);
}
#[test]
fn policy_repeat_bounds() {
    for ok in [0, 5, 30, 55] { assert!(Policy::default().with_prompt_sound_repeat(ok).is_ok()); }
    for bad in [1, 4, 56, 600] {
        assert_eq!(Policy::default().with_prompt_sound_repeat(bad), Err(PolicyError::RepeatOutOfRange));
    }
}
#[test]
fn policy_rejects_repeat_out_of_range_on_deserialize() {
    let j = r#"{"grant_ttl_secs":60,"allow_run":true,"allow_writes":true,"prompt_sound_repeat_secs":2}"#;
    assert!(serde_json::from_str::<Policy>(j).is_err());
}
#[test]
fn policy_rejects_unknown_sound_name() {
    let j = r#"{"grant_ttl_secs":60,"allow_run":true,"allow_writes":true,"prompt_sound":"Siren"}"#;
    assert!(serde_json::from_str::<Policy>(j).is_err());
}
// sound.rs tests
#[test]
fn sound_names_parse_case_insensitively() {
    assert_eq!("glass".parse::<SystemSound>().unwrap(), SystemSound::Glass);
    assert_eq!("SUBMARINE".parse::<SystemSound>().unwrap(), SystemSound::Submarine);
    assert!("off".parse::<SystemSound>().is_err());
    assert_eq!(SystemSound::ALL.len(), 14);
    assert_eq!(SystemSound::Tink.path(), "/System/Library/Sounds/Tink.aiff");
}
```

Also add to `prompt/tests.rs` the four new `ChangePolicy` operations to the titles list.

- [x] **Step 2: Run** `cargo nextest run -p passgate-domain` — Expected: compile FAIL (`SystemSound` undefined).

- [x] **Step 3: Implement.** In `Policy`/`RawPolicy` add `prompt_sound: Option<SystemSound>` with `#[serde(default, skip_serializing_if = "Option::is_none")]` and `prompt_sound_repeat_secs: u64` with `#[serde(default, skip_serializing_if = "is_zero")]`; `TryFrom<RawPolicy>` validates via `with_prompt_sound_repeat`. Prompt titles (exact copy): `"Turn on prompt sound ({name})"`, `"Turn off prompt sound"`, `"Repeat prompt sound every {s} seconds"`, `"Play prompt sound once"` (for 0). Extend `test_support.rs` strategy with the new variants.

- [x] **Step 4: Run** `cargo nextest run -p passgate-domain`, then `cargo insta review` (accept only the new title lines). Expected: PASS.

- [x] **Step 5: Commit** `✨ feat(domain): prompt sound policy settings`

---

### Task 2: Policy set/show end to end (proto, daemon handlers, CLI)

**Files:**
- Modify: `crates/passgate-proto/src/messages.rs:231-240` (`PolicyInfo`), `crates/passgate-proto/src/lib.rs:21` (`PROTOCOL_VERSION = 2`), `crates/passgate-daemon/src/handlers.rs:116-122` (validation), `:268-274` (`set_policy`), `policy_info()`, `crates/passgate-daemon/src/policy_store.rs` tests, `crates/passgate-cli/src/main.rs:157` (help text), `crates/passgate-cli/src/commands.rs:44` (`print_policy`), `:95` (status JSON), `:220-224` (parse)
- Test: `crates/passgate-daemon/tests/invariants.rs`, `crates/passgate-daemon/src/policy_store.rs` tests, `crates/passgate-cli/tests/cli.rs`

**Interfaces:**
- Consumes: Task 1 (`SystemSound`, `Policy::with_*`, `PolicyChange::PromptSound/PromptSoundRepeat`, `PolicyError::RepeatOutOfRange`).
- Produces: `PolicyInfo { grant_ttl_secs, allow_run, allow_writes, prompt_sound: Option<SystemSound>, prompt_sound_repeat_secs: u64 }`.

- [x] **Step 1: Write failing tests**

```rust
// policy_store.rs tests: a file written before this change still verifies
#[test]
fn pre_sound_policy_file_still_verifies() { /* commit Policy::default() with the old
   serialization (default policy is byte-identical), reload with the same generation,
   assert Loaded::Verified(Policy::default()) (use the module's existing helper/variant names) */ }

// invariants.rs
#[tokio::test(flavor = "multi_thread")]
async fn inv10_prompt_sound_change_requires_fresh_approval() {
    let h = Harness::start().await;
    h.user(UserAction::Cancel);
    assert!(is_denied(&h.call(Request::PolicySet(PolicyChange::PromptSound(Some(SystemSound::Glass)))).await));
    h.user(UserAction::Approve);
    h.call(Request::PolicySet(PolicyChange::PromptSound(Some(SystemSound::Glass)))).await;
    let Response::Policy(p) = h.call(Request::PolicyShow).await else { panic!() };
    assert_eq!(p.prompt_sound, Some(SystemSound::Glass));
}
#[tokio::test(flavor = "multi_thread")]
async fn policy_set_keeps_other_fields() {
    // set sound Glass + repeat 15, then grant-ttl 30 (approve each);
    // PolicyShow: grant_ttl_secs == 30, prompt_sound == Some(Glass), prompt_sound_repeat_secs == 15
}
#[tokio::test(flavor = "multi_thread")]
async fn policy_set_rejects_repeat_out_of_range_without_prompting() {
    let h = Harness::start().await;
    let r = h.call(Request::PolicySet(PolicyChange::PromptSoundRepeat(3))).await;
    assert!(matches!(r, Response::Error { code: ErrorCode::BadRequest, .. })); // match the crate's actual error shape
    assert_eq!(h.prompts(), 0);
}
// cli.rs: `pgate policy set prompt-sound nope` exits with usage error listing valid names;
//         `policy set prompt-sound-repeat 3` is rejected client-side; `policy show` prints
//         `prompt-sound: off` / `prompt-sound-repeat: once` for defaults.
```

- [x] **Step 2: Run** `cargo nextest run -p passgate-daemon -p passgate-cli -p passgate-proto --features passgate-daemon/insecure-dev,passgate-cli/insecure-dev` — Expected: FAIL.

- [x] **Step 3: Implement.** `set_policy`: add `Policy::with_grant_ttl(self, u64) -> Result<Self, PolicyError>`, `with_allow_run(self, bool) -> Self`, `with_allow_writes(self, bool) -> Self` in `policy.rs` (Task 1 file), and build `next` as `current.clone().with_…(value)` for each variant, so no field is ever rebuilt from scratch. Validation in `operation_for` mirrors the TTL check for `PromptSoundRepeat` (0 or 5..=55) → `BadRequest`. CLI parse: `"prompt-sound"` → `off` ⇒ `None`, else `SystemSound::from_str`; `"prompt-sound-repeat"` → `u64`, range-checked. `print_policy` lines: `prompt-sound: Glass|off`, `prompt-sound-repeat: every 15 s|once`; JSON keys `prompt_sound` (string or null), `prompt_sound_repeat_secs`. Bump `PROTOCOL_VERSION` to 2 (message shapes changed; strict decoding means a mixed old/new pair must fail with the version error, not a decode error).

- [x] **Step 4: Run** the local gate (Global Constraints). Expected: PASS.

- [x] **Step 5: Commit** `✨ feat(policy): pgate policy set prompt-sound / prompt-sound-repeat`

---

### Task 3: Dismiss the Touch ID dialog on timeout (`PromptCancel`)

**Files:**
- Create: `crates/passgate-backend-api/src/cancel.rs`
- Modify: `crates/passgate-backend-api/src/{lib.rs,approval.rs:31,key.rs:94,conformance.rs}`, `crates/passgate-backend-fake/src/{lib.rs,keyguard.rs:51}`, `crates/passgate-backend-macos/src/{approval.rs,keyguard.rs:245-276}`, `crates/passgate-backend-linux/src/lib.rs`, `crates/passgate-daemon/src/{lib.rs:39,access.rs:194-212}`, `crates/passgate-daemon/tests/common/mod.rs`
- Test: `crates/passgate-backend-api/src/cancel.rs` tests, `conformance.rs`, `crates/passgate-daemon/tests/invariants.rs`

**Interfaces:**
- Produces:
  - `pub struct PromptCancel` (`Clone + Send + Sync + Default`): `fn cancel(&self)` (idempotent), `fn is_cancelled(&self) -> bool`, `fn on_cancel(&self, f: impl FnOnce() + Send + 'static)` — runs `f` immediately if already cancelled, else exactly once on `cancel()`.
  - Trait changes: `ApprovalBackend::confirm(&self, prompt: &ApprovalPrompt, cancel: &PromptCancel) -> Result<(), ApprovalError>`; `KeyGuard::unlock(&self, prompt: &ApprovalPrompt, cancel: &PromptCancel) -> Result<LocalKey, KeyError>`. A cancelled call returns `ApprovalError::Timeout` / `KeyError::Timeout`.
  - `FakeBackend::cancellations(&self) -> usize`; fake `ask` sleeps its delay in ≤10 ms slices and returns `Timeout` (incrementing the counter) once cancelled.
  - `Daemon::with_approval_timeout(self, d: Duration) -> Self` (default `APPROVAL_TIMEOUT`); `Harness::start_with_timeout(policy: Option<Policy>, d: Duration)`.

- [x] **Step 1: Write failing tests**

```rust
// cancel.rs
#[test] fn on_cancel_runs_once_and_late_registration_runs_immediately() { /* counter == 1 after cancel()+cancel(); register after cancel → runs */ }
// conformance.rs (+ wire into fake backend's conformance run)
pub fn cancel_ends_prompt_with_denial<H: Harness>(h: &H) { /* script Approve with delay; cancel from another thread after 50 ms; confirm returns Err(Timeout) */ }
// invariants.rs
#[tokio::test(flavor = "multi_thread")]
async fn inv11_timeout_dismisses_prompt_and_denies() {
    let h = Harness::start_with_timeout(None, Duration::from_millis(300)).await;
    h.backend.set_delay(Duration::from_secs(5));
    h.user(UserAction::Approve); // would approve, but too late
    assert!(is_denied(&h.call(get("pass://Test/Github/password")).await));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(h.backend.cancellations(), 1);
}
```

- [x] **Step 2: Run** `cargo nextest run --workspace --features passgate-daemon/insecure-dev,passgate-cli/insecure-dev` — Expected: compile FAIL.

- [x] **Step 3: Implement.**
  - `run_backend`: create `PromptCancel`, pass a clone into the blocking closure, call `cancel.cancel()` in the timeout arm; use `self.approval_timeout` instead of the const.
  - macOS `confirm` and `unlock`: after `fresh_context`, `cancel.on_cancel(move || ctx.invalidate())`. `Retained<LAContext>` is not `Send`; wrap in a private newtype with `#[allow(unsafe_code)] unsafe impl Send` and a `// SAFETY:` citing that `LAContext` may be invalidated from any thread. In `unlock`, map the resulting `errSecUserCanceled`/auth-failed after `is_cancelled()` to `KeyError::Timeout`. `map_la_error` already maps `-4/-9` to denial.
  - Linux stub: add the parameter, ignore it.
  - Update all existing callers/tests of `confirm`/`unlock` to pass `&PromptCancel::default()`.

- [x] **Step 4: Run** the local gate. Expected: PASS. (On a Mac, the macOS backend unit tests compile but the real dialog is checked manually in Task 5.)

- [x] **Step 5: Commit** `🐛 fix(daemon): dismiss the Touch ID dialog when an approval times out`

---

### Task 4: Play the sound for the life of the prompt

**Files:**
- Create: `crates/passgate-daemon/src/sound.rs`
- Modify: `crates/passgate-daemon/src/lib.rs` (`Components.sound`, `mod sound`, re-exports), `crates/passgate-daemon/src/access.rs` (`run_backend`), `crates/passgate-daemon/src/main.rs:93,121` (wire players), `crates/passgate-daemon/tests/common/mod.rs`
- Test: `sound.rs` unit tests, `crates/passgate-daemon/tests/invariants.rs` (or a new `tests/prompt_sound.rs` using `common`)

**Interfaces:**
- Consumes: Task 1 (`Policy::prompt_sound/prompt_sound_repeat`, `SystemSound::path`), Task 3 (`run_backend` timeout/cancel, `Harness::start_with_timeout`), existing `Access::precheck_policy()`.
- Produces:
  - `pub trait SoundPlayer: Send + Sync { fn play(&self, sound: SystemSound) -> SoundGuard; }`
  - `pub struct SoundGuard` — `SoundGuard::none()`, `SoundGuard::on_drop(f: impl FnOnce() + Send + 'static)`; runs `f` on drop.
  - `pub struct AfplayPlayer;` (`#[cfg(target_os = "macos")]`): spawns `/usr/bin/afplay <path>`, stdio null; guard kills and reaps the child. Spawn error → `warn!` and `SoundGuard::none()`.
  - `pub struct NoSound;` (all other builds).
  - `pub struct RecordingPlayer` (`Clone`, `#[cfg(any(test, feature = "insecure-dev"))]`): `plays() -> usize`, `active() -> usize` (guards alive).
  - `pub(crate) fn start_alert(player: Arc<dyn SoundPlayer>, sound: SystemSound, repeat: Option<Duration>) -> AlertTask` — tokio task: play, hold guard; with `repeat`, drop guard and replay every `repeat`; `AlertTask` aborts the task on drop.
  - `Components.sound: Arc<dyn SoundPlayer>`; `Harness.sound: RecordingPlayer`.

- [x] **Step 1: Write failing tests**

```rust
#[tokio::test(flavor = "multi_thread")]
async fn no_sound_by_default() { /* approve a get; sound.plays() == 0 */ }
#[tokio::test(flavor = "multi_thread")]
async fn sound_plays_once_per_prompt() {
    // start_with(Some(Policy::default().with_prompt_sound(Some(SystemSound::Glass))))
    // approve a get → plays() == 1, and after return active() == 0
}
#[tokio::test(flavor = "multi_thread")]
async fn sound_plays_while_locked_from_unverified_policy() {
    // policy with sound committed, daemon locked (fresh harness on that dir, key not in memory);
    // first get (UnlockKey prompt) → plays() == 1
}
#[tokio::test(flavor = "multi_thread")]
async fn sound_repeats_until_timeout_then_stops() {
    // policy: Glass, repeat 5 is the minimum — so test start_alert directly in sound.rs with
    // repeat = 50 ms and a 180 ms drop: plays() in 3..=4, active() == 0 after drop, and
    // plays() unchanged 200 ms later.
}
#[tokio::test(flavor = "multi_thread")]
async fn sound_stops_when_prompt_answered() {
    // policy Glass + repeat 5; fake delay 100 ms, Approve → after response active() == 0;
    // sleep 200 ms, plays() still == 1
}
#[tokio::test(flavor = "multi_thread")]
async fn sound_stops_on_daemon_timeout() {
    // start_with_timeout(policy Glass, 300 ms); delay 5 s → denied; active() == 0
}
```

- [x] **Step 2: Run** the daemon tests — Expected: FAIL.

- [x] **Step 3: Implement.** In `run_backend`, before spawning the blocking call: `let p = self.precheck_policy().await;` and if `p.prompt_sound()` is `Some(s)`, `let _alert = start_alert(Arc::clone(&self.c.sound), s, p.prompt_sound_repeat());`. `_alert` lives to the end of `run_backend`, so every exit (answer, error, timeout) stops it. Do not touch `authorize`'s decision logic. Wire `AfplayPlayer` in the production macOS `Components` and `NoSound` in the insecure-dev one.

- [x] **Step 4: Run** the local gate. Expected: PASS.

- [x] **Step 5: Commit** `✨ feat(daemon): play the prompt sound while Touch ID is waiting`

---

### Task 5: Docs — ADR, manual tests, README

**Files:**
- Create: `docs/decisions/0014-prompt-sound.md`
- Modify: `docs/MANUAL_TESTS.md` (section C), `README.md` (policy settings list), `docs/THREAT_MODEL.md` (one line under residual risks only if it lists unverified reads; otherwise skip)

- [x] **Step 1: Write ADR 0014** (format of 0013: Status/Context/Decision/Consequences): sound settings live in the authenticated policy; while locked they are read via `peek_unverified` — tampering can only silence or change the chime, which a same-user process can do by muting audio anyway; never used for access decisions. Also records: timeout now invalidates the `LAContext`; why custom files and keychain storage were rejected; `PROTOCOL_VERSION` 2.
- [x] **Step 2: Add manual tests** C-n: (a) `pgate policy set prompt-sound Glass` asks Touch ID; next `pgate get` chimes once. (b) `prompt-sound-repeat 5`, leave the prompt: chimes every ~5 s; at 60 s the dialog closes and the chiming stops; `pgate` reports approval timed out. (c) Approve mid-repeat: no further chime. (d) Restart `pgated` (`launchctl kickstart -k`), first prompt still chimes.
- [x] **Step 3: README**: add the two settings to the policy table/list with defaults and allowed values.
- [x] **Step 4: Commit** `📝 docs: ADR 0014 and manual tests for the prompt sound`
