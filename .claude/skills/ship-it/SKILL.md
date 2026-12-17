---
name: ship-it
description: Passgate's end-of-session shipping workflow — runs the Rust local gate (fmt, clippy, nextest), supply-chain and release-guard checks when relevant, checks INV-n test naming and ADRs, commits, pushes, opens a PR, monitors CI and review findings, pauses for a Touch ID / signing manual-test checklist when the macOS backend, daemon or packaging changed, then merge-commits, cleans up, and offers to run the signed release when the version was bumped. Use whenever the user says "ship it", "/ship-it", "wrap up the session", "close out", "let's land this", "we're done — push and PR", or otherwise signals they want to hand off the current branch's work and finish cleanly. Also use it when the user wants to review or upgrade this skill ("upgrade our ship-it skill"). Prefer this skill over ad-hoc git/gh commands when the user wants the full close-out flow, not just a single step.
---

<!--
generated-by: install-ship-it
generated-from: ship-it@1.4.0
generated-on: 2026-12-13
steps: [local-gate, supply-chain, release-guard, invariant-adr-check, docs-sync, manual-verification, release-offer]
-->

# Ship It (passgate)

Takes a feature branch from "code is done" to "merged and cleaned up" without further prompting. Pause only for blockers that need a human: a merge conflict, an ambiguous fix, a severity call you can't make confidently, the manual Touch ID checklist, and the release offer.

Read `CLAUDE.md` and `HANDOVER.md` §3 (invariants) and §11 (conventions) if they are not already in context.

## Preconditions

Before anything else:

- In a git repo (`git rev-parse --git-dir`).
- **Not** on `main`. Refuse and explain: this skill ships feature branches.
- `gh auth status` succeeds.
- `git log main..HEAD` or the working tree has something to ship. Otherwise report and stop.

If any fails, report the specific problem and stop.

### Re-entry guard

Run first on every invocation, including a resumed or woken one: `gh pr view --json number,state,mergedAt,url`.

- **`MERGED`**: go straight to [Step 7 cleanup](#step-7--merge-and-clean-up), skipping the merge, then [Step 8](#step-8--release-offer). If cleanup is done too, print `result: PR #N was already merged; nothing left to do` and stop. Don't re-check CI and don't schedule anything.
- **`CLOSED`** (not merged): report it and stop.
- **`OPEN`**: continue at the step matching the current state (see Step 2).

## Changed paths

Compute once: `git diff main...HEAD --name-only` plus `git status --short`. The path-gated steps below use this list. A branch that only touches `docs/`, `*.md` or `.claude/` skips Steps 1b–1d and Step 5 and says so in one line.

## Step 1 — Pre-commit checks

Fix any failure before committing. Never weaken a check (no `#[allow]` to silence clippy without a reason in a comment, no `#[ignore]` on a failing test) to get past it.

### 1a. Local gate (always, unless docs-only)

```bash
cargo fmt --all --check
cargo clippy --all-targets --features passgate-daemon/insecure-dev,passgate-cli/insecure-dev -- -D warnings
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace --features passgate-daemon/insecure-dev,passgate-cli/insecure-dev
```

`cargo fmt --all --check` failing → run `cargo fmt --all` and include the result. Pipe test output through `tail` to keep context small. Pass = all four exit 0.

### 1b. Supply chain

Runs when changed paths match `Cargo.toml`, `**/Cargo.toml`, `Cargo.lock`, `deny.toml`, `.cargo/audit.toml`.

```bash
cargo deny check && cargo audit
```

The advisory ignores in `deny.toml` and `.cargo/audit.toml` must stay in step. A new dependency must have a GPL-3.0-compatible licence. A new advisory is a stop: surface it to the user, don't add an ignore on your own.

### 1c. Release guard

Runs when changed paths match `**/Cargo.toml` (features), `packaging/**`, `scripts/check-release-features.sh`.

```bash
PASSGATE_TEAM_ID=CITEST0000 cargo build --release -p passgate-daemon -p passgate-cli --features passgate-daemon/production,passgate-cli/production
scripts/check-release-features.sh
```

Pass = both exit 0 (no `insecure-dev` in a production build).

### 1d. Invariant and ADR check

Runs when changed paths match `crates/**`.

- A test added or changed that covers a security invariant names its id (`INV-1` … `INV-13`) in the test name or doc comment (HANDOVER §3).
- A design decision made on this branch (new mechanism, changed trust boundary, new dependency with a trade-off) has an ADR in `docs/decisions/NNNN-title.md`, numbered after the highest existing one.

Report gaps to the user and fix the test naming. Don't write an ADR unasked: ask whether one is needed.

### 1e. Docs sync

Update `README.md`, `HANDOVER.md` or `docs/` (e.g. `docs/MANUAL_TESTS.md`, `docs/RELEASING.md`) where the change makes them wrong. Never recreate `HUMAN_TODO.md`, `docs/PROGRESS.md` or `spikes/`.

## Step 2 — Commit

Check `git status`:

- **Clean tree + branch pushed + PR exists**: skip to Step 5.
- **Clean tree + no PR yet**: skip to Step 4.
- **Dirty tree**: stage and commit.

When committing:

- `git add` specific paths from `git status --short`. **Never** `git add -A` or `git add .`. Never stage `packaging/macos/config.local.env`, `embedded.provisionprofile`, or anything holding a real secret.
- Message: `emoji type(scope): subject` (✨feat, 🐛fix, ♻️refactor, ✅test, 📝docs, 🔧chore, ⚡perf, 👷ci, 🔒 for security fixes), scope = crate or area (`daemon`, `cli`, `homebrew`, `packaging`). Body explains the *why*. Pass it via HEREDOC.
- No pre-commit hooks exist. Never `--amend`, never `--no-verify`.

## Step 3 — Push

```bash
git push -u origin HEAD
```

Rejected (non-fast-forward) → stop and surface it. Never force-push.

## Step 4 — Create PR

Skip if `gh pr view` returns one. Otherwise `gh pr create --title "..." --body "$(cat <<'EOF' ... EOF)"`:

```markdown
## Summary
- <1-3 bullets on what changed and why>

## Test plan
- [x] Local gate: fmt, clippy, nextest
- [ ] <path-gated checks that ran, and the manual checklist if Step 5b applies>
```

Title under 70 chars, no trailing period. Capture the PR number and URL. Mention that the user can run `/code-review ultra` themselves for a deep review (this skill can't launch it).

## Step 5 — Monitor

### 5a. CI and reviews

`ci.yml` runs `test` (macOS + Linux), `release-guard`, `supply-chain` and `fuzz-smoke` on the PR.

Wait inside this run. Never re-invoke `/ship-it`.

1. **CI**: one background watcher, Bash with `run_in_background: true`:
   ```bash
   gh pr checks <number> --watch --interval 30 --fail-fast
   ```
   Don't poll or sleep. Exit 0 = green; non-zero = Step 6.
2. **Review bots** (CI green, a Claude/ultrareview comment expected): `Monitor` with an until-loop checking `gh pr view <number> --json reviews,comments` every 60s, 20-minute ceiling. On timeout, continue if nothing blocking was posted and say so.
3. **Fallback** only when neither is available: `ScheduleWakeup` (300s, then 60–120s), prompt `continue ship-it for PR #<number>`.

Also read inline comments: `gh api repos/{owner}/{repo}/pulls/<number>/comments`.

### 5b. Manual Touch ID / signing checklist

Runs when changed paths match `crates/passgate-backend-macos/**`, `crates/passgate-daemon/**`, `crates/passgate-cli/**`, `packaging/macos/**`, `crates/passgate-proto/**`. CI cannot run these: Linux can't build the macOS backend and nothing in CI has a finger.

Run this while CI is in flight. Build a short checklist from the change and the matching sections of `docs/MANUAL_TESTS.md`:

- Always for backend-macos changes: A0 (`cargo test -p passgate-backend-macos`, then each `--ignored` manual test **by its full name, one command at a time**: `-- --ignored manual_confirm_shows_prompt_and_approves` (touch), then `-- --ignored manual_confirm_cancel_denies` (Cancel). A shared prefix runs them in parallel: two identical dialogs appear at once and the touch and Cancel land on the wrong tests).
- Signed-install sections (A1–A6, C, D) when the daemon, CLI, approval path or packaging changed. Their prerequisite is `packaging/macos/build-app.sh && packaging/macos/sign.sh && packaging/macos/install-dev.sh`; `install-dev.sh` needs sudo, so the user runs it in a normal Terminal.
- E (clean account install) only for `packaging/**` changes to install/uninstall or the launchd plist.

Run what you can yourself (the unsigned A0 step 1). For the rest, pause with `AskUserQuestion`: list the exact commands and expected results per section, options **Pass** / **Fail (describe)** / **Skip with reason**. Fail → treat as a blocker (Step 6). Skip → note it in the PR body's test plan.

## Step 6 — Triage blockers

Act when:

- **CI failed**: `gh run view <run-id> --log-failed | tail -80`, fix the cause, loop back to Step 1. A failure only on `ubuntu-latest` usually means a `cfg(target_os)` gap.
- **A comment or review is labeled critical or high** (`[critical]`, `**Severity: High**`, ultrareview-style headers): fix and loop back to Step 1. Any finding that a security invariant (INV-n) is violated counts as critical, labeled or not.
- **The manual checklist failed**: fix and loop back.
- **Merge conflict** (`mergeStateStatus: DIRTY`): surface to the user; don't auto-resolve.

Not blockers (report, don't auto-fix): comments without explicit critical/high severity, nitpicks, CI warnings on passing checks. Unsure about severity → ask via `AskUserQuestion`.

## Step 7 — Merge and clean up

Only when all CI checks pass, `mergeable: MERGEABLE` and `mergeStateStatus: CLEAN`, no outstanding blockers, and Step 5b passed or was skipped with a reason.

```bash
gh pr merge <number> --merge --delete-branch
```

Regular merge commit (not squash, not rebase). If a permission check refuses the merge, ask once with `AskUserQuestion`; don't retry or rephrase.

### Cleanup

GitHub's `MERGED` state is the proof of merge, so `branch -D` is correct afterwards. Resolve paths first and use `git -C` with absolute paths:

```bash
WT=$(git rev-parse --show-toplevel)
ROOT=$(git worktree list --porcelain | head -1 | sed 's/^worktree //')
BRANCH=$(git branch --show-current)
```

**Linked worktree** (`$WT` ≠ `$ROOT`):

1. `git -C "$WT" status --porcelain` must be empty apart from gitignored files. Otherwise stop and show the user.
2. If this session entered it with `EnterWorktree`, call `ExitWorktree` with `remove`. Otherwise: `phantom delete <name>` if `phantom list` shows it, else `git -C "$ROOT" worktree remove "$WT"`. Never `--force`.
3. `git -C "$ROOT" branch -D "$BRANCH"`
4. `git -C "$ROOT" fetch origin --prune`; `git -C "$ROOT" pull --ff-only` only if the primary checkout is on a clean `main`.

**Primary checkout**: `git switch main`, `git pull --ff-only`, `git branch -D "$BRANCH"`.

**Leftovers**: list other local branches with merged PRs and worktrees whose branch is gone, in one line, and offer to remove them. Don't delete them unasked.

## Step 8 — Release offer

Runs when the merged diff changed `version` under `[workspace.package]` in the root `Cargo.toml` (`git diff <merge-base>..<merge-commit> -- Cargo.toml`). Otherwise skip silently.

Ask with `AskUserQuestion`: "PR #N bumped passgate to v<ver>. Run the signed release now?" — **Release now** / **Later**.

**Release now** (docs/RELEASING.md §4):

1. Verify the primary checkout is on `main`, clean, and equal to `origin/main` (`git -C "$ROOT" rev-parse HEAD origin/main`). If not, stop and say why.
2. Run `packaging/macos/release.sh` from `$ROOT`. It builds, signs and notarizes (Touch ID prompts via pgate: tell the user to watch for them, one for the signing keychain and one for the notary key), then pushes tag `v<ver>` and creates the GitHub release with `Passgate-<ver>.zip` and `.sha256`. Pass = exit 0 and `gh release view v<ver>` shows both assets. `pgate: not approved` (exit 3) means a Touch ID prompt was cancelled or timed out: nothing was tagged or published, so ask the user to be ready and rerun.
3. Verify the published zip, not the local build: `gh release download v<ver>` into a temp dir, `shasum -a 256 -c` the `.sha256`, unzip, then `codesign --verify --strict --test-requirement="=<the requirement in passgate.rb's postflight>" pgate`, `spctl -a -t install -vv pgate` (expect `Notarized Developer ID`) and `pgate --version` (expect `<ver>`).
4. Update `version` and `sha256` in `packaging/homebrew/passgate.rb` from the `.sha256` asset. That edit goes on a new branch (`chore/cask-v<ver>`) and ships through this skill, since `main` is never committed to directly.
5. Publish the cask to the tap `applab-nl/homebrew-tap` (what `brew` actually reads), once step 4's cask is final:
   - Clone the tap into a temp dir (outside any worktree). Its `Casks/passgate.rb` must equal the repo's **previous** cask (`git show <previous-release-commit>:packaging/homebrew/passgate.rb`). If it differs, someone changed the tap by hand: stop and show the diff instead of overwriting it.
   - Branch `cask-v<ver>`, copy the new `packaging/homebrew/passgate.rb` to `Casks/passgate.rb`, `git add` it, commit `🔧 chore(passgate): v<ver>` (global git identity), push, and open a PR on the tap. Never push the tap's `main` directly.
   - The tap has no CI (`brew style` can't load a cask from a path), so merge once `mergeStateStatus` is `CLEAN`: `gh pr merge <n> -R applab-nl/homebrew-tap --merge --delete-branch`.
   - Pass = `gh api repos/applab-nl/homebrew-tap/contents/Casks/passgate.rb --jq .content | base64 -D` shows the new `version` and `sha256`.

**Later**: print the RELEASING.md §4 steps in one block, plus the tap step above.

## Final report

End with one `result:` line, e.g.:

```
result: Merged PR #12 (🐛 fix(daemon): …); manual checklist A0+A2 passed; branch + worktree cleaned up; v0.1.1 released
```

## Edge cases

- **Multiple PRs from this branch**: surface to the user.
- **Required reviewers not approved**: `mergeStateStatus` shows it. Wait, or surface as a decision.
- **Upstream `pass` tag bump** in the diff: re-check the accepted advisories and licence risks listed in docs/RELEASING.md "Known release risks" before pushing.
