#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Guided run of MANUAL_TESTS.md C7-C13 (prompt sound and dialog dismissal on
# timeout). The script sets the policy, runs every command, restarts the
# daemon, times each prompt and checks exit codes and messages itself. You
# only touch the sensor (or leave a prompt alone) and answer y/n for what only
# a person can hear or see.
#
# Usage: scripts/manual-test-prompt-sound.sh [pass://Vault/Item/field]
#   Default item: pass://PassgateTest/Sample/password (same as MANUAL_TESTS).
#   PGATE=/path/to/pgate overrides the binary (default: pgate on PATH).
#
# Needs: a signed, installed Passgate.app with pgated running and logged in.
# Each `policy set` asks for Touch ID. Secrets are never printed: `get` output
# goes to /dev/null. A report is written to target/manual-tests/.

set -uo pipefail

PGATE="${PGATE:-pgate}"
REF="${1:-pass://PassgateTest/Sample/password}"
SERVICE="gui/$(id -u)/nl.applab.passgate"
TIMEOUT_SECS=60
REPORT_DIR="target/manual-tests"
REPORT="$REPORT_DIR/prompt-sound-$(date +%Y%m%d-%H%M%S).md"
ERR="$(mktemp -t pgate-mt)"
trap 'rm -f "$ERR"' EXIT

PASS=0
FAIL=0
RESULTS=()

bold() { printf '\n\033[1m%s\033[0m\n' "$*"; }
info() { printf '  %s\n' "$*"; }
ok() { printf '  \033[32m✓ %s\033[0m\n' "$*"; }
bad() { printf '  \033[31m✗ %s\033[0m\n' "$*"; }

# record ID RESULT DETAIL
record() {
    RESULTS+=("| $1 | $2 | $3 |")
    if [[ $2 == PASS ]]; then PASS=$((PASS + 1)); else FAIL=$((FAIL + 1)); fi
}

# ask "question" -> 0 for yes, 1 for no
ask() {
    local a
    while true; do
        read -r -p "  → $1 [y/n] " a </dev/tty
        case "$a" in
            y | Y) return 0 ;;
            n | N) return 1 ;;
        esac
    done
}

pause() { read -r -p "  → $1 Press Enter when ready. " _ </dev/tty; }

# run_get: runs `pgate get REF`, sets RC, ELAPSED and MSG (stderr, one line).
run_get() {
    local start end
    start=$(date +%s)
    "$PGATE" get "$REF" >/dev/null 2>"$ERR"
    RC=$?
    end=$(date +%s)
    ELAPSED=$((end - start))
    MSG="$(tr '\n' ' ' <"$ERR")"
    info "exit $RC after ${ELAPSED}s${MSG:+: $MSG}"
}

# policy_set NAME VALUE: needs Touch ID.
policy_set() {
    info "pgate policy set $1 $2   (touch the sensor)"
    if ! "$PGATE" policy set "$1" "$2" >/dev/null 2>"$ERR"; then
        bad "policy set $1 $2 failed: $(cat "$ERR")"
        return 1
    fi
}

# policy_field KEY: value from `pgate --json policy show` ("null" if unset).
policy_field() {
    "$PGATE" --json policy show 2>/dev/null |
        sed -En "s/.*\"$1\":[[:space:]]*(\"[^\"]*\"|[^,}]*).*/\1/p" | tr -d '"'
}

restart_daemon() {
    info "restarting pgated ($SERVICE)"
    launchctl kickstart -k "$SERVICE" || {
        bad "launchctl kickstart failed"
        return 1
    }
    for _ in $(seq 1 50); do
        "$PGATE" status >/dev/null 2>&1 && return 0
        sleep 0.2
    done
    bad "pgated did not come back within 10 s"
    return 1
}

timed_out_ok() { [[ $RC -eq 3 && $MSG == *"timed out"* && $ELAPSED -ge $((TIMEOUT_SECS - 3)) && $ELAPSED -le $((TIMEOUT_SECS + 10)) ]]; }

# --- preflight ---------------------------------------------------------------

bold "Passgate manual tests C7-C13: prompt sound"
command -v "$PGATE" >/dev/null || {
    echo "pgate not found (set PGATE=/path/to/pgate)" >&2
    exit 1
}
if ! "$PGATE" --json status 2>/dev/null | grep -q '"logged_in":[[:space:]]*true'; then
    echo "pgated is not running or not logged in; run \`pgate login\` first" >&2
    exit 1
fi
if ! "$PGATE" --json policy show 2>/dev/null | grep -q '"prompt_sound"'; then
    echo "this pgate/pgated has no prompt-sound support; install a signed build of this branch first" >&2
    exit 1
fi
ORIG_TTL=$(policy_field grant_ttl_secs)
ORIG_SOUND=$(policy_field prompt_sound)
ORIG_REPEAT=$(policy_field prompt_sound_repeat_secs)
info "item: $REF"
info "current policy: grant-ttl=$ORIG_TTL prompt-sound=$ORIG_SOUND prompt-sound-repeat=$ORIG_REPEAT"
info "Turn the volume up. Expect about 10 Touch ID prompts and two 60 s waits."
pause "Ready?"

# --- setup -------------------------------------------------------------------

bold "Setup: grants off, sound Glass, play once"
policy_set grant-ttl 0 && policy_set prompt-sound Glass && policy_set prompt-sound-repeat 0 || {
    echo "setup failed; nothing else was run" >&2
    exit 1
}
ok "policy set"

# --- C7 ----------------------------------------------------------------------

bold "C7: a prompt plays the sound once"
info "A Touch ID prompt will appear. Listen, then approve it."
pause "Listen for the chime."
run_get
if [[ $RC -eq 0 ]] && ask "Did you hear Glass exactly once when the prompt appeared?"; then
    record C7 PASS "chime heard once"; ok "C7"
else
    record C7 FAIL "exit $RC; chime not confirmed"; bad "C7"
fi

# --- C13 ---------------------------------------------------------------------

bold "C13: answering at once still chimed, and nothing follows"
policy_set prompt-sound-repeat 5 || exit 1
info "Approve the next prompt immediately. The script then waits 8 s."
pause "Get your finger ready."
run_get
sleep 8
if [[ $RC -eq 0 ]] && ask "One chime as the prompt appeared, and none during the 8 s after you approved?"; then
    record C13 PASS "one chime, silence after"; ok "C13"
else
    record C13 FAIL "exit $RC; not confirmed"; bad "C13"
fi

# --- C9 ----------------------------------------------------------------------

bold "C9: approving mid-repeat stops the chime"
info "Wait for TWO chimes (about 5 s apart), then approve. The script then waits 8 s."
pause "Start."
run_get
sleep 8
if [[ $RC -eq 0 && $ELAPSED -ge 4 ]] && ask "Chimes about 5 s apart, and none after you approved?"; then
    record C9 PASS "approved after ${ELAPSED}s, silence after"; ok "C9"
else
    record C9 FAIL "exit $RC after ${ELAPSED}s; not confirmed"; bad "C9"
fi

# --- C8 + C12 ----------------------------------------------------------------

bold "C8: an ignored prompt chimes until the 60 s timeout, then closes"
info "Do NOT touch the prompt. Watch it for about a minute."
pause "Start."
run_get
if timed_out_ok; then ok "timed out after ${ELAPSED}s with exit 3"; else bad "expected exit 3, \"timed out\", ~${TIMEOUT_SECS}s"; fi
if timed_out_ok && ask "Chime about every 5 s, and at the timeout the dialog closed AND the chiming stopped?"; then
    record C8 PASS "timeout after ${ELAPSED}s, dialog closed, silence"; ok "C8"
else
    record C8 FAIL "exit $RC after ${ELAPSED}s; not confirmed"; bad "C8"
    ask "Is a Touch ID dialog still on screen?" && info "Cancel it by hand before continuing."
fi

bold "C12: the next request after a timeout is served normally"
info "Approve the next prompt as soon as it appears."
run_get
if [[ $RC -eq 0 && $ELAPSED -le 20 ]] && ask "Did the prompt appear right away?"; then
    record C12a PASS "after C8: served in ${ELAPSED}s"; ok "C12 (after C8)"
else
    record C12a FAIL "after C8: exit $RC after ${ELAPSED}s"; bad "C12 (after C8)"
fi

# --- C10 ---------------------------------------------------------------------

bold "C10: the key-unlock prompt (first after a restart) chimes too"
restart_daemon || exit 1
info "The next prompt unlocks the key. Listen, then approve."
pause "Start."
run_get
if [[ $RC -eq 0 ]] && ask "Did the key-unlock prompt chime?"; then
    record C10 PASS "unlock prompt chimed"; ok "C10"
else
    record C10 FAIL "exit $RC; not confirmed"; bad "C10"
fi

# --- C11 + C12 ---------------------------------------------------------------

bold "C11: an ignored key-unlock prompt closes at 60 s (must be observed)"
restart_daemon || exit 1
info "Do NOT touch the prompt. Watch whether the dialog itself closes at the timeout."
pause "Start."
run_get
if timed_out_ok; then ok "timed out after ${ELAPSED}s with exit 3"; else bad "expected exit 3, \"timed out\", ~${TIMEOUT_SECS}s"; fi
if timed_out_ok && ask "At the timeout, did the key-unlock dialog close by itself AND the chiming stop?"; then
    record C11 PASS "unlock dialog closed at ${ELAPSED}s"; ok "C11"
else
    record C11 FAIL "exit $RC after ${ELAPSED}s; dialog did not close or chime continued"; bad "C11"
    ask "Is a Touch ID dialog still on screen?" && info "Cancel it by hand before continuing."
fi

bold "C12: the next request after an unlock timeout is served normally"
info "Approve the next prompt as soon as it appears."
run_get
if [[ $RC -eq 0 && $ELAPSED -le 20 ]] && ask "Did the prompt appear right away?"; then
    record C12b PASS "after C11: served in ${ELAPSED}s"; ok "C12 (after C11)"
else
    record C12b FAIL "after C11: exit $RC after ${ELAPSED}s"; bad "C12 (after C11)"
fi

# --- restore and report ------------------------------------------------------

bold "Restore the policy you started with?"
info "was: grant-ttl=$ORIG_TTL prompt-sound=$ORIG_SOUND prompt-sound-repeat=$ORIG_REPEAT"
if ask "Restore it (up to 3 Touch ID prompts)?"; then
    [[ $ORIG_SOUND == null || -z $ORIG_SOUND ]] && ORIG_SOUND=off
    policy_set prompt-sound "$ORIG_SOUND"
    policy_set prompt-sound-repeat "${ORIG_REPEAT:-0}"
    policy_set grant-ttl "${ORIG_TTL:-60}"
fi

mkdir -p "$REPORT_DIR"
{
    echo "# Manual tests C7-C13 (prompt sound)"
    echo
    echo "- Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "- Commit: $(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
    echo "- pgate: $("$PGATE" --version 2>/dev/null || echo unknown)"
    echo "- Item: $REF"
    echo
    echo "| Test | Result | Detail |"
    echo "|---|---|---|"
    printf '%s\n' "${RESULTS[@]}"
} >"$REPORT"

bold "Done: $PASS passed, $FAIL failed"
printf '%s\n' "${RESULTS[@]}"
info "report: $REPORT"
[[ $FAIL -eq 0 ]]
