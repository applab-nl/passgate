#!/usr/bin/env bash
# Signs pgate and Passgate.app with hardened runtime, then verifies.
set -euo pipefail
source "$(dirname "$0")/common.sh"
require TEAM_ID
require SIGNING_IDENTITY
[ -f "$HERE/embedded.provisionprofile" ] || { echo "ERROR: packaging/macos/embedded.provisionprofile missing (HUMAN_TODO.md 1.4)" >&2; exit 1; }
cp "$HERE/embedded.provisionprofile" "$APP/Contents/embedded.provisionprofile"
ENT="$DIST/pgated.entitlements"
render "$HERE/pgated.entitlements" "$ENT"
codesign --force --options runtime --timestamp --identifier "$CLI_ID" --sign "$SIGNING_IDENTITY" "$DIST/pgate"
# pgated is the bundle's main executable: signing the bundle signs pgated,
# with the bundle id as its identifier (ADR 0011). Sign it only once.
codesign --force --options runtime --timestamp --identifier "$BUNDLE_ID" --entitlements "$ENT" --sign "$SIGNING_IDENTITY" "$APP"
codesign --verify --strict --deep --verbose=2 "$APP"
codesign --verify --strict --verbose=2 "$DIST/pgate"
codesign -d --entitlements - "$APP/Contents/MacOS/pgated" | grep -q "keychain-access-groups"
REQ="anchor apple generic and certificate leaf[subject.OU] = \"$TEAM_ID\" and identifier \"$BUNDLE_ID\""
codesign --verify -R="$REQ" "$APP/Contents/MacOS/pgated"
spctl -a -vv "$APP" || echo "NOTE: spctl rejects until notarized (notarize.sh)"
echo "Signed."
