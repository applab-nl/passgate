#!/usr/bin/env bash
# Notarizes and staples a zip of Passgate.app plus pgate.
set -euo pipefail
source "$(dirname "$0")/common.sh"
require NOTARY_PROFILE
ZIP="$DIST/Passgate-$VERSION.zip"
rm -f "$ZIP"
# Submit the app AND pgate: a bare CLI binary cannot be stapled, so
# Gatekeeper checks it online, which only passes if it was notarized.
SUBMIT="$DIST/notary-submit"
rm -rf "$SUBMIT" "$DIST/Passgate-submit.zip" && mkdir -p "$SUBMIT"
ditto "$APP" "$SUBMIT/Passgate.app"
cp "$DIST/pgate" "$SUBMIT/pgate"
ditto -c -k "$SUBMIT" "$DIST/Passgate-submit.zip"
rm -rf "$SUBMIT"
xcrun notarytool submit "$DIST/Passgate-submit.zip" --keychain-profile "$NOTARY_PROFILE" --wait
xcrun stapler staple "$APP"
spctl -a -vv "$APP"
(cd "$DIST" && ditto -c -k --keepParent Passgate.app "$ZIP" && zip -j "$ZIP" pgate)
shasum -a 256 "$ZIP"
echo "Notarized: $ZIP"
