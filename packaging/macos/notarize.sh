#!/usr/bin/env bash
# Notarizes and staples a zip of Passgate.app plus pgate.
set -euo pipefail
source "$(dirname "$0")/common.sh"
require NOTARY_PROFILE
ZIP="$DIST/Passgate-$VERSION.zip"
rm -f "$ZIP"
(cd "$DIST" && ditto -c -k --keepParent Passgate.app "Passgate-app.zip")
xcrun notarytool submit "$DIST/Passgate-app.zip" --keychain-profile "$NOTARY_PROFILE" --wait
xcrun stapler staple "$APP"
spctl -a -vv "$APP"
(cd "$DIST" && ditto -c -k --keepParent Passgate.app "$ZIP" && zip -j "$ZIP" pgate)
shasum -a 256 "$ZIP"
echo "Notarized: $ZIP"
