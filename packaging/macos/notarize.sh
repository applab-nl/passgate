#!/usr/bin/env bash
# Notarizes and staples a zip of Passgate.app plus pgate.
set -euo pipefail
source "$(dirname "$0")/common.sh"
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
if [ -n "${NOTARY_KEY_REF:-}" ]; then
  # App Store Connect API key, Key ID and Issuer ID from Proton Pass: pgate
  # run resolves the pass:// references after one Touch ID.
  require NOTARY_KEY_ID_REF
  require NOTARY_ISSUER_ID_REF
  NOTARY_KEY="$NOTARY_KEY_REF" NOTARY_KEY_ID="$NOTARY_KEY_ID_REF" NOTARY_ISSUER_ID="$NOTARY_ISSUER_ID_REF" \
    pgate run -- "$HERE/notary-submit.sh" "$DIST/Passgate-submit.zip"
else
  require NOTARY_PROFILE
  xcrun notarytool submit "$DIST/Passgate-submit.zip" --keychain-profile "$NOTARY_PROFILE" --wait
fi
xcrun stapler staple "$APP"
spctl -a -vv "$APP"
(cd "$DIST" && ditto -c -k --keepParent Passgate.app "$ZIP" && zip -j "$ZIP" pgate)
(cd "$DIST" && shasum -a 256 "$(basename "$ZIP")" | tee "$(basename "$ZIP").sha256")
echo "Notarized: $ZIP"
