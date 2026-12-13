#!/usr/bin/env bash
# Runs under `pgate run` (see notarize.sh). NOTARY_KEY_B64 holds the App Store
# Connect API key (.p8, base64 on one line). notarytool only reads the key
# from a file, so it goes into a private temp dir that is removed on exit.
set -euo pipefail
: "${NOTARY_KEY_B64:?} ${NOTARY_KEY_ID:?} ${NOTARY_ISSUER_ID:?}"
umask 077
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
printf '%s' "$NOTARY_KEY_B64" | base64 -D > "$TMP/key.p8"
unset NOTARY_KEY_B64
xcrun notarytool submit "$1" --key "$TMP/key.p8" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER_ID" --wait
