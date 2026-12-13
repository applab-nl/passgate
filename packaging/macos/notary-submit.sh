#!/usr/bin/env bash
# Runs under `pgate run` (see notarize.sh). NOTARY_KEY holds the App Store
# Connect API key: the .p8 contents (PEM) or the same in base64 on one line.
# notarytool only reads the key from a file, so it goes into a private temp
# dir that is removed on exit.
set -euo pipefail
: "${NOTARY_KEY:?} ${NOTARY_KEY_ID:?} ${NOTARY_ISSUER_ID:?}"
umask 077
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
case "$NOTARY_KEY" in
  *"-----BEGIN"*)
    # Rebuild the PEM: a single-line text field may have lost the line breaks.
    body="$(printf '%s' "$NOTARY_KEY" | sed 's/-----[A-Z ]*-----//g' | tr -d ' \t\r\n')"
    { echo "-----BEGIN PRIVATE KEY-----"; printf '%s\n' "$body" | fold -w 64; echo "-----END PRIVATE KEY-----"; } > "$TMP/key.p8"
    unset body ;;
  *) printf '%s' "$NOTARY_KEY" | base64 -D > "$TMP/key.p8" ;;
esac
unset NOTARY_KEY
xcrun notarytool submit "$1" --key "$TMP/key.p8" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER_ID" --wait
