#!/usr/bin/env bash
# One-time setup so sign.sh and notarize.sh get their secrets through pgate
# (Touch ID) instead of keychain password prompts. Run it in a normal Terminal:
#
#   packaging/macos/setup-release-secrets.sh <vault> <AuthKey_KEYID.p8> <issuer-id>
#
# It:
# 1. stores a new random password for a dedicated signing keychain in Proton Pass,
# 2. creates that keychain (locks on sleep and after 5 minutes),
# 3. copies the Developer ID identity (SIGNING_IDENTITY) into it from the login
#    keychain. macOS asks for your login password here, once per identity,
# 4. stores the notary API key (.p8, base64) in Proton Pass,
# 5. appends the references to config.local.env.
# Nothing is deleted from the login keychain; remove the identity there
# yourself once signing from the new keychain works.
set -euo pipefail
source "$(dirname "$0")/common.sh"
require SIGNING_IDENTITY
[ $# -eq 3 ] || { echo "usage: $0 <vault> <AuthKey_KEYID.p8> <issuer-id>" >&2; exit 2; }
VAULT="$1" P8="$2" ISSUER="$3"
[ -f "$P8" ] || { echo "ERROR: $P8 not found" >&2; exit 1; }
KEY_ID="$(basename "$P8" .p8)"; KEY_ID="${KEY_ID#AuthKey_}"
KC="$HOME/Library/Keychains/passgate-signing.keychain-db"
KC_ITEM="passgate-signing-keychain"
NOTARY_ITEM="passgate-notary-key"
LOCAL="$HERE/config.local.env"
[ ! -e "$KC" ] || { echo "ERROR: $KC already exists; delete it first to start over" >&2; exit 1; }
if grep -q '^SIGNING_KEYCHAIN=' "$LOCAL" 2>/dev/null; then
  echo "ERROR: config.local.env already has SIGNING_KEYCHAIN; remove those lines to start over" >&2; exit 1
fi

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
umask 077

echo "1/4 Storing the signing keychain password in Proton Pass ($VAULT/$KC_ITEM). Approve with Touch ID."
PW="$(openssl rand -base64 32)"
printf '%s\n' "$PW" | pgate item create --vault "$VAULT" --type login --title "$KC_ITEM" --password-stdin

echo "2/4 Creating $KC"
printf '%s\n%s\n' "$PW" "$PW" | security create-keychain "$KC" >/dev/null
security set-keychain-settings -l -u -t 300 "$KC"
printf '%s' "$PW" | security unlock-keychain "$KC" >/dev/null
# Keep it on the search list so codesign finds the intermediate certificates.
# shellcheck disable=SC2046
security list-keychains -d user -s $(security list-keychains -d user | tr -d '"') "$KC"

echo "3/4 Copying the Developer ID identity. macOS asks for your login password (once per identity)."
P12PW="$(openssl rand -hex 16)"   # throwaway, protects only the temp file
security export -k "$HOME/Library/Keychains/login.keychain-db" -t identities -f pkcs12 -P "$P12PW" -o "$TMP/id.p12"
security import "$TMP/id.p12" -k "$KC" -f pkcs12 -P "$P12PW" -T /usr/bin/codesign >/dev/null
# Keep only SIGNING_IDENTITY (a SHA-1 hash or the full name).
security find-identity -v -p codesigning "$KC" | sed -n 's/^ *[0-9]*) \([0-9A-F]\{40\}\) "\(.*\)"$/\1 \2/p' |
  while read -r hash name; do
    if [ "$hash" != "$SIGNING_IDENTITY" ] && [ "$name" != "$SIGNING_IDENTITY" ]; then
      security delete-identity -Z "$hash" "$KC" >/dev/null
    fi
  done
printf '%s' "$PW" | security set-key-partition-list -S apple-tool:,apple:,codesign: -s "$KC" >/dev/null
unset PW
security lock-keychain "$KC"

echo "4/4 Storing the notary API key in Proton Pass ($VAULT/$NOTARY_ITEM). Approve with Touch ID."
{ base64 -i "$P8" | tr -d '\n'; echo; } | pgate item create --vault "$VAULT" --type login --title "$NOTARY_ITEM" --username "$KEY_ID" --password-stdin

cat >> "$LOCAL" <<CONF
SIGNING_KEYCHAIN="$KC"
SIGNING_KEYCHAIN_PASSWORD_REF="pass://$VAULT/$KC_ITEM/password"
NOTARY_KEY_REF="pass://$VAULT/$NOTARY_ITEM/password"
NOTARY_KEY_ID="$KEY_ID"
NOTARY_ISSUER_ID="$ISSUER"
CONF
echo "Done. sign.sh and notarize.sh now ask for Touch ID instead of a password."
