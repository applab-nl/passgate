#!/usr/bin/env bash
# One-time setup so sign.sh gets the signing key through pgate (Touch ID)
# instead of a keychain password prompt. Run it in a normal Terminal:
#
#   packaging/macos/setup-release-secrets.sh <vault>
#
# It:
# 1. stores a new random password for a dedicated signing keychain in Proton Pass,
# 2. creates that keychain (locks on sleep and after 5 minutes),
# 3. copies the Developer ID identity (SIGNING_IDENTITY) into it from the login
#    keychain. macOS asks for your login password here, once per identity,
# 4. appends the references to config.local.env.
# The notary API key is not handled here: point NOTARY_KEY_REF,
# NOTARY_KEY_ID_REF and NOTARY_ISSUER_ID_REF at your Proton Pass item
# (docs/RELEASING.md).
# Nothing is deleted from the login keychain; remove the identity there
# yourself once signing from the new keychain works.
set -euo pipefail
source "$(dirname "$0")/common.sh"
require SIGNING_IDENTITY
[ $# -eq 1 ] || { echo "usage: $0 <vault>" >&2; exit 2; }
VAULT="$1"
KC="$HOME/Library/Keychains/passgate-signing.keychain-db"
KC_ITEM="passgate-signing-keychain"
LOCAL="$HERE/config.local.env"
[ ! -e "$KC" ] || { echo "ERROR: $KC already exists; delete it first to start over" >&2; exit 1; }
if grep -q '^SIGNING_KEYCHAIN=' "$LOCAL" 2>/dev/null; then
  echo "ERROR: config.local.env already has SIGNING_KEYCHAIN; remove those lines to start over" >&2; exit 1
fi

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
umask 077

REF="pass://$VAULT/$KC_ITEM/password"
echo "1/3 Signing keychain password in Proton Pass ($REF). Approve with Touch ID."
# Reuse the item if an earlier run created it; exit code 6 means not found.
rc=0
PW="$(pgate get "$REF")" || rc=$?
if [ "$rc" -eq 6 ]; then
  PW="$(openssl rand -hex 32)"
  printf '%s\n' "$PW" | pgate item create --vault "$VAULT" --type login --title "$KC_ITEM" --password-stdin
elif [ "$rc" -ne 0 ]; then
  echo "ERROR: could not read $REF (pgate exit $rc)" >&2; exit 1
fi
case "$PW" in *'"'* | *'\'*) echo "ERROR: the keychain password must not contain quotes or backslashes" >&2; exit 1 ;; esac

echo "2/3 Creating $KC"
# `security -i` reads its commands from stdin, so the password is never in
# argv and never asked for at the terminal.
printf 'create-keychain -p "%s" "%s"\nunlock-keychain -p "%s" "%s"\n' "$PW" "$KC" "$PW" "$KC" | security -i
security set-keychain-settings -l -u -t 300 "$KC"
# Keep it on the search list so codesign finds the intermediate certificates.
# shellcheck disable=SC2046
security list-keychains -d user -s $(security list-keychains -d user | tr -d '"') "$KC"

echo "3/3 Copying the Developer ID identity. macOS asks for your login password (once per identity)."
P12PW="$(openssl rand -hex 16)"   # throwaway, protects only the temp file
security export -k "$HOME/Library/Keychains/login.keychain-db" -t identities -f pkcs12 -P "$P12PW" -o "$TMP/id.p12"
security import "$TMP/id.p12" -k "$KC" -f pkcs12 -P "$P12PW" -T /usr/bin/codesign >/dev/null
# Keep only SIGNING_IDENTITY. The export took every identity in the login keychain, so first resolve
# it to one hash: a name is allowed only when exactly one valid code-signing identity carries it
# (several Developer ID identities of one person share a name).
if [[ "$SIGNING_IDENTITY" =~ ^[0-9A-F]{40}$ ]]; then
  KEEP="$SIGNING_IDENTITY"
else
  KEEP="$(security find-identity -v -p codesigning "$KC" \
    | sed -n 's/^ *[0-9]*) \([0-9A-F]\{40\}\) "\(.*\)"$/\1 \2/p' \
    | awk -v n="$SIGNING_IDENTITY" '{h=$1; $1=""; sub(/^ /,""); if ($0==n) print h}' | sort -u)"
  [ "$(printf '%s\n' "$KEEP" | grep -c .)" = 1 ] \
    || { echo "ERROR: '$SIGNING_IDENTITY' names $(printf '%s\n' "$KEEP" | grep -c .) valid identities; set SIGNING_IDENTITY to the SHA-1 hash" >&2; exit 1; }
fi
# Then delete every other identity, under any policy and validity (no -p, no -v): expired identities
# and ones that cannot sign code were copied too. An expired one's line ends in
# "(CSSMERR_TP_CERT_EXPIRED)", so match only the hash.
identity_hashes() {
  security find-identity "$KC" | sed -n 's/^ *[0-9]*) \([0-9A-F]\{40\}\) .*$/\1/p' | sort -u
}
identity_hashes | while read -r hash; do
  [ "$hash" = "$KEEP" ] || security delete-identity -Z "$hash" "$KC" >/dev/null
done
[ "$(identity_hashes)" = "$KEEP" ] \
  || { echo "ERROR: $KC must hold exactly the identity $KEEP; it holds: $(identity_hashes | tr '\n' ' ')" >&2; exit 1; }
grep -q " $KEEP " <<<"$(security find-identity -v -p codesigning "$KC")" \
  || { echo "ERROR: the identity $KEEP is in $KC but not valid for code signing" >&2; exit 1; }
printf 'set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "%s" "%s"\n' "$PW" "$KC" | security -i >/dev/null
unset PW
security lock-keychain "$KC"

echo "Checking: unlocking with a fresh copy of the password from Proton Pass. Approve with Touch ID."
CHECK="$(pgate get "$REF")"
if ! printf 'unlock-keychain -p "%s" "%s"\n' "$CHECK" "$KC" | security -i; then
  echo "ERROR: the password in $REF does not unlock $KC. Run: security delete-keychain \"$KC\" and start again." >&2
  exit 1
fi
unset CHECK
security lock-keychain "$KC"

cat >> "$LOCAL" <<CONF
SIGNING_KEYCHAIN="$KC"
SIGNING_KEYCHAIN_PASSWORD_REF="pass://$VAULT/$KC_ITEM/password"
CONF
echo "Done. sign.sh now asks for Touch ID instead of a password."
