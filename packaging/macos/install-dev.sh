#!/usr/bin/env bash
# Installs the signed build: app to /Applications, pgate to /usr/local/bin
# (not user-writable, so agents cannot replace it; see THREAT_MODEL.md), and
# loads the LaunchAgent.
set -euo pipefail
source "$(dirname "$0")/common.sh"
[ -d "$APP" ] || { echo "run build-app.sh and sign.sh first" >&2; exit 1; }
sudo rm -rf /Applications/Passgate.app
sudo ditto "$APP" /Applications/Passgate.app
sudo install -m 0755 -o root -g wheel "$DIST/pgate" /usr/local/bin/pgate
PLIST="$HOME/Library/LaunchAgents/$BUNDLE_ID.plist"
mkdir -p "$HOME/Library/LaunchAgents"
render "$HERE/nl.architectancy.passgate.plist" "$PLIST"
launchctl bootout "gui/$(id -u)/$BUNDLE_ID" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"
echo "Installed. Try: pgate status"
