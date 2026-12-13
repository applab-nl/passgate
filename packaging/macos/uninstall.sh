#!/usr/bin/env bash
# Removes Passgate. Run `pgate logout` first to revoke the session and delete the key.
set -euo pipefail
source "$(dirname "$0")/common.sh"
INSTALLED=/Applications/Passgate.app
if [ -x "$INSTALLED/Contents/MacOS/pgated" ]; then
  "$INSTALLED/Contents/MacOS/pgated" --unregister || true
fi
# Legacy agent from older installs.
launchctl bootout "gui/$(id -u)/$BUNDLE_ID" 2>/dev/null || true
rm -f "$HOME/Library/LaunchAgents/$BUNDLE_ID.plist"
sudo rm -rf "$INSTALLED"
sudo rm -f /usr/local/bin/pgate
echo "Removed app, CLI and background agent."
echo "State in ~/Library/Application Support/Passgate is kept; delete it after 'pgate logout' if you want."
