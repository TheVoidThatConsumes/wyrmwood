#!/bin/sh
# Install the Wyrm scan loop as a per-user LaunchAgent.
#
# A LaunchAgent runs as the logged-in user, so the config/data paths under
# ~/Library/Application Support/Wyrm match the CLI and no root profile is
# involved. Re-run after upgrading Wyrm to refresh the absolute binary path.
set -eu

BIN=$(command -v wyrm || true)
if [ -z "$BIN" ]; then
    echo "wyrm: not found on PATH; install Wyrm first" >&2
    exit 1
fi

LABEL=com.wyrm.scan
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
LOG_DIR="$HOME/Library/Logs/Wyrm"
AGENT_DIR="$HOME/Library/LaunchAgents"
PLIST="$AGENT_DIR/$LABEL.plist"

mkdir -p "$LOG_DIR" "$AGENT_DIR"
sed -e "s|__WYRM_BIN__|$BIN|g" -e "s|__LOG_DIR__|$LOG_DIR|g" \
    "$HERE/com.wyrm.scan.plist" >"$PLIST"
chmod 0644 "$PLIST"

launchctl bootout "gui/$(id -u)" "$PLIST" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"
launchctl kickstart -k "gui/$(id -u)/$LABEL"
echo "installed $LABEL -> $PLIST"
