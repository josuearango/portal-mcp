#!/usr/bin/env bash
# Start the dedicated portal-mcp browser on macOS or Linux (no Python needed).
# Usage: ./launch-browser.sh [port] [profile folder]
#   Defaults: port 9222, profile ~/.portal-mcp/chrome-profile
# Sign in to your portals in the window that opens, then leave it open (minimized is fine).
set -euo pipefail

PORT="${1:-9222}"
PROFILE="${2:-$HOME/.portal-mcp/chrome-profile}"
CHROME="${PORTAL_MCP_CHROME:-}"

if [ -z "$CHROME" ]; then
  if [ "$(uname)" = "Darwin" ]; then
    for c in "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
             "$HOME/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
             "/Applications/Chromium.app/Contents/MacOS/Chromium" \
             "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge" \
             "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"; do
      if [ -x "$c" ]; then CHROME="$c"; break; fi
    done
  else
    for c in google-chrome google-chrome-stable chromium chromium-browser microsoft-edge brave-browser; do
      if command -v "$c" >/dev/null 2>&1; then CHROME="$(command -v "$c")"; break; fi
    done
  fi
fi

if [ -z "$CHROME" ]; then
  echo "Chrome/Chromium/Edge/Brave not found. Set PORTAL_MCP_CHROME to the browser's full path." >&2
  exit 1
fi

mkdir -p "$PROFILE"
nohup "$CHROME" --user-data-dir="$PROFILE" --remote-debugging-port="$PORT" \
  --remote-debugging-address=127.0.0.1 --no-first-run --no-default-browser-check >/dev/null 2>&1 &
echo "Started the portal-mcp browser on 127.0.0.1:$PORT (profile: $PROFILE)."
