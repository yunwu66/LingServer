#!/bin/sh
set -eu
TUNNEL_ID="${LING_TUNNEL_ID:-t-eqf4pcxs}"
TARGET_PORT="${LING_TUNNEL_PORT:-8765}"
EXISTING_PID=$(pgrep -f "[a]ltr tunnel run ${TUNNEL_ID}" | head -n 1 || true)
if [ -n "$EXISTING_PID" ] && [ "$EXISTING_PID" != "$$" ]; then
    while kill -0 "$EXISTING_PID" 2>/dev/null; do
        sleep 5
    done
fi
exec /usr/local/bin/altr tunnel run "$TUNNEL_ID" --to "$TARGET_PORT"
