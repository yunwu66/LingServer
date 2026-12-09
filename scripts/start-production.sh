#!/bin/sh
# Guarded recovery for the existing ai1 deployment. Run as the authorized server owner.
set -eu
CONF=/opt/lingserver-v2/app/supervisord.conf
PIDFILE=/opt/lingserver-v2/run/supervisord.pid
[ -r "$CONF" ] || { echo "Missing production configuration: $CONF" >&2; exit 1; }
command -v supervisord >/dev/null
command -v supervisorctl >/dev/null
# status may return nonzero for stopped programs; use pid to detect a responding daemon.
if supervisorctl -c "$CONF" pid >/dev/null 2>&1; then
    echo "Production Supervisor already responding."
else
    if [ -r "$PIDFILE" ]; then
        pid=$(cat "$PIDFILE")
        case "$pid" in
            ''|*[!0-9]*) echo "Invalid supervisor pidfile; investigate manually." >&2; exit 1 ;;
        esac
        if kill -0 "$pid" 2>/dev/null; then
            echo "PID exists but RPC is unavailable; investigate instead of starting a duplicate." >&2
            exit 1
        fi
    fi
    supervisord -c "$CONF"
fi
supervisorctl -c "$CONF" status
