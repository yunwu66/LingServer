#!/usr/bin/env bash
# Restore secondary modules on the existing ai1 PRoot sandbox.
# Run as the server owner from a current checkout of this private repository.
# Does not change OAuth code/database, Caddy, the tunnel, or the running core services.
set -Eeuo pipefail
umask 022
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/production-backup"
CORE=/opt/lingserver-v2/app/core.conf
BASE="$SRC/lingserver-v2/app/supervisord.conf"
trap 'echo "Restore stopped at line $LINENO. Existing core services have not been intentionally restarted." >&2' ERR
[ "$(id -u)" = 0 ] || { echo "Run from the authorized root console."; exit 1; }
id lingserver >/dev/null
test -f "$CORE"
test -f "$BASE"
supervisorctl -c "$CORE" pid >/dev/null
export DEBIAN_FRONTEND=noninteractive
echo "[1/5] Installing desktop and media dependencies"
apt-get install -y tigervnc-standalone-server openbox dbus-x11 at-spi2-core python3-gi gir1.2-atspi-2.0 x11-utils x11-xserver-utils xauth xdotool wmctrl xclip mousepad pcmanfm lxterminal mupdf x11-apps fonts-noto-cjk ffmpeg novnc ca-certificates
if [ ! -x /usr/bin/Xvnc ] && [ -x /usr/bin/Xtigervnc ]; then
    ln -s /usr/bin/Xtigervnc /usr/bin/Xvnc
fi
test -x /usr/bin/Xvnc
install -d -m 1777 /tmp/.X11-unix
echo "[2/5] Restoring source and runtime directories"
for module in lingbili lingdesktop; do
    base="/opt/$module"
    install -d -m 755 "$base" "$base/app"
    cp -an "$SRC/$module/app/." "$base/app/"
    for d in state cache log releases; do
        install -d -o lingserver -g lingserver -m 700 "$base/$d"
    done
    if [ ! -x "$base/venv/bin/python" ]; then
        python3 -m venv "$base/venv"
    fi
done
for d in home runtime browsers; do
    install -d -o lingserver -g lingserver -m 700 "/opt/lingdesktop/$d"
done
install -d -m 755 /opt/linghub /opt/linghub/app
install -d -o lingserver -g lingserver -m 700 /opt/linghub/state
for f in config.py audit.py sessions.py delegation.py upstream.py linghub_server.py hub-modules.json test_linghub.py; do
    if [ ! -e "/opt/linghub/app/$f" ]; then
        install -m 644 "$ROOT/linghub/$f" "/opt/linghub/app/$f"
    fi
done
echo "[3/5] Rebuilding Python environments"
/opt/lingbili/venv/bin/pip install 'mcp==1.29.0' bilibili-api-python aiohttp pillow
/opt/lingdesktop/venv/bin/pip install 'mcp==1.29.0' mss pillow psutil playwright websockets
/opt/lingbili/venv/bin/python -c 'from bilibili_api import Credential,comment,dynamic,favorite_list,homepage,hot,rank,request_settings,search,session,user,video,video_zone'
/opt/lingdesktop/venv/bin/python -c 'import mss,PIL,psutil,playwright,websockets'
/opt/lingbili/venv/bin/pip freeze > /opt/lingbili/requirements.restored.txt
/opt/lingdesktop/venv/bin/pip freeze > /opt/lingdesktop/requirements.restored.txt
echo "[4/5] Registering Bili and Desktop with the existing Supervisor"
tmp="$(mktemp)"
cp "$CORE" "$tmp"
for name in ling-bili ling-desktop; do
    if ! grep -Fxq "[program:$name]" "$tmp"; then
        printf '\n' >> "$tmp"
        awk -v heading="[program:$name]" '/^\[/{show=($0==heading)} show' "$BASE" >> "$tmp"
    fi
    grep -Fxq "[program:$name]" "$tmp"
done
# Only adjust the new desktop program's default idle setting.
sed -i '/^environment=.*LING_DESKTOP_BASE_DIR=/ { /LING_DESKTOP_IDLE_TIMEOUT_SEC=/! s/$/,LING_DESKTOP_IDLE_TIMEOUT_SEC="0"/; }' "$tmp"
cp -a "$CORE" "$CORE.pre-modules.$(date +%s)"
install -m 600 "$tmp" "$CORE"
rm -f "$tmp"
supervisorctl -c "$CORE" reread
supervisorctl -c "$CORE" update
echo "[5/5] Service health"
for url in http://127.0.0.1:18770/v2/healthz http://127.0.0.1:18776/bili/healthz http://127.0.0.1:18777/desktop/healthz; do
    ok=0
    for i in $(seq 1 15); do
        if curl -fsS --max-time 3 "$url"; then echo; ok=1; break; fi
        sleep 1
    done
    if [ "$ok" = 0 ]; then echo "CHECK FAILED: $url"; fi
done
supervisorctl -c "$CORE" status || true
echo "Browser install (separate): PLAYWRIGHT_BROWSERS_PATH=/opt/lingdesktop/browsers /opt/lingdesktop/venv/bin/playwright install --with-deps firefox"
echo "Hub source staged; OAuth/issuer/gateway migration not yet applied. Translation needs owner-supplied relay/provider credentials."
echo "Desktop idle timeout defaults to zero on fresh state; desktop session still needs authenticated desktop_start. No public VNC enabled."
