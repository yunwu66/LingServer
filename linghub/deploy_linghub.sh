#!/usr/bin/env bash
# Deploy LingHub unified modular MCP gateway (/hub/mcp + /oauth/hub) on ai1
# Zero-restart guarantee: NEVER restarts ling-mcp, ling-bili, ling-desktop, Xvnc, or Firefox!
set -euo pipefail

STAGE_DIR="${1:-/tmp/linghub-stage}"
BACKUP_DIR="/root/lingserver-upgrade-backups/20261210-linghub-pre"

echo "=== 1. Pre-deploy backup to ${BACKUP_DIR} ==="
mkdir -p "${BACKUP_DIR}"
cp -a /opt/lingserver-v2/app/oauth.py "${BACKUP_DIR}/oauth.py"
cp -a /opt/lingserver-v2/app/oauth-issuers.json "${BACKUP_DIR}/oauth-issuers.json"
cp -a /opt/lingserver-v2/app/Caddyfile "${BACKUP_DIR}/Caddyfile"
cp -a /opt/lingserver-v2/app/supervisord.conf "${BACKUP_DIR}/supervisord.conf"
cp -a /opt/lingserver-v2/app/trusted-project-clients.json "${BACKUP_DIR}/trusted-project-clients.json"
/opt/lingserver-v2/venv/bin/python - <<PY
import sqlite3
src = sqlite3.connect("/opt/lingserver-v2/state/oauth.sqlite3")
dst = sqlite3.connect("${BACKUP_DIR}/oauth.sqlite3")
src.backup(dst)
check = dst.execute("PRAGMA integrity_check").fetchone()[0]
dst.close()
src.close()
assert check == "ok", f"Backup DB integrity check failed: {check}"
print("SQLite online backup integrity_check:", check)
PY
(cd "${BACKUP_DIR}" && sha256sum oauth.py oauth-issuers.json Caddyfile supervisord.conf trusted-project-clients.json oauth.sqlite3 > SHA256SUMS)

echo "=== 2. Install /opt/linghub ==="
mkdir -p /opt/linghub/app /opt/linghub/state
chown lingserver:lingserver /opt/linghub /opt/linghub/app /opt/linghub/state
chmod 750 /opt/linghub /opt/linghub/app
chmod 700 /opt/linghub/state

for f in config.py audit.py sessions.py delegation.py upstream.py linghub_server.py hub-modules.json test_linghub.py; do
  cp "${STAGE_DIR}/${f}" "/opt/linghub/app/${f}"
  sed -i 's/\r$//' "/opt/linghub/app/${f}"
  chown lingserver:lingserver "/opt/linghub/app/${f}"
  chmod 644 "/opt/linghub/app/${f}"
done
/opt/lingserver-v2/venv/bin/python -m py_compile /opt/linghub/app/*.py

echo "=== 3. Update OAuth (/oauth/hub + /internal/delegate) and Caddy (/hub/mcp) ==="
cp "${STAGE_DIR}/oauth-issuers.json" /opt/lingserver-v2/app/oauth-issuers.json.new
cp "${STAGE_DIR}/oauth.py" /opt/lingserver-v2/app/oauth.py.new
cp "${STAGE_DIR}/Caddyfile" /opt/lingserver-v2/app/Caddyfile.new
sed -i 's/\r$//' /opt/lingserver-v2/app/oauth-issuers.json.new /opt/lingserver-v2/app/oauth.py.new /opt/lingserver-v2/app/Caddyfile.new
chown lingserver:lingserver /opt/lingserver-v2/app/oauth-issuers.json.new /opt/lingserver-v2/app/oauth.py.new
chmod 644 /opt/lingserver-v2/app/oauth-issuers.json.new /opt/lingserver-v2/app/oauth.py.new /opt/lingserver-v2/app/Caddyfile.new
/opt/lingserver-v2/venv/bin/python -m py_compile /opt/lingserver-v2/app/oauth.py.new
caddy validate --adapter caddyfile --config /opt/lingserver-v2/app/Caddyfile.new

mv /opt/lingserver-v2/app/oauth-issuers.json.new /opt/lingserver-v2/app/oauth-issuers.json
mv /opt/lingserver-v2/app/oauth.py.new /opt/lingserver-v2/app/oauth.py
mv /opt/lingserver-v2/app/Caddyfile.new /opt/lingserver-v2/app/Caddyfile

echo "=== 4. Register [program:ling-hub] in supervisord.conf ==="
if ! grep -q '^\[program:ling-hub\]' /opt/lingserver-v2/app/supervisord.conf; then
  cat >> /opt/lingserver-v2/app/supervisord.conf <<'EOF'

[program:ling-hub]
directory=/opt/linghub
command=/opt/lingserver-v2/venv/bin/uvicorn --app-dir /opt/linghub/app --factory linghub_server:build_app --host 127.0.0.1 --port 18778 --no-access-log --no-proxy-headers
user=lingserver
environment=LING_OAUTH_DB="/opt/lingserver-v2/state/oauth.sqlite3",LING_ORIGIN="https://t-eqf4pcxs.go.altare.global",LING_OAUTH_APP_DIR="/opt/lingserver-v2/app",LING_OAUTH_ISSUERS_FILE="/opt/lingserver-v2/app/oauth-issuers.json",LING_OAUTH_INTERNAL_URL="http://127.0.0.1:18773",LING_HUB_CONFIG="/opt/linghub/app/hub-modules.json",LING_HUB_AUDIT_LOG="/opt/linghub/state/audit.jsonl",PYTHONUTF8="1",PYTHONUNBUFFERED="1"
umask=0077
priority=25
startsecs=2
autorestart=true
EOF
fi

echo "=== 5. Reload ONLY ling-oauth, ling-hub, ling-caddy (existing MCPs & Firefox untouched) ==="
supervisorctl -c /opt/lingserver-v2/app/supervisord.conf restart ling-oauth
supervisorctl -c /opt/lingserver-v2/app/supervisord.conf reread
supervisorctl -c /opt/lingserver-v2/app/supervisord.conf update
supervisorctl -c /opt/lingserver-v2/app/supervisord.conf restart ling-hub || true
supervisorctl -c /opt/lingserver-v2/app/supervisord.conf restart ling-caddy
sleep 2
supervisorctl -c /opt/lingserver-v2/app/supervisord.conf status
curl -fsS http://127.0.0.1:18778/hub/healthz
echo ""
echo "=== LingHub deploy complete ==="
