#!/usr/bin/env bash
# One-click rollback for LingHub deployment on ai1
# Restores pre-LingHub configs & SQLite DB, stops ling-hub, and reloads ONLY ling-oauth & ling-caddy.
# NEVER touches ling-mcp, ling-bili, ling-desktop, Xvnc, Firefox, or ChatGPT grants!
set -euo pipefail

BACKUP_DIR="${1:-/root/lingserver-upgrade-backups/20261210-linghub-pre}"
if [ ! -d "${BACKUP_DIR}" ]; then
  echo "ERROR: Backup directory not found: ${BACKUP_DIR}" >&2
  exit 1
fi

echo "=== Verifying backup checksums in ${BACKUP_DIR} ==="
(cd "${BACKUP_DIR}" && sha256sum -c SHA256SUMS)

echo "=== Stopping ling-hub ==="
supervisorctl -c /opt/lingserver-v2/app/supervisord.conf stop ling-hub || true

echo "=== Restoring pre-LingHub files ==="
cp -a "${BACKUP_DIR}/oauth.py" /opt/lingserver-v2/app/oauth.py
cp -a "${BACKUP_DIR}/oauth-issuers.json" /opt/lingserver-v2/app/oauth-issuers.json
cp -a "${BACKUP_DIR}/Caddyfile" /opt/lingserver-v2/app/Caddyfile
cp -a "${BACKUP_DIR}/supervisord.conf" /opt/lingserver-v2/app/supervisord.conf
cp -a "${BACKUP_DIR}/trusted-project-clients.json" /opt/lingserver-v2/app/trusted-project-clients.json

if [ "${RESTORE_DB:-0}" = "1" ]; then
  echo "=== Restoring oauth.sqlite3 (RESTORE_DB=1) ==="
  supervisorctl -c /opt/lingserver-v2/app/supervisord.conf stop ling-oauth
  cp -a "${BACKUP_DIR}/oauth.sqlite3" /opt/lingserver-v2/state/oauth.sqlite3
  chown lingserver:lingserver /opt/lingserver-v2/state/oauth.sqlite3
fi

echo "=== Reloading supervisor (ling-oauth & ling-caddy only) ==="
supervisorctl -c /opt/lingserver-v2/app/supervisord.conf reread
supervisorctl -c /opt/lingserver-v2/app/supervisord.conf update
supervisorctl -c /opt/lingserver-v2/app/supervisord.conf restart ling-oauth ling-caddy
sleep 2
supervisorctl -c /opt/lingserver-v2/app/supervisord.conf status
echo "=== Rollback complete ==="
