#!/usr/bin/env bash
# Restore LingHub on rebuilt ai1 using the active core.conf.
set -Eeuo pipefail
umask 077
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP=/opt/lingserver-v2/app
PY=/opt/lingserver-v2/venv/bin/python
CORE="$APP/core.conf"
SRC="$ROOT/linghub"
ORIGIN=https://t-eqf4pcxs.go.altare.global
DB=/opt/lingserver-v2/state/oauth.sqlite3
ctl(){ supervisorctl -c "$CORE" "$@"; }
test "$(id -u)" = 0
test -f "$CORE"
test -f "$DB"
for n in ling-mcp ling-oauth ling-caddy ling-bili ling-desktop; do ctl status "$n" | grep -q RUNNING; done
# Refuse unexpected source drift rather than overwrite unknown local changes.
for f in oauth.py oauth-issuers.json Caddyfile; do
  cmp -s "$APP/$f" "$ROOT/production-backup/lingserver-v2/app/$f" || { echo "Local $f differs from baseline; review before migration."; exit 1; }
done
if grep -Fxq '[program:ling-hub]' "$CORE"; then echo "Hub already registered; inspect status."; exit 1; fi
BACK="$(mktemp -d /root/linghub-recovery.XXXXXXXX)"
echo "Backup: $BACK"
cp -a "$APP/oauth.py" "$APP/oauth-issuers.json" "$APP/Caddyfile" "$CORE" "$BACK/"
"$PY" - "$DB" "$BACK/oauth.sqlite3" <<'PYCODE'
import sqlite3,sys
with sqlite3.connect(sys.argv[1]) as src, sqlite3.connect(sys.argv[2]) as dst:
    src.backup(dst)
    assert dst.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
PYCODE
caddy validate --adapter caddyfile --config "$SRC/Caddyfile"
# Import candidate with an isolated database; never mutate the live database in preflight.
mkdir "$BACK/test"
cp "$SRC/oauth.py" "$SRC/oauth-issuers.json" "$BACK/test/"
(
 cd "$BACK/test"
 PYTHONPATH="$APP" LING_ORIGIN="$ORIGIN" LING_OAUTH_DB="$BACK/test/oauth.sqlite3" LING_GEMINI_DCR=1 "$PY" -c 'import oauth; oauth.build_app(); assert "hub" in oauth.ISSUER_BY_SLUG'
)
install -d -m 755 /opt/linghub /opt/linghub/app
install -d -o lingserver -g lingserver -m 700 /opt/linghub/state
for f in config.py audit.py sessions.py delegation.py upstream.py linghub_server.py hub-modules.json test_linghub.py; do install -m 644 "$SRC/$f" "/opt/linghub/app/$f"; done
"$PY" -m py_compile /opt/linghub/app/*.py "$SRC/oauth.py"
# Extract only the literal Supervisor stanza (the source script is never executed).
sed -n '/^\[program:ling-hub\]$/,/^EOF$/p' "$SRC/deploy_linghub.sh" | sed '$d' > "$BACK/program.conf"
grep -Fxq '[program:ling-hub]' "$BACK/program.conf"
rollback(){
  trap - ERR
  set +e
  echo "Migration failed; restoring prior configuration (live OAuth DB retained)."
  ctl stop ling-hub >/dev/null 2>&1
  for f in oauth.py oauth-issuers.json Caddyfile core.conf; do cp -a "$BACK/$f" "$APP/$f"; done
  ctl reread
  ctl update
  for n in ling-oauth ling-bili ling-caddy; do ctl restart "$n"; done
  echo "Rollback attempted; backup at $BACK. Verify core health."
  exit 1
}
trap rollback ERR
for f in oauth.py oauth-issuers.json Caddyfile; do install -m 644 "$SRC/$f" "$APP/$f"; done
printf '\n' >> "$CORE"
cat "$BACK/program.conf" >> "$CORE"
ctl restart ling-oauth
ctl restart ling-bili
ctl reread
ctl update
ctl restart ling-caddy
for n in ling-mcp ling-oauth ling-caddy ling-bili ling-desktop ling-hub; do ctl status "$n" | grep RUNNING; done
curl -fsS --max-time 10 http://127.0.0.1:8765/v2/healthz; echo
curl -fsS --max-time 15 http://127.0.0.1:8765/hub/healthz; echo
curl -fsS --max-time 10 http://127.0.0.1:8765/.well-known/oauth-authorization-server/oauth/hub >/dev/null
trap - ERR
echo "Hub gateway restored. Existing core OAuth database retained. Hub needs separate client authorization."
