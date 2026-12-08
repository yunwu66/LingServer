# LingServer v2 L2/L3 Deployment & Rollback Plan (ai1)

This runbook covers safely deploying the L2/L3 additions on `ai1` without modifying Caddy, the Altare HTTPS tunnel, public routes, or existing L0/L1 OAuth and workspace databases.

## 1. Compatibility Guarantees

- **Unchanged entrypoints**: Caddy (`127.0.0.1:8765`), `/v2/mcp`, `/v2/healthz`, protected-resource metadata, and all OAuth endpoints (`/register`, `/authorize`, `/token`, `/revoke`, `/pair/*`) remain unchanged.
- **Unchanged L0/L1 behavior**: Existing `ling:observe` and `ling:dev` scopes, `L0`/`L1` roles, all 10 L1 workspace tools, `state/oauth.sqlite3`, and `state/workspace.sqlite3` schemas are preserved as-is.
- **Additive state**: L2/L3 state and audit records live in a separate SQLite file (`LING_OPS_DB`, default `state/ops.sqlite3`), so rolling back code never corrupts OAuth or workspace databases.
- **Per-operation L3 protection**: Even with an `L3` (`ling:admin`) OAuth grant, every L3 action requires a fresh `admin_request` plus a one-time owner approval via `python ops.py approve <request_id>` before `admin_execute` can run once.

## 2. Optional Environment Variables (Safe Defaults)

| Variable | Default | Purpose |
| --- | --- | --- |
| `LING_OPS_DB` | `state/ops.sqlite3` | SQLite DB for L3 approvals and L2/L3 ops audit |
| `LING_LOG_DIR` | `/var/log/supervisor` | Base directory for whitelisted L2 log reading |
| `LING_LOG_MAP` | *(empty)* | Optional JSON map `{"service:stream": "/abs/path.log"}` if log filenames differ on `ai1` |
| `LING_OPS_SERVICES` | `ling-mcp,ling-oauth,ling-caddy,ling-tunnel` | Comma-separated supervisor service allowlist |
| `LING_SUPERVISOR_CONF` | *(empty)* | Optional `-c <path>` passed to `supervisorctl` |
| `LING_CADDYFILE` | *(empty)* | Optional Caddyfile path for `caddy validate` + `caddy reload` on `reload_caddy` |

## 3. Pre-Deploy Backup (Mandatory)

Before copying files from `development` into the live `ai1` app directory (`$APP_DIR`):

```bash
BACKUP_DIR="/tmp/lingserver-v2-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR"
cp -a "$APP_DIR/oauth.py" "$APP_DIR/server.py" "$APP_DIR/workspace.py" "$APP_DIR/smoke.py" "$APP_DIR/README.md" "$BACKUP_DIR/"
cp -a "$APP_DIR/state" "$BACKUP_DIR/state"
```

## 4. Pre-Deploy Offline Verification

Run the updated smoke suite in a temporary environment (uses disposable SQLite files and a fake command runner, touching zero live services):

```bash
python smoke.py
```

Expected output starts with `PASS:` and confirms:
- Existing OAuth discovery, callback whitelist, PKCE, L0/L1 roles, 10 L1 workspace tools, refresh, and revocation.
- New L2 (`ops_status`, `ops_logs` with secret redaction, `ops_audit`) scope enforcement and allowlists.
- New L3 (`admin_request`, `admin_request_status`, `admin_execute`) per-operation owner approval, one-time token consumption, replay rejection, and denial handling.

## 5. Controlled Deployment (After Owner Confirmation)

1. Copy `oauth.py`, `ops.py`, `server.py`, `smoke.py`, `README.md`, `ROLLBACK.md` into `$APP_DIR`.
2. Restart only `ling-oauth` and `ling-mcp` via supervisor (do **not** touch `ling-caddy` or `ling-tunnel`):
   ```bash
   supervisorctl restart ling-oauth ling-mcp
   ```
3. Verify live health and metadata against local ports (`127.0.0.1:18770` and `127.0.0.1:8765`):
   ```bash
   curl -fsS "http://""127.0.0.1:18770/v2/healthz"
   curl -fsS "http://""127.0.0.1:8765/v2/healthz"
   curl -fsS "http://""127.0.0.1:8765/.well-known/oauth-protected-resource/v2/mcp"
   supervisorctl status ling-mcp ling-oauth ling-caddy ling-tunnel
   ```
4. Verify existing L1 client still passes `v2_health` without re-pairing.
5. Only when ready to test L2/L3, pair or re-authorize a client with `L2` or `L3` via `python oauth.py approve <req_id> L2` (or `L3`).

## 6. Fast Rollback Procedure

If any issue occurs during or after deployment:

1. Restore the pre-deploy Python files from `$BACKUP_DIR` and remove `ops.py`:
   ```bash
   cp -a "$BACKUP_DIR/oauth.py" "$BACKUP_DIR/server.py" "$BACKUP_DIR/workspace.py" "$BACKUP_DIR/smoke.py" "$BACKUP_DIR/README.md" "$APP_DIR/"
   rm -f "$APP_DIR/ops.py"
   ```
2. Restart `ling-oauth` and `ling-mcp`:
   ```bash
   supervisorctl restart ling-oauth ling-mcp
   ```
3. (Optional) Revoke any client that was granted `L2` or `L3` scopes:
   ```bash
   python "$APP_DIR/oauth.py" revoke-client <client_id>
   ```
4. (Optional) Archive `state/ops.sqlite3` for post-mortem inspection instead of deleting it:
   ```bash
   mv "$APP_DIR/state/ops.sqlite3" "$BACKUP_DIR/ops.sqlite3.rolledback"
   ```
5. Re-verify health and existing L1 access:
   ```bash
   curl -fsS "http://""127.0.0.1:8765/v2/healthz"
   supervisorctl status ling-mcp ling-oauth ling-caddy ling-tunnel
   ```
