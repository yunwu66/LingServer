#!/usr/bin/env bash
# Release and restore LingDesktop application files on ai1.
set -Eeuo pipefail
umask 077

base=/opt/lingdesktop
app="$base/app"
backups="$base/backups"
supervisor=/opt/lingserver-v2/app/core.conf
files=(browser_manager.py desktop_manager.py lingdesktop_server.py rfb_input.py viewer.html viewer.js vnc_proxy.py)
existing=(browser_manager.py desktop_manager.py lingdesktop_server.py vnc_proxy.py)
new=(rfb_input.py viewer.html viewer.js)

restart_desktop() {
  supervisorctl -c "$supervisor" restart ling-desktop
  for _ in {1..25}; do
    if curl -fsS --max-time 3 http://127.0.0.1:18777/desktop/healthz 2>/dev/null \
      | /opt/lingdesktop/venv/bin/python -B -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d["ok"] and d["desktop_running"] else 1)' 2>/dev/null; then
      return 0
    fi
    sleep 1
  done
  return 1
}

verify_snapshot() {
  test "$(realpath -e "$snapshot")" = "$snapshot"
  [[ "$snapshot" == "$backups"/shared-desktop-* ]]
  (cd "$snapshot/old" && sha256sum --quiet -c ../old.sha256)
}

restore_snapshot() {
  verify_snapshot
  for file in "${existing[@]}"; do
    cp -a -- "$snapshot/old/$file" "$app/.shared-desktop-$file"
    mv -f -- "$app/.shared-desktop-$file" "$app/$file"
  done
  for file in "${new[@]}"; do
    rm -f -- "$app/$file"
  done
  (cd "$app" && sha256sum --quiet -c "$snapshot/old.sha256")
}

case "${1:-}" in
  deploy)
    source_dir="$(realpath -e "$2")"
    (cd "$source_dir" && sha256sum --quiet -c release.sha256)
    (cd "$app" && sha256sum --quiet -c "$source_dir/baseline.sha256")
    for file in "${new[@]}"; do
      [[ ! -e "$app/$file" && ! -L "$app/$file" ]]
    done
    supervisorctl -c "$supervisor" status ling-desktop | grep -q RUNNING
    install -d -m 700 -- "$backups"
    snapshot="$(mktemp -d "$backups/shared-desktop-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")"
    install -d -m 700 -- "$snapshot/old"
    for file in "${existing[@]}"; do
      cp -a -- "$app/$file" "$snapshot/old/$file"
    done
    cp -- "$source_dir/baseline.sha256" "$snapshot/old.sha256"
    cp -- "$source_dir/release.sha256" "$snapshot/new.sha256"
    cp -- "$0" "$snapshot/release-ai1.sh"
    chmod 700 "$snapshot/release-ai1.sh"
    verify_snapshot
    printf 'BACKUP=%s\n' "$snapshot"
    trap 'trap - ERR; printf "Deployment failed. Restoring %s\n" "$snapshot" >&2; restore_snapshot; restart_desktop; exit 1' ERR
    for file in "${files[@]}"; do
      install -m 644 -- "$source_dir/$file" "$app/.shared-desktop-$file"
      mv -f -- "$app/.shared-desktop-$file" "$app/$file"
    done
    (cd "$app" && sha256sum --quiet -c "$snapshot/new.sha256")
    restart_desktop
    trap - ERR
    printf 'DEPLOYED=%s\n' "$snapshot"
    ;;
  verify)
    snapshot="$2"
    verify_snapshot
    (cd "$app" && sha256sum --quiet -c "$snapshot/new.sha256")
    printf 'VERIFIED=%s\n' "$snapshot"
    ;;
  rollback)
    snapshot="$2"
    verify_snapshot
    (cd "$app" && sha256sum --quiet -c "$snapshot/new.sha256")
    restore_snapshot
    restart_desktop
    printf 'RESTORED=%s\n' "$snapshot"
    ;;
  *)
    printf 'Usage: %s deploy <staged-source-dir> | verify <snapshot> | rollback <snapshot>\n' "$0" >&2
    exit 2
    ;;
esac
