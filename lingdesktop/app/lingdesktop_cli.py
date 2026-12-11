#!/opt/lingdesktop/venv/bin/python
"""Local owner CLI for managing LingDesktop v1 (status, VNC password rotation, health check)."""
from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import secrets
import sys
import urllib.request
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from config import ENV_FILE, STATE_DIR, load_env_file  # noqa: E402


def _read_env_dict(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.exists():
        return out
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def _write_env_dict(path: Path, data: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = "\n".join(f"{k}={v}" for k, v in sorted(data.items())) + "\n"
    path.write_text(content, encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def cmd_status(_args) -> int:
    url = os.environ.get("LING_DESKTOP_LOCAL_HEALTH", "http://127.0.0.1:18777/desktop/healthz")
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            print(resp.read().decode("utf-8"))
        return 0
    except Exception as err:
        print(json.dumps({"ok": False, "error": str(err)}, ensure_ascii=False))
        return 1


def cmd_set_vnc_password(args) -> int:
    load_env_file(ENV_FILE)
    data = _read_env_dict(ENV_FILE)
    if args.generate:
        pw = secrets.token_urlsafe(14)
        print(f"GENERATED_VNC_PASSWORD={pw}")
    elif args.password:
        pw = args.password
    else:
        pw = getpass.getpass("New LingDesktop noVNC password: ")
        if len(pw) < 8:
            print("Error: password must be at least 8 characters.", file=sys.stderr)
            return 2
    data.setdefault("LING_DESKTOP_SESSION_SECRET", secrets.token_hex(32))
    data["LING_DESKTOP_VNC_PASSWORD_HASH"] = hashlib.sha256(pw.encode("utf-8")).hexdigest()
    data.pop("LING_DESKTOP_VNC_PASSWORD", None)
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    _write_env_dict(ENV_FILE, data)
    print(json.dumps({"ok": True, "env_file": str(ENV_FILE), "note": "Restart ling-desktop to apply new VNC password."}))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="LingDesktop v1 local management CLI")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status", help="Check local LingDesktop healthz status")
    spw = sub.add_parser("set-vnc-password", help="Set or generate noVNC remote takeover password")
    spw.add_argument("--generate", action="store_true", help="Generate a strong random password")
    spw.add_argument("--password", default="", help="Provide password directly")
    args = parser.parse_args()
    if args.command == "status":
        return cmd_status(args)
    return cmd_set_vnc_password(args)


if __name__ == "__main__":
    sys.exit(main())
