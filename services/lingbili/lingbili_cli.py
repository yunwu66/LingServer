#!/usr/bin/env python3
"""LingBili server-side CLI for login management and status checks."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

from bilibili_api.login_v2 import QrCodeLogin, QrCodeLoginEvents

from bili_client import BiliClient
from bili_store import BiliStore
from lingbili_server import _load_env_file


def _make_client() -> BiliClient:
    env_file = Path(os.environ.get("LING_BILI_ENV", "/opt/lingbili/state/lingbili.env"))
    _load_env_file(env_file)
    state_dir = Path(os.environ.get("LING_BILI_STATE_DIR", "/opt/lingbili/state"))
    cache_dir = Path(os.environ.get("LING_BILI_CACHE_DIR", "/opt/lingbili/cache"))
    db_path = Path(os.environ.get("LING_BILI_DB", str(state_dir / "lingbili.sqlite3")))
    cred_path = Path(os.environ.get("LING_BILI_CRED_FILE", str(state_dir / "bili_credential.json")))
    owner_uid = int(os.environ.get("LING_BILI_OWNER_UID", "0") or 0)
    proxy = os.environ.get("LING_BILI_PROXY") or os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or ""
    store = BiliStore(db_path, cache_dir)
    return BiliClient(store, cred_path, owner_uid=owner_uid, proxy=proxy)


async def cmd_status() -> int:
    client = _make_client()
    info = await client.account_status()
    print(json.dumps(info, ensure_ascii=False, indent=2))
    return 0


async def cmd_login() -> int:
    client = _make_client()
    qr = QrCodeLogin()
    await qr.generate_qrcode()
    print("请使用 B 站 App 扫描下方二维码（180 秒内有效）：\n")
    print(qr.get_qrcode_terminal())
    qr_url = getattr(qr, "_QrCodeLogin__qr_link", "")
    if qr_url:
        print(f"\n扫码链接：{qr_url}\n")
    for _ in range(90):
        await asyncio.sleep(2)
        state = await qr.check_state()
        if state == QrCodeLoginEvents.DONE:
            cred = qr.get_credential()
            client.save_credential(cred)
            info = await client.account_status()
            print("登录成功！凭证已按 0600 权限保存。")
            print(json.dumps(info, ensure_ascii=False, indent=2))
            return 0
        if state == QrCodeLoginEvents.TIMEOUT:
            print("二维码已过期，请重新运行。", file=sys.stderr)
            return 1
    print("等待扫码超时。", file=sys.stderr)
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(description="LingBili server CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="Show Bilibili login & resource status")
    sub.add_parser("login", help="Interactive QR code login for Bilibili")
    args = parser.parse_args()
    if args.cmd == "status":
        return asyncio.run(cmd_status())
    if args.cmd == "login":
        return asyncio.run(cmd_login())
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
