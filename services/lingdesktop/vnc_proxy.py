"""Authenticated noVNC web portal + protocol-enforced WebSocket-to-Unix-RFB bridge + secure credential input."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import secrets
import re
import time
from dataclasses import dataclass
from html import escape
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from starlette.requests import Request
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route, WebSocketRoute
from starlette.websockets import WebSocket, WebSocketDisconnect

from config import APP_DIR, NOVNC_DIR
from desktop_manager import DesktopManager
from rfb_input import RfbInputFilter


COOKIE_NAME = "lingdesktop_vnc_session"
SESSION_TTL_SEC = 4 * 3600
ONE_TIME_TTL_SEC = 180
WS_TICKET_TTL_SEC = 90

SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
}

ASSET_HEADERS = {
    "Cache-Control": "private, max-age=86400",
    "Referrer-Policy": "same-origin",
    "X-Content-Type-Options": "nosniff",
}


@dataclass
class ViewerConnection:
    viewer_id: str
    session_id: str
    writer: asyncio.StreamWriter
    input_filter: RfbInputFilter
    stop: asyncio.Event

    def release_input(self) -> None:
        data = self.input_filter.release_input()
        if data and not self.writer.is_closing():
            try:
                self.writer.write(data)
            except OSError:
                pass


class VncPortalManager:
    def __init__(self, desktop: DesktopManager, *, secret_key: str, password_hash: str, origin: str):
        self.desktop = desktop
        self._secret_key = secret_key.encode("utf-8")
        self._password_hash = password_hash
        self._origin = origin.rstrip("/")
        self._sessions: dict[str, dict[str, Any]] = {}
        self._viewers: dict[str, ViewerConnection] = {}
        self._one_time_tokens: dict[str, dict[str, Any]] = {}
        self._ws_tickets: dict[str, dict[str, Any]] = {}
        self._failed_attempts: dict[str, list[float]] = {}
        self._last_ws_event: dict[str, Any] = {"event": "none", "ts": 0.0}

    def verify_password(self, raw_password: str) -> bool:
        if not raw_password or not self._password_hash:
            return False
        calc = hashlib.sha256(raw_password.encode("utf-8")).hexdigest()
        return hmac.compare_digest(calc, self._password_hash)

    def _rate_limited(self, ip: str) -> bool:
        now = time.time()
        arr = [t for t in self._failed_attempts.get(ip, []) if now - t < 300]
        self._failed_attempts[ip] = arr
        return len(arr) >= 10

    def _record_fail(self, ip: str) -> None:
        self._failed_attempts.setdefault(ip, []).append(time.time())

    def create_one_time_link(self, *, mode: str = "view_only", ttl_sec: int = ONE_TIME_TTL_SEC) -> dict[str, Any]:
        if mode not in {"view_only", "human"}:
            mode = "view_only"
        token = secrets.token_urlsafe(24)
        exp = time.time() + max(30, min(int(ttl_sec), 600))
        self._one_time_tokens[token] = {"expires": exp, "mode": mode}
        self._cleanup()
        return {
            "url": f"{self._origin}/desktop/vnc/auth?token={token}",
            "mode": mode,
            "expires_in_sec": int(exp - time.time()),
            "single_use": True,
        }

    def _create_session(self, *, initial_mode: str = "view_only", can_control: bool = True) -> str:
        sid = secrets.token_urlsafe(32)
        self._sessions[sid] = {
            "created": time.time(),
            "expires": time.time() + SESSION_TTL_SEC,
            "claim_on_connect": initial_mode == "human",
            "can_control": can_control,
        }
        self._cleanup()
        return sid

    def _issue_ws_ticket(self, sid: str) -> str:
        ticket = secrets.token_urlsafe(24)
        self._ws_tickets[ticket] = {"sid": sid, "expires": time.time() + WS_TICKET_TTL_SEC}
        self._cleanup()
        return ticket

    def _get_session(self, request_or_ws: Request | WebSocket, *, allow_ws_ticket: bool = False) -> tuple[str | None, dict[str, Any] | None]:
        sid = request_or_ws.cookies.get(COOKIE_NAME)
        session = self._sessions.get(sid) if sid else None
        if not session or session["expires"] <= time.time():
            session = None

        if allow_ws_ticket:
            protocols = request_or_ws.headers.get("sec-websocket-protocol", "").split(",")
            ticket = next((p.strip()[10:] for p in protocols if p.strip().startswith("ld-ticket.")), "")
            ticket = ticket or request_or_ws.query_params.get("ticket", "")
            if ticket:
                info = self._ws_tickets.pop(ticket, None)
                if info and info["expires"] > time.time() and session is None:
                    sid = info["sid"]
                    session = self._sessions.get(sid)
                    if not session or session["expires"] <= time.time():
                        session = None
        return (sid, session) if session else (None, None)

    def _get_viewer(self, sid: str, viewer_id: str) -> ViewerConnection | None:
        if viewer_id:
            viewer = self._viewers.get(viewer_id)
            return viewer if viewer and viewer.session_id == sid and not viewer.stop.is_set() else None
        # Legacy callers may omit viewer_id when their session has only one window.
        matches = [v for v in self._viewers.values() if v.session_id == sid and not v.stop.is_set()]
        return matches[0] if len(matches) == 1 else None

    def _cleanup(self) -> None:
        now = time.time()
        for store in (self._sessions, self._one_time_tokens, self._ws_tickets):
            for k in [k for k, v in store.items() if v["expires"] <= now]:
                store.pop(k, None)

    def _set_cookie(self, resp: Response, sid: str, request: Request | None = None) -> None:
        is_https = self._origin.startswith("https://")
        if request is not None:
            host = (request.headers.get("host") or "").split(":", 1)[0].lower()
            proto = (request.headers.get("x-forwarded-proto") or request.url.scheme or "").lower()
            if host in {"127.0.0.1", "localhost", "testserver"} and proto != "https":
                is_https = False
            elif proto == "https" or self._origin.startswith("https://"):
                is_https = True
        resp.set_cookie(
            COOKIE_NAME,
            sid,
            max_age=SESSION_TTL_SEC,
            path="/desktop/vnc",
            httponly=True,
            secure=is_https,
            samesite="lax",
        )

    def routes(self) -> list[Any]:
        return [
            Route("/desktop/vnc", self.handle_root_redirect, methods=["GET"]),
            Route("/desktop/vnc/", self.handle_viewer, methods=["GET"]),
            Route("/desktop/vnc/login", self.handle_login, methods=["GET", "POST"]),
            Route("/desktop/vnc/auth", self.handle_one_time_auth, methods=["GET"]),
            Route("/desktop/vnc/logout", self.handle_logout, methods=["POST"]),
            Route("/desktop/vnc/api/status", self.handle_api_status, methods=["GET"]),
            Route("/desktop/vnc/api/ws-ticket", self.handle_api_ws_ticket, methods=["GET"]),
            Route("/desktop/vnc/api/control", self.handle_api_control, methods=["POST"]),
            Route("/desktop/vnc/api/secure-input", self.handle_api_secure_input, methods=["POST"]),
            Route("/desktop/vnc/api/workspace", self.handle_api_workspace, methods=["GET", "POST"]),
            Route("/desktop/vnc/api/wallpaper", self.handle_api_wallpaper, methods=["POST"]),
            Route("/desktop/vnc/assets/rfb.bundle.mjs", self.handle_rfb_bundle, methods=["GET"]),
            Route("/desktop/vnc/assets/{file_path:path}", self.handle_novnc_asset, methods=["GET"]),
            WebSocketRoute("/desktop/vnc/ws", self.handle_ws_rfb),
        ]

    async def handle_root_redirect(self, request: Request) -> Response:
        return RedirectResponse("/desktop/vnc/", status_code=302, headers=SECURITY_HEADERS)

    async def handle_one_time_auth(self, request: Request) -> Response:
        tok = request.query_params.get("token", "").strip()
        info = self._one_time_tokens.pop(tok, None)
        if not info or info["expires"] <= time.time():
            return HTMLResponse(
                "<h3>One-time remote link expired or already used.</h3><p><a href='/desktop/vnc/login'>Sign in with password</a></p>",
                status_code=403,
                headers=SECURITY_HEADERS,
            )
        sid = self._create_session(initial_mode=info["mode"], can_control=info["mode"] == "human")
        self.desktop.set_vnc_enabled(True)
        resp = RedirectResponse("/desktop/vnc/", status_code=303, headers=SECURITY_HEADERS)
        self._set_cookie(resp, sid, request)
        self.desktop.audit.record_audit("human", "vnc_one_time_login", True, {"mode": info["mode"]})
        return resp

    async def handle_login(self, request: Request) -> Response:
        if request.method == "GET":
            err = request.query_params.get("err", "")
            err_html = f'<p style="color:#ff6b6b;margin:0 0 12px">{escape(err)}</p>' if err else ""
            return HTMLResponse(
                f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>LingDesktop 远程接管登录</title>
<style>
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#11151c;color:#e6edf3;font-family:system-ui,sans-serif;padding:16px}}
.card{{width:100%;max-width:380px;background:#1b2230;border:1px solid #2d384d;border-radius:14px;padding:24px;box-shadow:0 12px 32px rgba(0,0,0,.45)}}
h1{{margin:0 0 8px;font-size:20px}} p.sub{{margin:0 0 18px;color:#93a4bc;font-size:13px}}
label{{display:block;font-size:13px;margin:10px 0 6px;color:#c3d0e5}}
input,select,button{{width:100%;box-sizing:border-box;padding:10px 12px;border-radius:8px;font-size:15px}}
input,select{{background:#0f141d;color:#fff;border:1px solid #32405a}}
button{{margin-top:16px;background:#4f8cff;color:#fff;border:0;font-weight:600;cursor:pointer}}
button:hover{{background:#3b79ef}}
</style></head><body><div class="card">
<h1>LingDesktop 远程桌面</h1>
<p class="sub">独立身份验证 · 复用 HTTPS 隧道 · 不暴露 VNC 端口</p>
{err_html}
<form method="post" action="/desktop/vnc/login">
<label>远程接管口令</label>
<input type="password" name="password" autocomplete="current-password" required autofocus>
<label>进入模式</label>
<select name="mode">
  <option value="view_only">只读观察模式（不干扰 AI 操作）</option>
  <option value="human">人工接管模式（暂停 AI 键鼠）</option>
</select>
<button type="submit">登录远程桌面</button>
</form></div></body></html>""",
                headers=SECURITY_HEADERS,
            )

        ip = request.client.host if request.client else "unknown"
        if self._rate_limited(ip):
            return HTMLResponse("<p>Too many failed login attempts. Try again in 5 minutes.</p>", status_code=429, headers=SECURITY_HEADERS)
        form = await request.form()
        pw = str(form.get("password") or "")
        mode = str(form.get("mode") or "view_only")
        if mode not in {"view_only", "human"}:
            mode = "view_only"
        if not self.verify_password(pw):
            self._record_fail(ip)
            self.desktop.audit.record_audit("human", "vnc_login_failed", False, f"ip={ip}")
            return RedirectResponse("/desktop/vnc/login?err=口令不正确", status_code=303, headers=SECURITY_HEADERS)

        sid = self._create_session(initial_mode=mode)
        self.desktop.set_vnc_enabled(True)
        resp = RedirectResponse("/desktop/vnc/", status_code=303, headers=SECURITY_HEADERS)
        self._set_cookie(resp, sid, request)
        self.desktop.audit.record_audit("human", "vnc_login_ok", True, {"mode": mode})
        return resp

    async def handle_logout(self, request: Request) -> Response:
        sid, _ = self._get_session(request)
        if sid:
            self._sessions.pop(sid, None)
            for tk in [k for k, v in self._ws_tickets.items() if v.get("sid") == sid]:
                self._ws_tickets.pop(tk, None)
            for viewer in list(self._viewers.values()):
                if viewer.session_id == sid:
                    viewer.stop.set()
                    self.desktop.release_human_control(viewer.viewer_id, disconnected=True)
        resp = RedirectResponse("/desktop/vnc/login", status_code=303, headers=SECURITY_HEADERS)
        resp.delete_cookie(COOKIE_NAME, path="/desktop/vnc")
        return resp

    async def handle_viewer(self, request: Request) -> Response:
        sid, sess = self._get_session(request)
        if sess is None or sid is None:
            return RedirectResponse("/desktop/vnc/login", status_code=302, headers=SECURITY_HEADERS)
        if not self.desktop.is_running():
            await self.desktop.start(enable_vnc=True)
        else:
            self.desktop.set_vnc_enabled(True)

        viewer = (APP_DIR / "viewer.html").read_text(encoding="utf-8")
        script = (APP_DIR / "viewer.js").read_text(encoding="utf-8")
        return HTMLResponse(
            viewer.replace("<!-- VIEWER_SCRIPT -->", script)
            .replace("{{INITIAL_TICKET}}", self._issue_ws_ticket(sid)),
            headers=SECURITY_HEADERS,
        )

    async def handle_api_status(self, request: Request) -> Response:
        sid, session = self._get_session(request)
        if session is None or sid is None:
            return JSONResponse({"ok": False, "error": "unauthorized"}, status_code=401, headers=SECURITY_HEADERS)
        viewer = self._get_viewer(sid, request.query_params.get("viewer_id", ""))
        if request.query_params.get("brief") == "1":
            st = {"ok": True, "running": self.desktop.is_running(), "control": self.desktop.get_control_state()}
        else:
            st = await self.desktop.status()
        st["viewer"] = {
            "connected": viewer is not None,
            "can_control": session["can_control"],
            "owns_control": bool(viewer and self.desktop.is_human_controller(viewer.viewer_id)),
        }
        st["last_ws_event"] = self._last_ws_event
        return JSONResponse(st, headers=SECURITY_HEADERS)

    async def handle_api_ws_ticket(self, request: Request) -> Response:
        sid, sess = self._get_session(request)
        if sess is None or sid is None:
            return JSONResponse({"ok": False, "error": "unauthorized"}, status_code=401, headers=SECURITY_HEADERS)
        if not self.desktop.is_running():
            await self.desktop.start(enable_vnc=True)
        return JSONResponse({"ok": True, "ticket": self._issue_ws_ticket(sid)}, headers=SECURITY_HEADERS)

    async def handle_api_control(self, request: Request) -> Response:
        sid, session = self._get_session(request)
        if session is None or sid is None:
            return JSONResponse({"ok": False, "error": "unauthorized"}, status_code=401, headers=SECURITY_HEADERS)
        try:
            body = await request.json()
            mode = body.get("mode")
            if mode not in {"human", "view_only", "ai"}:
                raise ValueError
        except (ValueError, AttributeError, TypeError):
            return JSONResponse({"ok": False, "error": "控制模式无效。"}, status_code=400, headers=SECURITY_HEADERS)
        viewer = self._get_viewer(sid, str(body.get("viewer_id") or ""))
        try:
            if mode == "human":
                if viewer is None or not session["can_control"]:
                    raise PermissionError("请使用可接管的登录方式，并等待画面连接。")
                self.desktop.claim_human_control(viewer.viewer_id, viewer.release_input)
            elif viewer is not None:
                self.desktop.release_human_control(viewer.viewer_id)
        except PermissionError as error:
            return JSONResponse({"ok": False, "error": str(error)}, status_code=409, headers=SECURITY_HEADERS)
        return JSONResponse({
            "ok": True,
            "control": self.desktop.get_control_state(),
            "owns_control": bool(viewer and self.desktop.is_human_controller(viewer.viewer_id)),
        }, headers=SECURITY_HEADERS)

    async def handle_api_secure_input(self, request: Request) -> Response:
        """Inject credentials directly into the active human controller's desktop."""
        sid, session = self._get_session(request)
        if session is None or sid is None:
            return JSONResponse({"ok": False, "error": "未登录或会话已过期"}, status_code=401, headers=SECURITY_HEADERS)
        try:
            body = await request.json()
            text = body.get("text")
            if not isinstance(text, str) or not text:
                raise ValueError
        except (ValueError, AttributeError):
            return JSONResponse({"ok": False, "error": "输入内容不能为空"}, status_code=400, headers=SECURITY_HEADERS)
        viewer = self._get_viewer(sid, str(body.get("viewer_id") or ""))
        try:
            if viewer is None:
                raise PermissionError("请先连接画面并接管。")
            with self.desktop.human_input_operation(viewer.viewer_id):
                result = await self.desktop.secure_type_credential(text=text, enter=body.get("enter") is True)
            return JSONResponse(result, headers=SECURITY_HEADERS)
        except PermissionError as error:
            return JSONResponse({"ok": False, "error": str(error)}, status_code=409, headers=SECURITY_HEADERS)
        except Exception:
            return JSONResponse({"ok": False, "error": "安全输入失败。"}, status_code=400, headers=SECURITY_HEADERS)

    async def handle_api_workspace(self, request: Request) -> Response:
        sid, session = self._get_session(request)
        if session is None or sid is None:
            return JSONResponse({"ok": False, "error": "unauthorized"}, status_code=401, headers=SECURITY_HEADERS)
        viewer_id = request.query_params.get("viewer_id", "")
        if request.method == "GET":
            if self._get_viewer(sid, viewer_id) is None:
                return JSONResponse({"ok": False, "error": "请先连接画面"}, status_code=409, headers=SECURITY_HEADERS)
            try:
                return JSONResponse({"ok": True, "windows": await self.desktop.list_windows(touch=False),
                                     "apps": (await self.desktop.list_apps())["available_apps"]}, headers=SECURITY_HEADERS)
            except Exception:
                return JSONResponse({"ok": False, "error": "桌面暂不可用"}, status_code=409, headers=SECURITY_HEADERS)
        origin = request.headers.get("origin")
        if origin != self._origin:
            return JSONResponse({"ok": False, "error": "invalid origin"}, status_code=403, headers=SECURITY_HEADERS)
        try:
            body = await request.json()
            viewer = self._get_viewer(sid, str(body.get("viewer_id") or ""))
            if viewer is None or not session["can_control"]:
                raise PermissionError("请先接管桌面")
            with self.desktop.human_input_operation(viewer.viewer_id):
                op = body.get("action")
                if op == "focus":
                    wid = str(body.get("window_id", ""))
                    if not re.fullmatch(r"0x[0-9a-fA-F]+", wid):
                        raise ValueError("invalid window")
                    win = await self.desktop.resolve_window(wid)
                    if win["window_id"].lower() != wid.lower():
                        raise ValueError("invalid window")
                    await self.desktop._run_cmd(["/usr/bin/wmctrl", "-k", "off"])
                    await self.desktop._run_cmd(["/usr/bin/wmctrl", "-i", "-a", win["window_id"]])
                elif op == "show_desktop":
                    state = await self.desktop._run_cmd(["/usr/bin/xprop", "-root", "_NET_SHOWING_DESKTOP"])
                    showing = "= 1" in state.stdout
                    await self.desktop._run_cmd(["/usr/bin/wmctrl", "-k", "off" if showing else "on"])
                    self.desktop._touch()
                elif op == "launch":
                    app = str(body.get("app_id", ""))
                    if app == "ffplay":
                        raise ValueError("请在文件管理器中选择媒体文件")
                    await self.desktop.launch_app(app_id=app, wait_window_sec=2.0,
                                                  human_viewer_id=viewer.viewer_id)
                else:
                    raise ValueError("unsupported action")
            return JSONResponse({"ok": True}, headers=SECURITY_HEADERS)
        except PermissionError:
            return JSONResponse({"ok": False, "error": "请先接管桌面"}, status_code=409, headers=SECURITY_HEADERS)
        except Exception:
            return JSONResponse({"ok": False, "error": "桌面操作失败"}, status_code=400, headers=SECURITY_HEADERS)

    async def handle_api_wallpaper(self, request: Request) -> Response:
        sid, session = self._get_session(request)
        if session is None or sid is None:
            return JSONResponse({"ok": False, "error": "unauthorized"}, status_code=401, headers=SECURITY_HEADERS)
        if request.headers.get("origin") != self._origin:
            return JSONResponse({"ok": False, "error": "invalid origin"}, status_code=403, headers=SECURITY_HEADERS)
        viewer = self._get_viewer(sid, request.query_params.get("viewer_id", ""))
        if viewer is None or not session["can_control"] or not self.desktop.is_human_controller(viewer.viewer_id):
            return JSONResponse({"ok": False, "error": "请先接管桌面"}, status_code=409, headers=SECURITY_HEADERS)
        try:
            sha256 = request.query_params.get("sha256", "")
            total = int(request.query_params.get("total", "0"))
            offset = int(request.query_params.get("offset", "-1"))
            if not re.fullmatch(r"[0-9a-f]{64}", sha256) or not 0 < total <= 8 * 1024 * 1024 or not 0 <= offset < total:
                raise ValueError("Invalid upload metadata")
            data = bytearray()
            async for chunk in request.stream():
                if len(data) + len(chunk) > 192 * 1024:
                    return JSONResponse({"ok": False, "error": "单块上传不能超过192 KiB"}, status_code=413, headers=SECURITY_HEADERS)
                data.extend(chunk)
            with self.desktop.human_input_operation(viewer.viewer_id):
                result = await self.desktop.set_wallpaper_from_viewer(viewer_id=viewer.viewer_id, data=bytes(data),
                    sha256=sha256, total_bytes=total, offset=offset, mode=request.query_params.get("mode", "fit"))
            return JSONResponse(result, headers=SECURITY_HEADERS)
        except Exception:
            return JSONResponse({"ok": False, "error": "壁纸上传失败，请选择有效的PNG、JPEG或WebP图片"}, status_code=400, headers=SECURITY_HEADERS)

    async def handle_rfb_bundle(self, request: Request) -> Response:
        _, sess = self._get_session(request)
        if sess is None:
            return Response(status_code=401, headers=SECURITY_HEADERS)
        bundle = APP_DIR / "novnc_rfb.bundle.mjs"
        if not bundle.is_file():
            return Response(status_code=404, headers=SECURITY_HEADERS)
        return FileResponse(str(bundle), media_type="text/javascript; charset=utf-8", headers=ASSET_HEADERS)

    async def handle_novnc_asset(self, request: Request) -> Response:
        _, sess = self._get_session(request)
        if sess is None:
            return Response(status_code=401, headers=SECURITY_HEADERS)
        rel = request.path_params.get("file_path", "").lstrip("/")
        if ".." in rel.split("/"):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        target = (NOVNC_DIR / rel).resolve()
        root = NOVNC_DIR.resolve()
        if not str(target).startswith(str(root) + "/") or not target.is_file():
            return Response(status_code=404, headers=SECURITY_HEADERS)
        media = "text/javascript; charset=utf-8" if target.suffix in {".js", ".mjs"} else None
        return FileResponse(str(target), media_type=media, headers=ASSET_HEADERS)

    async def handle_ws_rfb(self, ws: WebSocket) -> None:
        origin = ws.headers.get("origin")
        host = urlsplit(str(ws.url)).netloc
        sid, session = self._get_session(ws, allow_ws_ticket=True)
        if session is None or sid is None or (origin and origin not in {self._origin, f"http://{host}", f"https://{host}"}):
            self._last_ws_event = {"event": "rejected_4401", "ts": round(time.time(), 3)}
            self.desktop.audit.record_audit("human", "vnc_ws_rejected", False, {"code": 4401})
            await ws.close(code=4401)
            return
        if not self.desktop.is_running() or not self.desktop.rfb_socket_path.exists():
            self._last_ws_event = {"event": "rejected_4503", "ts": round(time.time(), 3)}
            await ws.close(code=4503)
            return

        viewer_id = ws.query_params.get("viewer_id") or secrets.token_urlsafe(24)
        if not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", viewer_id) or viewer_id in self._viewers:
            await ws.close(code=4409)
            return
        protocols = [p.strip() for p in ws.headers.get("sec-websocket-protocol", "").split(",")]
        await ws.accept(subprotocol="binary" if "binary" in protocols else None)
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_unix_connection(str(self.desktop.rfb_socket_path)), timeout=5
            )
        except (OSError, TimeoutError):
            await ws.close(code=1013)
            return
        if viewer_id in self._viewers:
            writer.close()
            await ws.close(code=4409)
            return

        viewer = ViewerConnection(viewer_id, sid, writer, RfbInputFilter(), asyncio.Event())
        self._viewers[viewer_id] = viewer
        self.desktop.on_vnc_client_change(+1)
        started = time.monotonic()
        rx_bytes = 0
        tx_bytes = 0
        close_code = 1000
        close_reason = "normal"
        tasks: set[asyncio.Task] = set()
        try:
            if session["claim_on_connect"]:
                session["claim_on_connect"] = False
                try:
                    self.desktop.claim_human_control(viewer_id, viewer.release_input)
                except PermissionError:
                    pass  # The viewer still connects and can request control after the current owner releases it.
            self._last_ws_event = {"event": "connected", "ts": round(time.time(), 3)}
            self.desktop.audit.record_audit("human", "vnc_ws_connected", True, {})

            async def rfb_to_ws() -> None:
                nonlocal tx_bytes
                while chunk := await reader.read(65536):
                    tx_bytes += len(chunk)
                    await asyncio.wait_for(ws.send_bytes(chunk), timeout=20)

            async def ws_to_rfb() -> None:
                nonlocal rx_bytes
                while True:
                    message = await ws.receive()
                    if message["type"] == "websocket.disconnect":
                        return
                    data = message.get("bytes")
                    if data:
                        rx_bytes += len(data)
                        out = viewer.input_filter.process(data, allow_input=self.desktop.is_human_controller(viewer_id))
                        if out:
                            writer.write(out)
                            await asyncio.wait_for(writer.drain(), timeout=10)

            async def expires() -> None:
                await asyncio.sleep(max(0, session["expires"] - time.time()))

            expiry = asyncio.create_task(expires())
            tasks = {asyncio.create_task(rfb_to_ws()), asyncio.create_task(ws_to_rfb()),
                     asyncio.create_task(viewer.stop.wait()), expiry}
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            if expiry in done or viewer.stop.is_set():
                close_code, close_reason = 4401, "session_expired_or_revoked"
            for task in done:
                task.result()
        except ValueError:
            close_code, close_reason = 1002, "rfb_message_rejected"
        except (OSError, TimeoutError, WebSocketDisconnect, RuntimeError) as error:
            close_code, close_reason = 1011, type(error).__name__
        except asyncio.CancelledError:
            close_code, close_reason = 1001, "cancelled"
        finally:
            self._viewers.pop(viewer_id, None)
            self.desktop.release_human_control(viewer_id, disconnected=True)
            self.desktop.on_vnc_client_change(-1)
            writer.close()
            for task in tasks:
                task.cancel()
            details = {
                "reason": close_reason, "duration_sec": round(time.monotonic() - started, 2),
                "rx_bytes": rx_bytes, "tx_bytes": tx_bytes,
            }
            self._last_ws_event = {"event": "closed", **details, "ts": round(time.time(), 3)}
            self.desktop.audit.record_audit("human", "vnc_ws_closed", True, details)
            try:
                if tasks:
                    await asyncio.gather(*tasks, return_exceptions=True)
                await asyncio.wait_for(writer.wait_closed(), timeout=2)
                await ws.close(code=close_code)
            except (asyncio.CancelledError, OSError, TimeoutError, RuntimeError, WebSocketDisconnect):
                pass
