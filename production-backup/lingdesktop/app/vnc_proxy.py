"""Authenticated noVNC web portal + protocol-enforced WebSocket-to-Unix-RFB bridge + secure credential input."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import secrets
import struct
import time
from html import escape
from pathlib import Path
from typing import Any

from starlette.requests import Request
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route, WebSocketRoute
from starlette.websockets import WebSocket, WebSocketDisconnect

from config import APP_DIR, NOVNC_DIR
from desktop_manager import DesktopManager


COOKIE_NAME = "lingdesktop_vnc_session"
SESSION_TTL_SEC = 4 * 3600
ONE_TIME_TTL_SEC = 180
WS_TICKET_TTL_SEC = 90

SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "same-origin",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
}

ASSET_HEADERS = {
    "Cache-Control": "private, max-age=86400",
    "Referrer-Policy": "same-origin",
    "X-Content-Type-Options": "nosniff",
}


class _RfbInputFilter:
    """Stateful RFB 3.8 client-to-server parser that strips input events outside human takeover mode."""

    def __init__(self) -> None:
        self._handshake_bytes_seen = 0
        self._buf = bytearray()

    def process(self, chunk: bytes, *, allow_input: bool) -> bytes:
        if not chunk:
            return b""
        out = bytearray()
        idx = 0
        n = len(chunk)

        # Standard RFB 3.8 client handshake: 12B version ("RFB 003.008\n") + 1B security type + 1B ClientInit = 14B
        if self._handshake_bytes_seen < 14:
            need = 14 - self._handshake_bytes_seen
            take = min(need, n)
            out.extend(chunk[:take])
            self._handshake_bytes_seen += take
            idx = take
            if idx >= n:
                return bytes(out)

        if allow_input and not self._buf:
            out.extend(chunk[idx:])
            return bytes(out)

        self._buf.extend(chunk[idx:])
        while self._buf:
            msg_type = self._buf[0]
            msg_len = self._message_length(msg_type, self._buf)
            if msg_len is None:
                # Incomplete message; wait for next WS frame
                break
            if msg_len < 0:
                # Unknown extension message: pass through only in human mode, else clear safely
                if allow_input:
                    out.extend(self._buf)
                self._buf.clear()
                break
            if len(self._buf) < msg_len:
                break
            frame = bytes(self._buf[:msg_len])
            del self._buf[:msg_len]
            # Strip KeyEvent(4), PointerEvent(5), ClientCutText(6) unless in human mode
            if allow_input or msg_type not in (4, 5, 6):
                out.extend(frame)
        return bytes(out)

    @staticmethod
    def _message_length(msg_type: int, buf: bytearray) -> int | None:
        if msg_type == 0:  # SetPixelFormat
            return 20
        if msg_type == 2:  # SetEncodings
            if len(buf) < 4:
                return None
            count = struct.unpack("!H", buf[2:4])[0]
            return 4 + count * 4
        if msg_type == 3:  # FramebufferUpdateRequest
            return 10
        if msg_type == 4:  # KeyEvent
            return 8
        if msg_type == 5:  # PointerEvent
            return 6
        if msg_type == 6:  # ClientCutText
            if len(buf) < 8:
                return None
            txt_len = struct.unpack("!I", buf[4:8])[0]
            return 8 + txt_len
        if msg_type == 255:  # QEMU Extended Key Event
            return 12
        return -1


class VncPortalManager:
    def __init__(self, desktop: DesktopManager, *, secret_key: str, password_hash: str, origin: str):
        self.desktop = desktop
        self._secret_key = secret_key.encode("utf-8")
        self._password_hash = password_hash
        self._origin = origin.rstrip("/")
        self._sessions: dict[str, dict[str, Any]] = {}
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

    def _create_session(self, *, initial_mode: str = "view_only") -> str:
        sid = secrets.token_urlsafe(32)
        self._sessions[sid] = {
            "created": time.time(),
            "expires": time.time() + SESSION_TTL_SEC,
            "view_mode": initial_mode,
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
        if sid:
            sess = self._sessions.get(sid)
            if sess and sess["expires"] > time.time():
                return sid, sess
            self._sessions.pop(sid, None)

        if allow_ws_ticket:
            ticket = (request_or_ws.query_params.get("ticket") or "").strip()
            if ticket:
                tinfo = self._ws_tickets.pop(ticket, None)
                if tinfo and tinfo["expires"] > time.time():
                    tsid = tinfo["sid"]
                    sess = self._sessions.get(tsid)
                    if sess and sess["expires"] > time.time():
                        return tsid, sess
        return None, None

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
        sid = self._create_session(initial_mode=info["mode"])
        if info["mode"] == "human":
            self.desktop.set_control_mode("human", actor="human", reason="novnc_one_time_takeover")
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
        if mode == "human":
            self.desktop.set_control_mode("human", actor="human", reason="novnc_login_takeover")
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
        if self.desktop.get_control_state()["mode"] == "human":
            self.desktop.set_control_mode("ai", actor="human", reason="novnc_logout_handoff")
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

        ws_ticket = self._issue_ws_ticket(sid)
        bundle_exists = (APP_DIR / "novnc_rfb.bundle.mjs").is_file()
        rfb_url = "/desktop/vnc/assets/rfb.bundle.mjs" if bundle_exists else "/desktop/vnc/assets/core/rfb.js"

        return HTMLResponse(
            f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<title>LingDesktop 远程控制</title>
<style>
*{{box-sizing:border-box}}
body{{margin:0;background:#0d1117;color:#e6edf3;font-family:system-ui,sans-serif;height:100vh;display:flex;flex-direction:column;overflow:hidden}}
#bar{{display:flex;flex-wrap:wrap;align-items:center;gap:6px;padding:8px 12px;background:#161b22;border-bottom:1px solid #30363d;font-size:13px}}
.badge{{padding:3px 9px;border-radius:999px;font-weight:600;font-size:12px}}
.b-ai{{background:#1f6feb;color:#fff}}.b-human{{background:#d29922;color:#111}}.b-ro{{background:#30363d;color:#c9d1d9}}
button{{background:#21262d;color:#e6edf3;border:1px solid #30363d;border-radius:6px;padding:5px 10px;cursor:pointer;font-size:12px}}
button:hover{{background:#30363d}}
button.primary{{background:#238636;border-color:#2ea043}}
button.warn{{background:#9e6a03;border-color:#bb8009}}
button.sec{{background:#3b2f63;border-color:#6e56cf;color:#e9d8fd}}
#screen{{flex:1;width:100%;background:#000;overflow:hidden;position:relative}}
#modalBackdrop{{display:none;position:fixed;inset:0;background:rgba(0,0,0,.65);align-items:center;justify-content:center;z-index:50;padding:16px}}
#modalBackdrop.open{{display:flex}}
.modal{{width:100%;max-width:420px;background:#161b22;border:1px solid #30363d;border-radius:12px;padding:18px;box-shadow:0 16px 40px rgba(0,0,0,.6)}}
.modal h3{{margin:0 0 6px;font-size:16px}}
.modal p.hint{{margin:0 0 12px;color:#8b949e;font-size:12px;line-height:1.5}}
.row{{display:flex;gap:8px;align-items:center}}
.modal input[type=password],.modal input[type=text]{{flex:1;background:#0d1117;color:#fff;border:1px solid #30363d;border-radius:6px;padding:9px 10px;font-size:14px}}
.modal label.chk{{display:flex;align-items:center;gap:6px;margin:10px 0;font-size:13px;color:#c9d1d9}}
#secMsg{{min-height:18px;font-size:12px;margin:6px 0}}
.modal-actions{{display:flex;justify-content:flex-end;gap:8px;margin-top:12px}}
</style></head><body>
<div id="bar">
  <strong>LingDesktop</strong>
  <span id="modeBadge" class="badge b-ro">同步状态中...</span>
  <span id="connInfo" style="color:#8b949e">正在加载远程画面引擎...</span>
  <button class="warn" onclick="setMode('human')">人工接管（暂停AI）</button>
  <button onclick="setMode('view_only')">只读观察</button>
  <button class="primary" onclick="setMode('ai')">交还给 AI</button>
  <button class="sec" onclick="openSecureModal()">安全凭据输入</button>
  <button onclick="sendEsc()">Esc</button>
  <button onclick="manualReconnect()">重连</button>
  <form method="post" action="/desktop/vnc/logout" style="margin:0;margin-left:auto"><button type="submit">退出</button></form>
</div>
<div id="screen"></div>

<div id="modalBackdrop" role="dialog" aria-modal="true">
  <div class="modal">
    <h3>安全凭据输入（零 AI 可见 · 零明文审计）</h3>
    <p class="hint">请先在桌面点击目标密码框/输入框使其获得焦点，再通过此处安全注入。输入全程仅走 HTTPS 直达本地 X11 窗口，不经 MCP/AI，不写入日志，不留剪贴板痕迹。</p>
    <div class="row">
      <input id="secInput" type="password" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" placeholder="输入密码、验证码或敏感凭据...">
      <button type="button" onclick="toggleSecVis()">显隐</button>
    </div>
    <label class="chk"><input id="secEnter" type="checkbox"> 输入完成后自动按 Enter</label>
    <div id="secMsg"></div>
    <div class="modal-actions">
      <button type="button" onclick="closeSecureModal()">取消</button>
      <button type="button" class="primary" onclick="submitSecureInput()">安全注入到焦点框</button>
    </div>
  </div>
</div>

<script>
// Independent control & status script (runs immediately without waiting for RFB module)
window.__LD = {{
  rfbUrl: {rfb_url!r},
  initialTicket: {ws_ticket!r},
  rfb: null,
  currentMode: 'view_only',
  retryCount: 0,
  retryTimer: null,
}};
const badgeEl = document.getElementById('modeBadge');
const infoEl = document.getElementById('connInfo');
const modalEl = document.getElementById('modalBackdrop');
const secInputEl = document.getElementById('secInput');
const secEnterEl = document.getElementById('secEnter');
const secMsgEl = document.getElementById('secMsg');

function updateBadge(ctrl) {{
  window.__LD.currentMode = ctrl.mode;
  const rfb = window.__LD.rfb;
  if (ctrl.mode === 'human') {{
    badgeEl.className = 'badge b-human';
    badgeEl.textContent = '人工接管中（AI键鼠已暂停）';
    if (rfb) rfb.viewOnly = false;
  }} else if (ctrl.mode === 'view_only') {{
    badgeEl.className = 'badge b-ro';
    badgeEl.textContent = '只读观察模式';
    if (rfb) rfb.viewOnly = true;
  }} else {{
    badgeEl.className = 'badge b-ai';
    badgeEl.textContent = 'AI 控制中（本页只读观察）';
    if (rfb) rfb.viewOnly = true;
  }}
}}

window.pollStatus = async () => {{
  try {{
    const r = await fetch('/desktop/vnc/api/status', {{ credentials: 'same-origin' }});
    if (r.status === 401) {{ location.href = '/desktop/vnc/login'; return; }}
    const d = await r.json();
    updateBadge(d.control);
    const wsTag = window.__LD.wsState || '初始化';
    infoEl.textContent = `${{wsTag}} · ${{d.resolution.width}}x${{d.resolution.height}} · 客户端 ${{d.control.vnc_active_clients}} · RSS ${{d.resources.desktop_rss_mb}}MB`;
  }} catch (e) {{
    infoEl.textContent = '状态轮询异常: ' + (e && e.message ? e.message : e);
  }}
}};

window.setMode = async (mode) => {{
  const r = await fetch('/desktop/vnc/api/control', {{
    method: 'POST',
    credentials: 'same-origin',
    headers: {{ 'Content-Type': 'application/json' }},
    body: JSON.stringify({{ mode }})
  }});
  if (r.status === 401) {{ location.href = '/desktop/vnc/login'; return; }}
  await window.pollStatus();
}};

window.sendEsc = () => {{
  const rfb = window.__LD.rfb;
  if (rfb && !rfb.viewOnly) rfb.sendKey(0xFF1B);
}};

window.openSecureModal = () => {{
  secInputEl.value = '';
  secInputEl.type = 'password';
  secMsgEl.textContent = window.__LD.currentMode === 'human'
    ? ''
    : '提示：当前非人工接管模式，提交前请先点击「人工接管（暂停AI）」。';
  secMsgEl.style.color = '#d29922';
  modalEl.classList.add('open');
  setTimeout(() => secInputEl.focus(), 50);
}};
window.closeSecureModal = () => {{
  secInputEl.value = '';
  modalEl.classList.remove('open');
}};
window.toggleSecVis = () => {{
  secInputEl.type = (secInputEl.type === 'password') ? 'text' : 'password';
}};
window.submitSecureInput = async () => {{
  const val = secInputEl.value;
  if (!val) {{ secMsgEl.style.color = '#ff6b6b'; secMsgEl.textContent = '请输入内容'; return; }}
  secMsgEl.style.color = '#8b949e';
  secMsgEl.textContent = '正在安全注入...';
  try {{
    const r = await fetch('/desktop/vnc/api/secure-input', {{
      method: 'POST',
      credentials: 'same-origin',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{ text: val, enter: !!secEnterEl.checked }})
    }});
    const d = await r.json();
    if (!r.ok || !d.ok) {{
      secMsgEl.style.color = '#ff6b6b';
      secMsgEl.textContent = d.error || ('注入失败 HTTP ' + r.status);
      return;
    }}
    secInputEl.value = '';
    secMsgEl.style.color = '#3fb950';
    secMsgEl.textContent = `已安全注入 ${{d.length}} 字符（无明文留痕）`;
    setTimeout(() => window.closeSecureModal(), 550);
  }} catch (e) {{
    secMsgEl.style.color = '#ff6b6b';
    secMsgEl.textContent = '网络请求异常: ' + e;
  }}
}};

window.pollStatus();
setInterval(window.pollStatus, 4000);
</script>

<script type="module">
const screenEl = document.getElementById('screen');
const infoEl = document.getElementById('connInfo');
let RFBClass = null;

async function ensureRFB() {{
  if (RFBClass) return RFBClass;
  window.__LD.wsState = '加载画面引擎中';
  const mod = await import(window.__LD.rfbUrl);
  RFBClass = mod.default;
  return RFBClass;
}}

async function fetchTicket() {{
  if (window.__LD.initialTicket) {{
    const t = window.__LD.initialTicket;
    window.__LD.initialTicket = '';
    return t;
  }}
  const r = await fetch('/desktop/vnc/api/ws-ticket', {{ credentials: 'same-origin' }});
  if (r.status === 401) {{ location.href = '/desktop/vnc/login'; return ''; }}
  const d = await r.json();
  return d.ticket || '';
}}

async function connectVnc() {{
  if (window.__LD.retryTimer) {{ clearTimeout(window.__LD.retryTimer); window.__LD.retryTimer = null; }}
  if (window.__LD.rfb) {{ try {{ window.__LD.rfb.disconnect(); }} catch (e) {{}} window.__LD.rfb = null; }}
  try {{
    const RFB = await ensureRFB();
    const ticket = await fetchTicket();
    const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
    const q = ticket ? ('?ticket=' + encodeURIComponent(ticket)) : '';
    const wsUrl = proto + location.host + '/desktop/vnc/ws' + q;
    window.__LD.wsState = '建立 WebSocket 中';
    infoEl.textContent = '正在建立 WebSocket 连接...';
    const rfb = new RFB(screenEl, wsUrl, {{ wsProtocols: ['binary'] }});
    rfb.scaleViewport = true;
    rfb.resizeSession = false;
    rfb.viewOnly = (window.__LD.currentMode !== 'human');
    window.__LD.rfb = rfb;

    rfb.addEventListener('connect', () => {{
      window.__LD.retryCount = 0;
      window.__LD.wsState = '画面已连接';
      window.pollStatus();
    }});
    rfb.addEventListener('disconnect', (e) => {{
      const clean = e && e.detail ? e.detail.clean : false;
      window.__LD.wsState = clean ? '已断开' : '连接中断，准备重连';
      infoEl.textContent = clean ? '连接已断开（点击重连恢复）' : '连接中断，正在自动重连...';
      if (!clean && window.__LD.retryCount < 6) {{
        const delay = Math.min(8000, 1500 * Math.pow(1.6, window.__LD.retryCount++));
        window.__LD.retryTimer = setTimeout(connectVnc, delay);
      }}
    }});
    rfb.addEventListener('securityfailure', (e) => {{
      window.__LD.wsState = '握手认证失败';
      infoEl.textContent = 'RFB 安全握手失败: ' + (e && e.detail ? e.detail.reason : 'unknown');
    }});
  }} catch (err) {{
    window.__LD.wsState = '引擎加载失败';
    infoEl.textContent = '远程画面加载失败: ' + (err && err.message ? err.message : err);
  }}
}}

window.manualReconnect = () => {{ window.__LD.retryCount = 0; connectVnc(); }};
connectVnc();
</script></body></html>""",
            headers=SECURITY_HEADERS,
        )

    async def handle_api_status(self, request: Request) -> Response:
        _, sess = self._get_session(request)
        if sess is None:
            return JSONResponse({"ok": False, "error": "unauthorized"}, status_code=401, headers=SECURITY_HEADERS)
        st = await self.desktop.status()
        st["last_ws_event"] = self._last_ws_event
        return JSONResponse(st, headers=SECURITY_HEADERS)

    async def handle_api_ws_ticket(self, request: Request) -> Response:
        sid, sess = self._get_session(request)
        if sess is None or sid is None:
            return JSONResponse({"ok": False, "error": "unauthorized"}, status_code=401, headers=SECURITY_HEADERS)
        return JSONResponse({"ok": True, "ticket": self._issue_ws_ticket(sid)}, headers=SECURITY_HEADERS)

    async def handle_api_control(self, request: Request) -> Response:
        _, sess = self._get_session(request)
        if sess is None:
            return JSONResponse({"ok": False, "error": "unauthorized"}, status_code=401, headers=SECURITY_HEADERS)
        body = await request.json()
        mode = str(body.get("mode") or "view_only")
        ctrl = self.desktop.set_control_mode(mode, actor="human", reason=f"novnc_ui:{mode}")
        sess["view_mode"] = mode
        return JSONResponse({"ok": True, "control": ctrl}, headers=SECURITY_HEADERS)

    async def handle_api_secure_input(self, request: Request) -> Response:
        """Human-only secure credential injection endpoint (never exposed to MCP/AI, zero plaintext logging)."""
        _, sess = self._get_session(request)
        if sess is None:
            return JSONResponse({"ok": False, "error": "未登录或会话已过期"}, status_code=401, headers=SECURITY_HEADERS)
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"ok": False, "error": "请求格式无效"}, status_code=400, headers=SECURITY_HEADERS)
        text = body.get("text")
        enter = bool(body.get("enter", False))
        if not isinstance(text, str) or not text:
            return JSONResponse({"ok": False, "error": "输入内容不能为空"}, status_code=400, headers=SECURITY_HEADERS)
        try:
            res = await self.desktop.secure_type_credential(text=text, enter=enter)
            return JSONResponse(res, headers=SECURITY_HEADERS)
        except PermissionError as err:
            return JSONResponse({"ok": False, "error": str(err)}, status_code=409, headers=SECURITY_HEADERS)
        except Exception as err:
            return JSONResponse({"ok": False, "error": f"{type(err).__name__}: {err}"}, status_code=400, headers=SECURITY_HEADERS)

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
        _, sess = self._get_session(ws, allow_ws_ticket=True)
        if sess is None:
            self._last_ws_event = {"event": "rejected_4401", "reason": "missing_cookie_and_ticket", "ts": round(time.time(), 3)}
            self.desktop.audit.record_audit("human", "vnc_ws_rejected", False, {"code": 4401, "reason": "unauthorized"})
            await ws.close(code=4401)
            return
        if not self.desktop.is_running() or not self.desktop.rfb_socket_path.exists():
            self._last_ws_event = {"event": "rejected_4503", "reason": "desktop_or_rfb_sock_not_ready", "ts": round(time.time(), 3)}
            self.desktop.audit.record_audit("human", "vnc_ws_rejected", False, {"code": 4503, "reason": "rfb_not_ready"})
            await ws.close(code=4503)
            return

        req_protos = [p.strip() for p in ws.headers.get("sec-websocket-protocol", "").split(",") if p.strip()]
        subproto = "binary" if "binary" in req_protos else None
        await ws.accept(subprotocol=subproto)
        self.desktop.on_vnc_client_change(+1)
        started = time.monotonic()
        rx_bytes = 0
        tx_bytes = 0
        close_reason = "normal"
        self._last_ws_event = {"event": "connected", "subprotocol": subproto, "ts": round(time.time(), 3)}
        self.desktop.audit.record_audit("human", "vnc_ws_connected", True, {"subprotocol": subproto})

        reader: asyncio.StreamReader | None = None
        writer: asyncio.StreamWriter | None = None
        rfb_filter = _RfbInputFilter()
        try:
            reader, writer = await asyncio.open_unix_connection(str(self.desktop.rfb_socket_path))

            async def rfb_to_ws() -> None:
                nonlocal tx_bytes
                while True:
                    chunk = await reader.read(65536)
                    if not chunk:
                        break
                    tx_bytes += len(chunk)
                    await ws.send_bytes(chunk)

            async def ws_to_rfb() -> None:
                nonlocal rx_bytes
                while True:
                    msg = await ws.receive()
                    if msg.get("type") == "websocket.disconnect":
                        break
                    data = msg.get("bytes")
                    if not data:
                        continue
                    rx_bytes += len(data)
                    self.desktop._touch()

                    allow_input = self.desktop.get_control_state()["mode"] == "human"
                    out = rfb_filter.process(data, allow_input=allow_input)
                    if out:
                        writer.write(out)
                        await writer.drain()

            t1 = asyncio.create_task(rfb_to_ws())
            t2 = asyncio.create_task(ws_to_rfb())
            done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
            for p in pending:
                p.cancel()
            for d in done:
                exc = d.exception()
                if exc and not isinstance(exc, (WebSocketDisconnect, asyncio.CancelledError)):
                    close_reason = f"{type(exc).__name__}: {exc}"
        except WebSocketDisconnect as e:
            close_reason = f"ws_disconnect:{e.code}"
        except (OSError, asyncio.CancelledError) as e:
            close_reason = f"{type(e).__name__}: {e}"
        finally:
            self.desktop.on_vnc_client_change(-1)
            dur = round(time.monotonic() - started, 2)
            self._last_ws_event = {
                "event": "closed",
                "reason": close_reason,
                "duration_sec": dur,
                "rx_bytes": rx_bytes,
                "tx_bytes": tx_bytes,
                "ts": round(time.time(), 3),
            }
            self.desktop.audit.record_audit(
                "human",
                "vnc_ws_closed",
                True,
                {"reason": close_reason, "duration_sec": dur, "rx_bytes": rx_bytes, "tx_bytes": tx_bytes},
            )
            if writer is not None:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass
