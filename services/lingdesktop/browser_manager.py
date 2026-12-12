"""Structured Playwright Firefox browser manager (default sandbox preserved, persistent profile)."""
from __future__ import annotations

import asyncio
import json
import os
import time
import uuid
from contextlib import suppress
from urllib.parse import urlsplit
from io import BytesIO
from pathlib import Path
from typing import Any

import psutil
from PIL import Image
from playwright.async_api import BrowserContext, Page, Playwright, Route, async_playwright

from config import BROWSERS_DIR, HOME_DIR, STATE_DIR
from security import UNTRUSTED_CONTENT_NOTICE, redact_text, validate_browser_url

READ_ONLY_ACTIONS = {"status", "tabs", "snapshot", "content", "text", "query", "screenshot", "frames", "frame_text", "frame_snapshot", "dialog_status", "session_status", "downloads"}


class BrowserManager:
    """On-demand headed Firefox on LingDesktop Xvnc with full default security sandbox."""

    def __init__(self, desktop_manager: Any):
        self.desktop = desktop_manager
        self._lock = asyncio.Lock()
        self._pw: Playwright | None = None
        self._context: BrowserContext | None = None
        self._pages: list[Page] = []
        self._active_index: int = 0
        self._profile_dir: Path = HOME_DIR / "browser-profile"
        self._started_at: float = 0.0
        self._session_file = STATE_DIR / "browser-session.json"
        self._preserve_session = False
        self._dialog_next: dict[int, tuple[float, str, str]] = {}
        self._dialogs: dict[int, dict[str, Any]] = {}

    def is_running(self) -> bool:
        return self._context is not None

    def status_snapshot(self) -> dict[str, Any]:
        rss_mb = 0.0
        proc_count = 0
        if self._context is not None:
            for p in psutil.process_iter(["name", "cmdline", "memory_info"]):
                try:
                    n = (p.info["name"] or "").lower()
                    cmd = " ".join(p.info["cmdline"] or []).lower()
                    if ("firefox" in n or "web content" in n or "firefox" in cmd) and str(self._profile_dir) in cmd or (
                        self._context is not None and "firefox" in n
                    ):
                        proc_count += 1
                        if p.info["memory_info"]:
                            rss_mb += p.info["memory_info"].rss / (1024 * 1024)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        return {
            "running": self._context is not None,
            "engine": "playwright-firefox",
            "sandbox_mode": "default_enabled",
            "sandbox_disabled": False,
            "profile_dir": str(self._profile_dir),
            "tab_count": len(self._live_pages()),
            "active_tab_index": self._active_index,
            "uptime_sec": round(time.time() - self._started_at, 1) if self._context else 0.0,
            "rss_mb": round(rss_mb, 1),
            "process_count": proc_count,
        }

    def _live_pages(self) -> list[Page]:
        if self._context is None:
            return []
        active = self._pages[self._active_index] if self._active_index < len(self._pages) else None
        self._pages = [p for p in self._context.pages if not p.is_closed()]
        if active in self._pages:
            self._active_index = self._pages.index(active)
        else:
            self._active_index = max(0, min(self._active_index, len(self._pages) - 1))
        return self._pages

    async def _route_guard(self, route: Route) -> None:
        url = route.request.url
        try:
            if url.startswith(("http://", "https://", "file://", "about:")):
                await asyncio.to_thread(validate_browser_url, url)
        except Exception:
            await route.abort("blockedbyclient")
            return
        await route.continue_()

    async def ensure_started(self) -> dict[str, Any]:
        # The desktop shutdown path takes the desktop lock before closing the browser.
        if not self.desktop.is_running():
            await self.desktop.start()
        async with self._lock:
            if not self.desktop.is_running():
                raise RuntimeError("Desktop stopped while starting the browser.")
            if self._context is not None:
                return {"ok": True, "already_running": True, **self.status_snapshot()}
            if self._pw is not None:
                await self._close_unlocked()

            self.desktop._check_resource_guard()
            self._profile_dir.mkdir(parents=True, exist_ok=True)

            # Prepare minimal safe env for Playwright Firefox
            os.environ["PLAYWRIGHT_BROWSERS_PATH"] = str(BROWSERS_DIR)
            env = self.desktop.desktop_env()
            env["PLAYWRIGHT_BROWSERS_PATH"] = str(BROWSERS_DIR)

            self._pw = await async_playwright().start()
            # IMPORTANT: Never disable security sandbox! Firefox runs with its full default content sandbox.
            try:
                context = await self._pw.firefox.launch_persistent_context(
                    user_data_dir=str(self._profile_dir),
                    headless=False,
                    env=env,
                    viewport={"width": max(800, self.desktop._width - 40), "height": max(540, self.desktop._height - 60)},
                    locale="zh-CN",
                    accept_downloads=True,
                    downloads_path=str(HOME_DIR / "Downloads"),
                )
                self._context = context
                context.on("close", lambda *_: self._on_context_closed(context))
                await context.route("**/*", self._route_guard)
                context.on("page", self._attach_page)
                for existing in context.pages:
                    self._attach_page(existing)
                if not self._live_pages():
                    await context.new_page()
                    self._live_pages()
            except BaseException:
                await self._close_unlocked()
                raise
            self._active_index = 0
            self._started_at = time.time()
            self.desktop.audit.record_audit("browser", "browser_start", True, {"engine": "firefox", "sandbox": "default"})
            return {"ok": True, "started": True, **self.status_snapshot()}

    def _on_context_closed(self, context: BrowserContext) -> None:
        if self._context is context:
            self._context = None
            self._dialog_next.clear()
            self._dialogs.clear()
            self._pages = []
            self._active_index = 0
            self._started_at = 0.0

    async def _close_unlocked(self) -> None:
        if self._context is not None:
            self._save_session()
            try:
                await self._context.close()
            except Exception:
                pass
            self._context = None
        self._dialog_next.clear()
        self._dialogs.clear()
        if self._pw is not None:
            try:
                await self._pw.stop()
            except Exception:
                pass
            self._pw = None
        self._pages = []
        self._active_index = 0
        self._started_at = 0.0

    async def close(self) -> dict[str, Any]:
        async with self._lock:
            was_running = self._context is not None
            await self._close_unlocked()
            if was_running:
                self.desktop.audit.record_audit("browser", "browser_close", True, {"profile_preserved": True})
            return {"ok": True, "running": False, "was_running": was_running, "profile_preserved": True}

    def _attach_page(self, page: Page) -> None:
        def forget(*_):
            self._dialogs.pop(id(page), None)
            self._dialog_next.pop(id(page), None)

        page.on("close", forget)
        page.on("dialog", lambda dialog: self._handle_dialog(page, dialog))
        page.on("framenavigated", lambda frame: self._save_session() if frame == page.main_frame else None)

    async def _handle_dialog(self, page: Page, dialog: Any) -> None:
        policy = self._dialog_next.pop(id(page), (0, "dismiss", ""))
        action = policy[1] if policy[0] >= time.monotonic() else "dismiss"
        self._dialogs[id(page)] = {"type": dialog.type, "message": redact_text(dialog.message, max_chars=500),
                                   "handled": action, "timestamp": time.time()}
        try:
            if action == "accept":
                await dialog.accept(policy[2] if dialog.type == "prompt" else None)
            else:
                await dialog.dismiss()
        except Exception:
            self._dialogs.get(id(page), {})["handled"] = "failed"

    @staticmethod
    def _session_url(url: str) -> bool:
        # Navigation callbacks must not synchronously resolve every open tab.
        # Revalidate network policy at restore time and on routed requests.
        if not isinstance(url, str) or len(url) > 4096 or not url.startswith(("https://", "http://")):
            return False
        try:
            parts = urlsplit(url)
            return bool(parts.hostname and parts.username is None and redact_text(url) == url)
        except ValueError:
            return False

    def _save_session(self, *, explicit: bool = False) -> dict[str, Any]:
        if self._preserve_session and not explicit:
            return {"saved": False, "reason": "restore_pending"}
        pages = self._live_pages()
        urls = []
        active = None
        for i, page in enumerate(pages[:32]):
            if self._session_url(page.url):
                if i == self._active_index:
                    active = len(urls)
                urls.append(page.url)
        if not urls and not explicit:
            return {"saved_tabs": 0, "saved": False}
        tmp = self._session_file.with_name(".browser-session-" + uuid.uuid4().hex)
        try:
            self._session_file.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump({"urls": urls, "active": active, "saved_at": time.time()}, handle, ensure_ascii=False)
            os.replace(tmp, self._session_file)
        except OSError:
            with suppress(OSError):
                tmp.unlink(missing_ok=True)
            return {"saved_tabs": 0, "saved": False}
        self._preserve_session = False
        return {"saved_tabs": len(urls), "saved": True}

    def _read_session(self) -> dict[str, Any]:
        try:
            with self._session_file.open("rb") as handle:
                raw = handle.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                return {"error": "session_too_large"}
            data = json.loads(raw)
            urls = data.get("urls") if isinstance(data, dict) else None
            if not isinstance(urls, list) or len(urls) > 32 or not all(isinstance(u, str) for u in urls):
                return {"error": "invalid_session"}
            return data
        except FileNotFoundError:
            return {}
        except (OSError, ValueError, RecursionError):
            return {"error": "invalid_session"}

    async def _restore_session(self, timeout_ms: int) -> dict[str, Any]:
        data = self._read_session()
        urls = data.get("urls", [])
        if not urls:
            if "error" in data:
                return {"ok": False, "error": data["error"], "restored": 0}
            return {"ok": True, "restored": 0, "tab_count": len(self._live_pages())}
        # Do not let navigation events or shutdown erase a partially restored checkpoint.
        self._preserve_session = True
        restored = existing = 0
        failures = []
        active = None
        timed_out = False
        try:
            async with asyncio.timeout(timeout_ms / 1000):
                await self.ensure_started()
                for index, url in enumerate(urls):
                    new_page = None
                    try:
                        if not self._session_url(url):
                            raise ValueError("Invalid session URL")
                        safe = await asyncio.to_thread(validate_browser_url, url)
                        page = next((p for p in self._live_pages() if p.url == safe), None)
                        if page is None:
                            self.desktop._check_resource_guard()
                            new_page = page = await self._context.new_page()
                            response = await page.goto(safe, wait_until="domcontentloaded", timeout=timeout_ms)
                            if response and response.status >= 400:
                                raise RuntimeError("Navigation failed")
                            new_page = None
                            restored += 1
                        else:
                            existing += 1
                        if index == data.get("active"):
                            active = page
                    except Exception as exc:
                        failures.append({"index": index, "error": type(exc).__name__})
                    finally:
                        if new_page is not None:
                            with suppress(Exception):
                                await asyncio.wait_for(new_page.close(), timeout=1)
                if active is not None and active in self._live_pages():
                    await active.bring_to_front()
                    self._active_index = self._pages.index(active)
        except TimeoutError:
            timed_out = True
        ok = not timed_out and not failures
        if ok:
            self._preserve_session = False
            self._save_session()
        return {
            "ok": ok, "restored": restored, "existing": existing, "failures": failures,
            "remaining": len(urls) - restored - existing, "tab_count": len(self._live_pages()),
            **({} if ok else {"error": "restore_timeout" if timed_out else "restore_incomplete"}),
        }

    @staticmethod
    def _transfer_dir(name: str) -> Path:
        root = HOME_DIR.resolve()
        path = root / name
        path.mkdir(exist_ok=True, mode=0o700)
        if path.is_symlink() or path.resolve().parent != root:
            raise PermissionError("Unsafe transfer directory")
        return path

    async def _get_active_page(self) -> Page:
        if not self.is_running():
            if self.desktop.get_control_state()["mode"] == "human":
                raise RuntimeError("No active managed browser during human takeover.")
            await self.ensure_started()
        async with self._lock:
            pages = self._live_pages()
            if pages:
                return pages[self._active_index]
            if self._context is None or self.desktop.get_control_state()["mode"] == "human":
                raise RuntimeError("No active managed browser tab.")
            page = await self._context.new_page()
            self._live_pages()
            return page

    async def action(
        self,
        *,
        action: str,
        url: str | None = None,
        selector: str | None = None,
        text: str | None = None,
        key: str | None = None,
        value: str | None = None,
        tab_index: int | None = None,
        timeout_ms: int = 15000,
        max_chars: int = 8000,
        screenshot_format: str = "jpeg",
        quality: int = 72,
        client_id: str = "",
    ) -> tuple[dict[str, Any], bytes | None, str | None]:
        """Execute structured browser action (DOM/ARIA first, screenshot optional)."""
        act = (action or "").strip().lower()
        timeout_ms = max(1000, min(int(timeout_ms), 45000))
        max_chars = max(500, min(int(max_chars), 24000))

        # Read-only actions don't require input lock
        if act not in READ_ONLY_ACTIONS:
            self.desktop.check_ai_input_allowed(client_id)
        self.desktop._touch()

        if act == "status":
            return {"ok": True, **self.status_snapshot()}, None, None

        if act == "close":
            return await self.close(), None, None

        if act == "open" and not url:
            return await self.ensure_started(), None, None

        if act == "session_status":
            data = self._read_session()
            if "error" in data:
                return {"ok": False, "error": data["error"], "saved_tabs": 0}, None, None
            return {"ok": True, "saved_tabs": len(data.get("urls", [])), "saved_at": data.get("saved_at"),
                    "restore_pending": self._preserve_session}, None, None
        if act == "downloads":
            root = self._transfer_dir("Downloads")
            files = [{"name": p.name, "bytes": p.stat().st_size} for p in sorted(root.iterdir())
                     if p.is_file() and not p.is_symlink()]
            return {"ok": True, "files": files[:100]}, None, None
        if act == "restore_session":
            return await self._restore_session(timeout_ms), None, None

        page = await self._get_active_page()

        if act == "save_session":
            saved = self._save_session(explicit=True)
            return {"ok": saved["saved"], **saved}, None, None

        if act == "dialog_arm":
            if value not in {"accept", "dismiss"}:
                raise ValueError("value must be accept or dismiss")
            self._dialog_next[id(page)] = (time.monotonic() + 60, value, text or "")
            return {"ok": True, "expires_in_sec": 60, "action": value}, None, None
        if act == "dialog_status":
            return {"ok": True, "last_dialog": self._dialogs.get(id(page)),
                    "armed": self._dialog_next.get(id(page), (0, "", ""))[0] > time.monotonic(),
                    "untrusted_external_content": True, "notice": UNTRUSTED_CONTENT_NOTICE}, None, None

        if act == "frames":
            return {"ok": True, "frames": [{"index": i, "name": redact_text(f.name, max_chars=120),
                    "url": redact_text(f.url, max_chars=500)} for i, f in enumerate(page.frames[:50])],
                    "untrusted_external_content": True, "notice": UNTRUSTED_CONTENT_NOTICE}, None, None

        if act.startswith("frame_"):
            if not url:
                raise ValueError("url must contain the iframe CSS selector for frame actions")
            frame = page.frame_locator(url)
            loc = frame.locator(selector or "body").first
            op = act.removeprefix("frame_")
            if op == "text":
                result = redact_text(await loc.inner_text(timeout=timeout_ms), max_chars=max_chars)
            elif op == "snapshot":
                result = redact_text(await loc.aria_snapshot(timeout=timeout_ms), max_chars=max_chars)
            elif op == "click" and selector:
                await loc.click(timeout=timeout_ms)
                result = "clicked"
            elif op == "fill" and selector:
                await loc.fill(text or value or "", timeout=timeout_ms)
                result = "filled"
            elif op == "press" and selector and key:
                await loc.press(key, timeout=timeout_ms)
                result = "pressed"
            else:
                raise ValueError("Unsupported frame action or missing selector/key")
            return {"ok": True, "action": act, "result": result,
                    "untrusted_external_content": True, "notice": UNTRUSTED_CONTENT_NOTICE}, None, None

        if act in {"hover", "double_click", "check", "uncheck"}:
            if not selector:
                raise ValueError("selector required")
            loc = page.locator(selector).first
            method = {"hover": loc.hover, "double_click": loc.dblclick, "check": loc.check, "uncheck": loc.uncheck}[act]
            await method(timeout=timeout_ms)
            return {"ok": True, "action": act}, None, None

        if act == "upload":
            if not selector or not value:
                raise ValueError("selector and value (filename in Uploads) required")
            root = self._transfer_dir("Uploads")
            name = Path(value)
            if name.name != value or value.startswith("."):
                raise ValueError("Only a filename in the Uploads directory is allowed")
            candidate = root / name
            if candidate.is_symlink() or not candidate.is_file() or candidate.resolve().parent != root:
                raise ValueError("Upload file missing or unsafe")
            from security import validate_user_path
            await page.locator(selector).first.set_input_files(str(validate_user_path(str(candidate))), timeout=timeout_ms)
            return {"ok": True, "filename": name.name, "bytes": candidate.stat().st_size}, None, None

        if act == "download":
            if not selector:
                raise ValueError("selector required for download")
            root = self._transfer_dir("Downloads")
            async with page.expect_download(timeout=timeout_ms) as info:
                await page.locator(selector).first.click(timeout=timeout_ms)
            download = await info.value
            name = Path(download.suggested_filename.replace("\\\\", "/")).name.strip(".")[:160] or "download"
            dest = root / (uuid.uuid4().hex[:12] + "-" + name)
            try:
                await download.save_as(str(dest))
                size = dest.stat().st_size
                if size > 128 * 1024 * 1024:
                    dest.unlink()
                    raise ValueError("Download exceeds 128 MiB limit")
            finally:
                await download.delete()
            return {"ok": True, "filename": dest.name, "path": str(dest), "bytes": size}, None, None

        if act in {"open", "goto", "navigate"}:
            safe_url = await asyncio.to_thread(validate_browser_url, url or "")
            resp = await page.goto(safe_url, wait_until="domcontentloaded", timeout=timeout_ms)
            title = redact_text(await page.title(), max_chars=200)
            aria = await self._safe_aria(page, max_chars=min(max_chars, 5000))
            return {
                "ok": True,
                "action": act,
                "status": resp.status if resp else None,
                "url": page.url,
                "title": title,
                "aria_snapshot": aria,
                "untrusted_external_content": True,
                "notice": UNTRUSTED_CONTENT_NOTICE,
            }, None, None

        if act == "snapshot":
            title = redact_text(await page.title(), max_chars=200)
            aria = await self._safe_aria(page, max_chars=max_chars)
            elements = await self._interactive_elements(page, limit=40)
            return {
                "ok": True,
                "url": page.url,
                "title": title,
                "aria_snapshot": aria,
                "interactive_elements": elements,
                "untrusted_external_content": True,
                "notice": UNTRUSTED_CONTENT_NOTICE,
            }, None, None

        if act in {"text", "content"}:
            target = page.locator(selector).first if selector else page.locator("body")
            raw_txt = await target.inner_text(timeout=timeout_ms)
            return {
                "ok": True,
                "url": page.url,
                "title": redact_text(await page.title(), max_chars=200),
                "selector": selector or "body",
                "text": redact_text(raw_txt, max_chars=max_chars),
                "untrusted_external_content": True,
                "notice": UNTRUSTED_CONTENT_NOTICE,
            }, None, None

        if act == "query":
            if not selector:
                raise ValueError("selector is required for query")
            loc = page.locator(selector)
            cnt = await loc.count()
            items = []
            for i in range(min(cnt, 30)):
                el = loc.nth(i)
                try:
                    txt = redact_text((await el.inner_text(timeout=2000)).strip(), max_chars=240)
                except Exception:
                    txt = ""
                try:
                    box = await el.bounding_box(timeout=1500)
                except Exception:
                    box = None
                try:
                    tag = await el.evaluate("e => e.tagName.toLowerCase()")
                    href = await el.evaluate("e => e.getAttribute('href') || ''")
                except Exception:
                    tag, href = "", ""
                items.append({"index": i, "tag": tag, "text": txt, "href": href[:300], "box": box})
            return {
                "ok": True,
                "selector": selector,
                "total_matches": cnt,
                "items": items,
                "untrusted_external_content": True,
                "notice": UNTRUSTED_CONTENT_NOTICE,
            }, None, None

        if act == "click":
            if selector:
                await page.locator(selector).first.click(timeout=timeout_ms)
            elif text:
                await page.get_by_text(text, exact=False).first.click(timeout=timeout_ms)
            else:
                raise ValueError("Provide selector or text for browser click.")
            await asyncio.sleep(0.2)
            return {"ok": True, "action": "click", "url": page.url, "title": redact_text(await page.title(), max_chars=200)}, None, None

        if act in {"fill", "type"}:
            if not selector:
                raise ValueError("selector is required for fill/type")
            val = text if text is not None else (value or "")
            loc = page.locator(selector).first
            if act == "fill":
                await loc.fill(val, timeout=timeout_ms)
            else:
                await loc.click(timeout=timeout_ms)
                await loc.press_sequentially(val, delay=15, timeout=timeout_ms)
            return {"ok": True, "action": act, "selector": selector, "length": len(val)}, None, None

        if act == "press":
            if not key:
                raise ValueError("key is required for press")
            if selector:
                await page.locator(selector).first.press(key, timeout=timeout_ms)
            else:
                await page.keyboard.press(key)
            return {"ok": True, "action": "press", "key": key}, None, None

        if act == "select":
            if not selector or value is None:
                raise ValueError("selector and value are required for select")
            selected = await page.locator(selector).first.select_option(value, timeout=timeout_ms)
            return {"ok": True, "action": "select", "selected": selected}, None, None

        if act == "scroll":
            dy = 500
            if value and value.lstrip("-").isdigit():
                dy = int(value)
            await page.mouse.wheel(0, dy)
            return {"ok": True, "action": "scroll", "delta_y": dy}, None, None

        if act == "wait":
            if selector:
                await page.locator(selector).first.wait_for(state="visible", timeout=timeout_ms)
            elif text:
                await page.get_by_text(text, exact=False).first.wait_for(state="visible", timeout=timeout_ms)
            else:
                state = value if value in {"load", "domcontentloaded", "networkidle"} else "load"
                await page.wait_for_load_state(state, timeout=timeout_ms)
            return {"ok": True, "action": "wait", "url": page.url, "title": redact_text(await page.title(), max_chars=200)}, None, None

        if act == "tabs":
            tabs = []
            for idx, p in enumerate(self._live_pages()):
                tabs.append(
                    {
                        "index": idx,
                        "active": idx == self._active_index,
                        "url": p.url,
                        "title": redact_text(await p.title(), max_chars=160),
                    }
                )
            return {"ok": True, "tabs": tabs}, None, None

        if act == "new_tab":
            assert self._context is not None
            safe_url = await asyncio.to_thread(validate_browser_url, url) if url else None
            new_p = await self._context.new_page()
            self._active_index = self._live_pages().index(new_p)
            if safe_url:
                await new_p.goto(safe_url, wait_until="domcontentloaded", timeout=timeout_ms)
            return {"ok": True, "active_tab_index": self._active_index, "url": new_p.url}, None, None

        if act == "switch_tab":
            pages = self._live_pages()
            if tab_index is None or not (0 <= tab_index < len(pages)):
                raise ValueError(f"Invalid tab_index; available 0..{max(0, len(pages)-1)}")
            await pages[tab_index].bring_to_front()
            self._active_index = tab_index
            self._save_session()
            return {"ok": True, "active_tab_index": tab_index, "url": pages[tab_index].url}, None, None

        if act == "close_tab":
            pages = self._live_pages()
            idx = self._active_index if tab_index is None else tab_index
            if not (0 <= idx < len(pages)):
                raise ValueError("Invalid tab_index")
            await pages[idx].close()
            self._live_pages()
            if not self._preserve_session:
                self._save_session(explicit=True)
            return {"ok": True, "remaining_tabs": len(self._pages), "active_tab_index": self._active_index}, None, None

        if act == "back":
            await page.go_back(timeout=timeout_ms)
            return {"ok": True, "url": page.url}, None, None

        if act == "forward":
            await page.go_forward(timeout=timeout_ms)
            return {"ok": True, "url": page.url}, None, None

        if act == "reload":
            await page.reload(wait_until="domcontentloaded", timeout=timeout_ms)
            return {"ok": True, "url": page.url}, None, None

        if act == "screenshot":
            raw_png = (
                await page.locator(selector).first.screenshot(type="png", timeout=timeout_ms)
                if selector
                else await page.screenshot(type="png", full_page=False, timeout=timeout_ms)
            )
            img = Image.open(BytesIO(raw_png)).convert("RGB")
            fmt_low = (screenshot_format or "jpeg").lower()
            pil_fmt = "WEBP" if fmt_low == "webp" else ("PNG" if fmt_low == "png" else "JPEG")
            mime = "image/webp" if pil_fmt == "WEBP" else ("image/png" if pil_fmt == "PNG" else "image/jpeg")
            buf = BytesIO()
            if pil_fmt == "PNG":
                img.save(buf, format="PNG", optimize=True)
            else:
                img.save(buf, format=pil_fmt, quality=max(25, min(int(quality), 95)))
            img_bytes = buf.getvalue()
            return {
                "ok": True,
                "url": page.url,
                "title": redact_text(await page.title(), max_chars=200),
                "size": {"width": img.width, "height": img.height},
                "format": pil_fmt.lower(),
                "bytes": len(img_bytes),
                "untrusted_external_content": True,
                "notice": UNTRUSTED_CONTENT_NOTICE,
            }, img_bytes, mime

        raise ValueError(
            f"Unsupported browser action: {action!r}. Supported: open, goto, snapshot, text, content, query, "
            "click, fill, type, press, select, scroll, wait, tabs, new_tab, switch_tab, close_tab, "
            "back, forward, reload, screenshot, status, close, frames, frame_text, frame_snapshot, frame_click, frame_fill, frame_press, hover, double_click, check, uncheck, upload, download, downloads, dialog_arm, dialog_status, save_session, session_status, restore_session."
        )

    async def _safe_aria(self, page: Page, max_chars: int = 6000) -> str:
        try:
            snap = await page.locator("body").aria_snapshot(timeout=6000)
            return redact_text(snap, max_chars=max_chars)
        except Exception as err:
            return f"[aria_snapshot unavailable: {err}]"

    async def _interactive_elements(self, page: Page, limit: int = 40) -> list[dict[str, Any]]:
        try:
            items = await page.evaluate(
                """(limit) => {
                  const sel = 'a[href], button, input, textarea, select, [role="button"], [role="link"], [role="textbox"]';
                  const nodes = Array.from(document.querySelectorAll(sel));
                  const out = [];
                  for (const el of nodes) {
                    if (out.length >= limit) break;
                    const r = el.getBoundingClientRect();
                    if (r.width <= 0 || r.height <= 0) continue;
                    const text = (el.innerText || (el.type === 'password' ? '' : el.value) || el.getAttribute('aria-label') || el.getAttribute('placeholder') || '').trim().slice(0, 80);
                    out.push({
                      tag: el.tagName.toLowerCase(),
                      id: el.id || '',
                      type: el.getAttribute('type') || '',
                      role: el.getAttribute('role') || '',
                      text,
                      href: (el.getAttribute('href') || '').slice(0, 160),
                      box: { x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.width), h: Math.round(r.height) }
                    });
                  }
                  return out;
                }""",
                limit,
            )
            return items
        except Exception:
            return []
