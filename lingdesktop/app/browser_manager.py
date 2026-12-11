"""Structured Playwright Firefox browser manager (default sandbox preserved, persistent profile)."""
from __future__ import annotations

import asyncio
import os
import time
from io import BytesIO
from pathlib import Path
from typing import Any

import psutil
from PIL import Image
from playwright.async_api import BrowserContext, Page, Playwright, Route, async_playwright

from config import BROWSERS_DIR, HOME_DIR
from security import UNTRUSTED_CONTENT_NOTICE, redact_text, validate_browser_url

READ_ONLY_ACTIONS = {"status", "tabs", "snapshot", "content", "text", "query", "screenshot"}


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
        self._pages = [p for p in self._context.pages if not p.is_closed()]
        if self._pages and self._active_index >= len(self._pages):
            self._active_index = len(self._pages) - 1
        return self._pages

    async def _route_guard(self, route: Route) -> None:
        url = route.request.url
        try:
            if url.startswith(("http://", "https://", "file://", "about:")):
                validate_browser_url(url)
        except Exception:
            await route.abort("blockedbyclient")
            return
        await route.continue_()

    async def ensure_started(self) -> dict[str, Any]:
        async with self._lock:
            if not self.desktop.is_running():
                await self.desktop.start()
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
            self._pages = []
            self._active_index = 0
            self._started_at = 0.0

    async def _close_unlocked(self) -> None:
        if self._context is not None:
            try:
                await self._context.close()
            except Exception:
                pass
            self._context = None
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

        page = await self._get_active_page()

        if act in {"open", "goto", "navigate"}:
            safe_url = validate_browser_url(url or "")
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
            new_p = await self._context.new_page()
            pages = self._live_pages()
            self._active_index = len(pages) - 1
            if url:
                safe_url = validate_browser_url(url)
                await new_p.goto(safe_url, wait_until="domcontentloaded", timeout=timeout_ms)
            return {"ok": True, "active_tab_index": self._active_index, "url": new_p.url}, None, None

        if act == "switch_tab":
            pages = self._live_pages()
            if tab_index is None or not (0 <= tab_index < len(pages)):
                raise ValueError(f"Invalid tab_index; available 0..{max(0, len(pages)-1)}")
            self._active_index = tab_index
            await pages[tab_index].bring_to_front()
            return {"ok": True, "active_tab_index": tab_index, "url": pages[tab_index].url}, None, None

        if act == "close_tab":
            pages = self._live_pages()
            idx = self._active_index if tab_index is None else tab_index
            if not (0 <= idx < len(pages)):
                raise ValueError("Invalid tab_index")
            await pages[idx].close()
            self._live_pages()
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
            "back, forward, reload, screenshot, status, close."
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
                    const text = (el.innerText || el.value || el.getAttribute('aria-label') || el.getAttribute('placeholder') || '').trim().slice(0, 80);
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
