"""Conservative in-process LingDesktop extension. No generated code or raw input."""

import asyncio
import re
import secrets
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from ld2_fusion import capture, configured, verify, readback
from ld2_vision import FrameCache


@dataclass(frozen=True)
class Step:
    op: str
    selector_id: str
    name: str
    value: str = ""
    marker: str = ""
    icon: bytes = b""
    visual: bool = False
    read_label: bool = False


@dataclass(frozen=True)
class Recipe:
    url: str
    steps: tuple
    clients: tuple


def compile_plan(goal, policy, cid):
    # Only complete, reviewed workflows can authorize input. No prefix matching.
    if not isinstance(goal, str) or not 1 <= len(goal) <= 180 or not cid:
        raise ValueError("invalid_goal")
    recipe = policy.get(goal.strip())
    if not recipe or cid not in recipe.clients:
        raise PermissionError("approval_required")
    url = urlsplit(recipe.url)
    if (
        url.scheme != "https"
        or not url.hostname
        or url.username is not None
        or url.query
        or url.fragment
    ):
        raise ValueError("untrusted_url")
    if not 1 <= len(recipe.steps) <= 8:
        raise ValueError("step_budget")
    for s in recipe.steps:
        if s.read_label and (not s.visual or s.op != "click" or s.icon):
            raise ValueError("readback requires visual button")
        if s.op not in ("click", "fill", "space") or not re.fullmatch(
            "[A-Za-z][A-Za-z0-9_-]{0,47}", s.selector_id
        ):
            raise ValueError("operation")
        if not (0 < len(s.name) <= 60 or (s.icon and s.op == "click")):
            raise ValueError("target")
        if s.op == "fill" and not re.fullmatch(r"[\w .-]{1,64}", s.value):
            raise ValueError("literal")
        if s.op == "click" and not re.fullmatch(
            "[A-Za-z][A-Za-z0-9_-]{0,47}", s.marker
        ):
            raise ValueError("postcondition")
        if s.op == "space" and s.value not in ("on", "off"):
            raise ValueError("checkbox")
    return recipe


class Halt(Exception):
    pass


class Engine:
    def __init__(self, desktop, browser, audit, policy):
        self.d, self.b, self.audit, self.policy = desktop, browser, audit, dict(policy)
        self.state = "idle"
        self.busy = False
        self.owner = self.token = ""
        self.index = 0
        self.inference = configured()
        self.plan = self.page = None
        self.until = 0
        self.reason = ""
        self.pages = ()
        self.expiry = None
        self.executing = False
        self.invalidated = False

    def invalidate(self, *_):
        self.invalidated = True

    def expire(self):
        if self.state == "paused":
            self.finish("handoff", "deadline")

    def clear(self):
        if self.page is not None:
            self.page.remove_listener("framenavigated", self.invalidate)
        self.plan = self.page = None
        self.pages = ()
        if self.expiry:
            self.expiry.cancel()
            self.expiry = None

    def record(self, event, ok):
        written = self.audit.record_audit(
            self.owner,
            "desktop_local:" + event,
            ok,
            {"index": self.index, "state": self.state, "reason": self.reason},
        )

        if event == "dispatch" and written is not True:
            raise Halt("audit_unavailable")

    def report(self):
        return dict(
            ok=self.state not in ("handoff", "stopped"),
            state=self.state,
            verified_steps=self.index,
            reason=self.reason,
            task_id=self.token,
            needs_takeover=self.state == "handoff",
            in_flight=self.busy,
        )

    def current(self):
        pages = self.b._live_pages() if self.b.is_running() else []
        if not pages:
            raise Halt("no_active_page")
        return pages[self.b._active_index]

    def guard(self):
        if self.state != "running":
            raise Halt("interrupted")
        if self.until <= time.monotonic():
            raise Halt("deadline")
        c = self.d.get_control_state()
        if self.invalidated:
            raise Halt("page_changed")
        if self.d._active_batch_cancel.is_set():
            raise Halt("input_interrupted")
        if (
            c["mode"] != "ai"
            or c["active_batch_running"]
            or c["owner_client_id"] not in (None, self.owner)
        ):
            raise Halt("control_changed")
        self.d._check_resource_guard()
        if tuple(self.b._live_pages()) != self.pages:
            raise Halt("tabs_changed")
        if (
            self.current() is not self.page
            or self.page.url != self.plan.url
            or self.page.is_closed()
        ):
            raise Halt("page_changed")

    async def locate(self, name):
        # Observation only. Never turn page text, AT-SPI or a pixel point into permission.
        if not re.fullmatch(r"[\w .-]{1,60}", name) or not name.strip():
            raise ValueError("invalid_target")
        self.d._check_resource_guard()
        if self.b.is_running() and self.b._live_pages():
            p = self.current()
            hits = []
            for role in ("button", "textbox", "checkbox", "link"):
                loc = p.get_by_role(role, name=name, exact=True)
                count = await loc.count()
                if count > 1:
                    raise Halt("ambiguous")
                if count and await loc.is_visible():
                    hits.append(loc)
            if len(hits) > 1:
                raise Halt("ambiguous")
            if hits:
                box = await hits[0].bounding_box(timeout=700)
                if box:
                    return dict(
                        ok=True,
                        source="DOM",
                        bounds=box,
                        untrusted_external_content=True,
                    )
        res = await self.d.find_elements(
            query=name, include_windows=False, max_results=40
        )
        nodes = res.get("controls", [])
        if len(nodes) == 1 and nodes[0].get("name") == name and nodes[0].get("bounds"):
            return dict(
                ok=True,
                source="AT-SPI",
                bounds={
                    k: int(nodes[0]["bounds"][k]) for k in ("x", "y", "width", "height")
                },
                untrusted_external_content=True,
            )
        if (
            not nodes
            and self.b.is_running()
            and self.b._live_pages()
            and self.inference
        ):
            page = self.current()
            _, evidence = await verify(page, self.inference, name)
            if self.current() is page and self.d.get_control_state()["mode"] == "ai":
                return evidence
        raise Halt("no_unique_target")

    async def perform(self, s):
        page = self.page
        role = {"click": "button", "fill": "textbox", "space": "checkbox"}[s.op]
        loc = page.locator("#" + s.selector_id)
        if await loc.count() != 1:
            raise Halt("ambiguous_or_missing")
        if s.name:
            loc = loc.and_(page.get_by_role(role, name=s.name, exact=True))
        if (
            await loc.count() != 1
            or not await loc.is_visible()
            or not await loc.is_enabled()
        ):
            raise Halt("not_actionable")
        elem = await loc.element_handle(timeout=500)
        safe = await elem.evaluate(
            """(e,op)=>!e.form && !e.closest('a,form,[contenteditable]') &&
          (op==='click' ? e.tagName==='BUTTON' && e.type==='button' :
          e.tagName==='INPUT' && e.type===(op==='space'?'checkbox':'text'))""",
            s.op,
        )
        if not safe:
            raise Halt("unsafe_element")
        if s.icon:
            w, h = await page.evaluate("()=>[innerWidth,innerHeight]")
            if w > 1280 or h > 800:
                raise Halt("viewport_limit")
            cache = FrameCache()
            for _ in range(2):
                raw = await page.screenshot(type="png", scale="css", timeout=850)
                pos, changed = cache.match(raw, s.icon)
                if pos is None or (_ and changed):
                    raise Halt("visual_mismatch")
            box = await elem.bounding_box()
            if not box or not (
                box["x"] <= pos[0] < box["x"] + box["width"]
                and box["y"] <= pos[1] < box["y"] + box["height"]
            ):
                raise Halt("visual_mismatch")
        if s.visual:
            if s.op != "click" or not s.name:
                raise Halt("unsupported_visual_action")
            self.guard()
            try:
                if s.read_label:
                    before, evidence = await readback(
                        page, self.inference, s.name, elem, self.guard
                    )
                else:
                    before, evidence = await verify(
                        page, self.inference, s.name, elem, bool(s.icon), self.guard
                    )
            except Exception:
                raise Halt("insufficient_visual_evidence") from None
            self.record("corroborated", True)
        if s.op == "click":
            marker = page.locator("#" + s.marker)
            if await marker.is_visible():
                raise Halt("postcondition_already_true")
        if s.op == "space" and await elem.is_checked() == (s.value == "on"):
            raise Halt("postcondition_already_true")
        if s.visual:
            if (
                (await capture(page))[0] != before
                or await loc.count() != 1
                or not await elem.evaluate(
                    '(e,id)=>e.isConnected && e.id===id && !e.form && e.type==="button" && !e.disabled && !e.closest("a,form,[contenteditable]")',
                    s.selector_id,
                )
            ):
                raise Halt("precondition_changed")
        self.guard()
        with self.d.ai_input_operation(self.owner, required=True):
            self.guard()
            self.d._touch()
            self.record("dispatch", True)
            if s.op == "click":
                await elem.click(timeout=750)
            elif s.op == "fill":
                await elem.fill(s.value, timeout=750)
            else:
                await elem.press("Space", timeout=750)
        if s.op == "click":
            await marker.wait_for(state="visible", timeout=900)
            if s.visual:
                after = (await capture(page))[0]
                if (
                    after == before
                    or after != (await capture(page))[0]
                    or not await marker.is_visible()
                ):
                    raise Halt("postcondition_unverified")
        elif s.op == "fill":
            if await elem.input_value(timeout=500) != s.value:
                raise Halt("verification_failed")
        elif await elem.is_checked() != (s.value == "on"):
            raise Halt("verification_failed")
        if self.invalidated or self.current() is not page or page.url != self.plan.url:
            raise Halt("page_changed")

    def finish(self, state, why):
        self.state, self.reason = state, why
        self.clear()
        self.record(state, state == "done")

    async def call(self, cid, action, goal="", task_id=""):
        if not cid:
            raise PermissionError("unauthorized")
        if action == "stop":
            if self.state in ("running", "paused", "pausing"):
                self.state = "stopped"
                self.reason = "emergency_stop"
                self.audit.record_audit(
                    cid, "desktop_local:stop", True, {"index": self.index}
                )
                if not self.executing:
                    self.clear()
            return dict(ok=True, state=self.state, in_flight=self.busy)
        if action == "run" and isinstance(goal, str):
            match = re.fullmatch(
                r"(?:定位|查找|找到|find |locate )([\w .-]{1,60})", goal, re.I
            )
            if match:
                action, goal = "locate", match[1].strip()
        if action == "locate":
            if self.busy or self.d.get_control_state()["mode"] != "ai":
                raise ValueError("busy")
            self.busy = True
            try:
                async with asyncio.timeout(23):
                    return await self.locate(goal)
            except Exception:
                return dict(ok=False, reason="no_safe_match", needs_takeover=True)
            finally:
                self.busy = False
        if action not in ("run", "prepare"):
            if cid != self.owner or not task_id or task_id != self.token:
                raise PermissionError("not_owner")
            if action == "status":
                return self.report()
            if action == "pause" and self.state == "running":
                self.state = "pausing"
                self.record("pause", True)
                return self.report()
            if action != "resume" or self.state != "paused":
                raise ValueError("state")
        if self.busy:
            raise ValueError("busy")
        if action in ("run", "prepare"):
            if self.state == "paused" and time.monotonic() < self.until:
                raise ValueError("paused")
            try:
                plan = compile_plan(goal, self.policy, cid)
            except (ValueError, PermissionError):
                self.audit.record_audit(
                    cid, "desktop_local:denied", False, "approval_required"
                )
                return dict(
                    ok=False,
                    state="handoff",
                    reason="approval_required",
                    needs_takeover=True,
                )
            if (
                self.d.get_control_state()["active_batch_running"]
                or self.d._ai_input_active
            ):
                raise ValueError("busy")
            self.clear()
            self.d._active_batch_cancel.clear()
            self.expiry = asyncio.get_running_loop().call_later(30, self.expire)
            self.owner, self.token = cid, secrets.token_hex(12)
            self.index = 0
            self.until = time.monotonic() + 30
            self.plan, self.page = plan, None
        self.busy = True
        self.executing = True
        self.state, self.reason = "running", ""
        try:
            if action in ("run", "prepare"):
                self.page = self.current()
                self.invalidated = False
                self.page.on("framenavigated", self.invalidate)
                self.pages = tuple(self.b._live_pages())
            self.guard()
            self.record(action, True)
            if action == "prepare":
                self.state = "paused"
                self.busy = False
                return self.report()
            async with asyncio.timeout(26):
                while self.index < len(self.plan.steps):
                    self.guard()
                    await self.perform(self.plan.steps[self.index])
                    self.index += 1
                    self.record("verified", True)
                    await asyncio.sleep(0.06)
                self.guard()
                self.finish("done", "")
        except asyncio.CancelledError:
            self.finish("stopped", "caller_cancelled")
            raise
        except Exception as exc:
            if self.state == "stopped":
                self.finish("stopped", "emergency_stop")
            elif (
                self.state == "pausing"
                and isinstance(exc, Halt)
                and str(exc) == "interrupted"
            ):
                self.state = "paused"
            else:
                self.finish(
                    "handoff",
                    str(exc)
                    if isinstance(exc, Halt)
                    else "guard_or_verification_failed",
                )
        finally:
            self.executing = False
            self.busy = False
        return self.report()
