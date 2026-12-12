"""Exercise the real session and input methods with an isolated backend."""

import asyncio
import importlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

D = Path(__file__).resolve().parents[1] / "lingdesktop"


@pytest.fixture
def modules():
    # No installed GUI or Playwright runtime required.
    with (
        patch.dict(
            sys.modules, {"mss": MagicMock(), "playwright.async_api": MagicMock()}
        ),
        patch.object(sys, "path", [str(D), *sys.path]),
    ):
        for name in (
            "audit",
            "config",
            "security",
            "desktop_manager",
            "browser_manager",
            "wallpaper",
        ):
            sys.modules.pop(name, None)
        yield (
            importlib.import_module("browser_manager"),
            importlib.import_module("desktop_manager"),
        )


class Page:
    def __init__(self, address="about:blank"):
        self.url = address
        self.closed = False
        self.bring_to_front = AsyncMock()

    def is_closed(self):
        return self.closed

    async def close(self):
        self.closed = True

    async def goto(self, url, **kwargs):
        self.url = url
        if url.endswith("slow"):
            await asyncio.sleep(5)
        return SimpleNamespace(status=503 if url.endswith("bad") else 200)


@pytest.fixture
def browser(tmp_path, modules):
    bm, _ = modules
    bm.validate_browser_url = lambda address: address
    m = bm.BrowserManager(MagicMock())
    m._session_file = tmp_path / "session.json"
    m.ensure_started = AsyncMock()
    pages = []

    async def create():
        pages.append(Page())
        return pages[-1]

    m._context = SimpleNamespace(pages=pages, new_page=create)
    return m


@pytest.fixture
def desktop(modules):
    _, dm = modules
    m = dm.DesktopManager.__new__(dm.DesktopManager)
    m._control = dm.ControlState()
    m._human_offer_until = 0
    m._ai_input_active = False
    m.audit = MagicMock()
    m._width, m._height = 1280, 720
    m.desktop_env = MagicMock(return_value={})
    m.is_running = MagicMock(return_value=True)
    return m


@pytest.mark.asyncio
async def test_partial_restore_retry(browser):
    urls = ["https://example.org/first", "https://example.org/bad"]
    browser._session_file.write_text(json.dumps({"urls": urls, "active": 0}))
    result, *_ = await browser.action(action="restore_session")
    assert not result["ok"] and result["restored"] == result["remaining"] == 1
    assert browser._context.pages[1].closed
    assert not browser._save_session()["saved"]
    assert json.loads(browser._session_file.read_text())["urls"] == urls
    result, *_ = await browser.action(action="restore_session")
    assert result["existing"] == 1 and result["restored"] == 0
    assert browser._save_session(explicit=True)["saved_tabs"] == 1
    assert browser._session_file.stat().st_mode & 0o777 == 0o600


@pytest.mark.asyncio
async def test_restore_active_across_tab_close(browser):
    browser._session_file.write_text(
        json.dumps(
            {
                "urls": [
                    "https://example.org/a",
                    "https://example.org/b",
                    "https://example.org/c",
                ],
                "active": 1,
            }
        )
    )
    result, *_ = await browser.action(action="restore_session")
    assert result["ok"] and result["restored"] == 3 and browser._active_index == 1
    target = browser._context.pages[1]
    target.bring_to_front.assert_awaited_once()
    await browser.action(action="close_tab", tab_index=0)
    assert await browser._get_active_page() is target
    assert browser._read_session()["active"] == 0


@pytest.mark.asyncio
async def test_restore_deadline(browser):
    browser._session_file.write_text(json.dumps({"urls": ["https://example.org/slow"]}))
    result = await asyncio.wait_for(browser._restore_session(40), timeout=1)
    assert not result["ok"] and result["error"] == "restore_timeout"
    assert browser._context.pages[0].closed and not browser._save_session()["saved"]


@pytest.mark.asyncio
async def test_session_validation(browser):
    browser._session_file.write_text('{"urls": "bad"}')
    assert (await browser.action(action="restore_session"))[0][
        "error"
    ] == "invalid_session"
    browser.ensure_started.assert_not_awaited()
    browser._context.pages.extend(
        [
            Page("https://example.org/"),
            Page("https://example.org/?token=hidden-token"),
            Page("file:///local"),
        ]
    )
    assert browser._save_session()["saved_tabs"] == 1
    assert "hidden-token" not in browser._session_file.read_text()


@pytest.mark.asyncio
async def test_input_errors(desktop):
    desktop._run_cmd = AsyncMock(return_value=SimpleNamespace(returncode=1))
    with pytest.raises(RuntimeError, match="xdotool") as exc:
        await desktop.type_text(text="private-input")
    assert "private-input" not in str(exc.value)
    desktop._control.mode = "view_only"
    with pytest.raises(PermissionError, match="VIEW_ONLY"):
        await desktop.press_key(key="A")


@pytest.mark.asyncio
async def test_resolution_not_committed_on_failure(desktop):
    desktop._run_cmd = AsyncMock(
        return_value=SimpleNamespace(returncode=1, stderr="failed")
    )
    with pytest.raises(RuntimeError, match="xrandr"):
        await desktop._set_resolution_unlocked(1600, 900)
    assert (desktop._width, desktop._height) == (1280, 720)
    desktop.audit.set_state.assert_not_called()


@pytest.mark.asyncio
async def test_restart_preserves_vnc(desktop):
    desktop._vnc_enabled = True

    async def stop(**kwargs):
        desktop._vnc_enabled = False
        return {"ok": True}

    desktop.stop = stop
    desktop.start = AsyncMock()
    await desktop.restart()
    assert desktop.start.await_args.kwargs["enable_vnc"]


@pytest.mark.asyncio
async def test_software_launch_failure(desktop, modules, tmp_path):
    _, dm = modules
    dm.LOG_DIR = tmp_path
    desktop.app_registry = MagicMock(
        return_value={
            "tool": SimpleNamespace(
                command=(sys.executable,), name="App", wm_class_hint="custom"
            )
        }
    )
    desktop._launched_apps = {}
    desktop._check_resource_guard = MagicMock()
    desktop.list_windows = AsyncMock(
        side_effect=[[], [{"window_id": "01", "wm_class": "other", "pid": 999}]]
    )
    with patch.object(
        dm.subprocess, "Popen", return_value=SimpleNamespace(pid=11, poll=lambda: 7)
    ):
        result = await desktop.launch_app(app_id="tool", wait_window_sec=1)
    assert not result["ok"] and result["exit_code"] == 7 and not desktop._launched_apps


@pytest.mark.asyncio
async def test_clipboard_cleanup_after_failed_input(desktop):
    desktop.clipboard_get = AsyncMock(return_value={"text": ""})
    desktop.clipboard_set = AsyncMock()
    desktop.get_active_window_id = AsyncMock(return_value="")
    desktop._run_cmd = AsyncMock(return_value=SimpleNamespace(returncode=1))
    with pytest.raises(RuntimeError, match="xdotool"):
        await desktop.type_text(text="测试")
    assert [call.args[0] for call in desktop.clipboard_set.await_args_list] == [
        "测试",
        "",
    ]
