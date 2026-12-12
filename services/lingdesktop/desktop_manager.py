"""Desktop lifecycle, Xvnc/Openbox/D-Bus/AT-SPI management, input, windows, screenshots, and locking."""
from __future__ import annotations

import asyncio
import json
import os
import re
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from contextlib import contextmanager
from typing import Any, Callable

import mss
from PIL import Image

from audit import DesktopAuditDiagnostics
from config import (
    APP_DIR,
    APP_REGISTRY,
    OPTIONAL_APP_CATALOG,
    AUDIO_INTERFACE_SPEC,
    CACHE_DIR,
    DEFAULT_HEIGHT,
    DEFAULT_IDLE_TIMEOUT_SEC,
    DEFAULT_LOCK_TTL_SEC,
    DEFAULT_WIDTH,
    DISPLAY_NUM,
    DISPLAY_STR,
    HOME_DIR,
    LOG_DIR,
    MAX_RES,
    MIN_RES,
    PRESET_RESOLUTIONS,
    RUNTIME_DIR,
)
from wallpaper import image_path, upload_chunk
from security import (
    UNTRUSTED_CONTENT_NOTICE,
    apply_desktop_child_sandbox,
    isolation_summary,
    redact_obj,
    redact_text,
    validate_user_path,
)


_KEY_ALIASES: dict[str, str] = {
    "enter": "Return",
    "return": "Return",
    "esc": "Escape",
    "escape": "Escape",
    "tab": "Tab",
    "space": "space",
    "backspace": "BackSpace",
    "bs": "BackSpace",
    "del": "Delete",
    "delete": "Delete",
    "up": "Up",
    "down": "Down",
    "left": "Left",
    "right": "Right",
    "home": "Home",
    "end": "End",
    "pageup": "Prior",
    "pgup": "Prior",
    "pagedown": "Next",
    "pgdn": "Next",
    "ctrl": "ctrl",
    "control": "ctrl",
    "alt": "alt",
    "shift": "shift",
    "super": "super",
    "meta": "super",
    "win": "super",
    "cmd": "super",
}


def normalize_key_combo(combo: str) -> str:
    parts = [p.strip() for p in combo.split("+") if p.strip()]
    if not parts:
        raise ValueError("Key combination cannot be empty.")
    out = []
    for p in parts:
        low = p.lower()
        if low in _KEY_ALIASES:
            out.append(_KEY_ALIASES[low])
        elif re.fullmatch(r"f(?:[1-9]|1[0-2])", low):
            out.append(low.upper())
        elif re.fullmatch(r"[A-Za-z0-9_]+", p):
            out.append(p)
        else:
            raise ValueError(f"Unsupported key token: {p!r}")
    return "+".join(out)


@dataclass
class ControlState:
    mode: str = "ai"  # "ai" | "human" | "view_only"
    owner_client_id: str = ""
    lock_expires_at: float = 0.0
    human_reason: str = ""
    updated_at: float = 0.0


class DesktopManager:
    def __init__(self, audit: DesktopAuditDiagnostics):
        self.audit = audit
        self._op_lock = asyncio.Lock()
        self._running = False
        self._started_at: float = 0.0
        self._last_activity: float = time.time()
        self._width = int(audit.get_state("width", DEFAULT_WIDTH) or DEFAULT_WIDTH)
        self._height = int(audit.get_state("height", DEFAULT_HEIGHT) or DEFAULT_HEIGHT)
        self._idle_timeout_sec = int(audit.get_state("idle_timeout_sec", DEFAULT_IDLE_TIMEOUT_SEC))
        self._procs: dict[str, subprocess.Popen[Any]] = {}
        self._launched_apps: dict[int, dict[str, Any]] = {}
        self._control = ControlState(mode="ai", updated_at=time.time())
        self._ai_input_active = False
        self._human_viewer_id: str | None = None
        self._human_release: Callable[[], None] | None = None
        self._human_offer_until = 0.0
        self._human_input_active = False
        self._human_disconnected = False
        self._active_batch_cancel = asyncio.Event()
        self._active_batch_running = False
        self._idle_task: asyncio.Task[Any] | None = None
        self._browser_manager: Any = None
        self._lxde_session_failed = False
        self._lxpanel_failed = False
        self._notify_retry_at = 0.0
        self._vnc_enabled: bool = False
        self._vnc_active_clients: int = 0

        for d in (HOME_DIR, HOME_DIR / "Desktop", HOME_DIR / "Documents", HOME_DIR / "Downloads", RUNTIME_DIR, CACHE_DIR, LOG_DIR):
            d.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(RUNTIME_DIR, 0o700)
        except OSError:
            pass

    def attach_browser_manager(self, browser_manager: Any) -> None:
        self._browser_manager = browser_manager

    @property
    def rfb_socket_path(self) -> Path:
        return RUNTIME_DIR / "rfb.sock"

    @property
    def dbus_socket_path(self) -> Path:
        return RUNTIME_DIR / "dbus-session.sock"

    @property
    def atspi_socket_path(self) -> Path:
        return RUNTIME_DIR / "at-spi-bus.sock"

    def desktop_env(self) -> dict[str, str]:
        """Minimal clean environment for GUI processes (never leaks OAuth/LingBili/Translate secrets)."""
        env = {
            "HOME": str(HOME_DIR),
            "USER": "lingdesktop",
            "LOGNAME": "lingdesktop",
            "SHELL": "/bin/bash",
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "DISPLAY": DISPLAY_STR,
            "XDG_RUNTIME_DIR": str(RUNTIME_DIR),
            "XDG_CONFIG_HOME": str(HOME_DIR / ".config"),
            "XDG_DATA_HOME": str(HOME_DIR / ".local" / "share"),
            "XDG_CACHE_HOME": str(CACHE_DIR),
            "XDG_CURRENT_DESKTOP": "LXDE",
            "XDG_MENU_PREFIX": "lxde-",
            "DESKTOP_SESSION": "LingDesktop",
            "DBUS_SESSION_BUS_ADDRESS": f"unix:path={self.dbus_socket_path}",
            "AT_SPI_BUS_ADDRESS": f"unix:path={self.atspi_socket_path}",
            "GTK_MODULES": "gail:atk-bridge",
            "NO_AT_BRIDGE": "0",
            "ACCESSIBILITY_ENABLED": "1",
            "QT_ACCESSIBILITY": "1",
        }
        return env

    def _touch(self) -> None:
        self._last_activity = time.time()

    def _tracked_pids(self) -> list[int]:
        pids = [p.pid for p in self._procs.values() if p.poll() is None]
        pids.extend(pid for pid in list(self._launched_apps.keys()) if self._pid_alive(pid))
        return pids

    @staticmethod
    def _pid_alive(pid: int) -> bool:
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False

    def is_running(self) -> bool:
        xvnc = self._procs.get("xvnc")
        if xvnc is None or xvnc.poll() is not None:
            self._running = False
            return False
        return self._running

    def _write_dbus_configs(self) -> tuple[Path, Path]:
        """Write private ANONYMOUS-auth D-Bus configs so PRoot SCM_CREDENTIALS UID mismatch never breaks D-Bus/AT-SPI."""
        session_cfg = RUNTIME_DIR / "dbus-session.conf"
        a11y_cfg = RUNTIME_DIR / "at-spi-bus.conf"
        session_cfg.write_text(
            f"""<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <auth>ANONYMOUS</auth>
  <auth>EXTERNAL</auth>
  <allow_anonymous/>
  <listen>unix:path={self.dbus_socket_path}</listen>
  <standard_session_servicedirs/>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
""",
            encoding="utf-8",
        )
        a11y_cfg.write_text(
            f"""<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>accessibility</type>
  <auth>ANONYMOUS</auth>
  <auth>EXTERNAL</auth>
  <allow_anonymous/>
  <listen>unix:path={self.atspi_socket_path}</listen>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
""",
            encoding="utf-8",
        )
        return session_cfg, a11y_cfg

    def _write_openbox_config(self) -> None:
        ob_dir = HOME_DIR / ".config" / "openbox"
        ob_dir.mkdir(parents=True, exist_ok=True)
        rc = ob_dir / "rc.xml"
        if not rc.exists() and Path("/etc/xdg/openbox/rc.xml").exists():
            rc.write_text(Path("/etc/xdg/openbox/rc.xml").read_text(encoding="utf-8", errors="ignore"), encoding="utf-8")

    def _ensure_desktop_shortcuts(self) -> None:
        directory = HOME_DIR / "Desktop"
        directory.mkdir(parents=True, exist_ok=True)
        entries = {
            "Files": ("/usr/bin/pcmanfm --profile=lingdesktop-wallpaper " + str(HOME_DIR), "system-file-manager"),
            "Text Editor": ("/usr/bin/mousepad", "accessories-text-editor"),
            "Terminal": ("/usr/bin/lxterminal", "utilities-terminal"),
            "Calculator": ("/usr/bin/xcalc", "accessories-calculator"),
        }
        for name, (command, icon) in entries.items():
            path = directory / ("Ling-" + name.replace(" ", "-") + ".desktop")
            content = chr(10).join(["[Desktop Entry]", "Type=Application", "Name=" + name,
                                    "Exec=" + command, "Icon=" + icon, "Terminal=false", ""])
            if path.is_symlink():
                continue
            if not path.exists() or path.read_text(encoding="utf-8", errors="replace") == content.replace(chr(10), chr(92) + "n"):
                path.write_text(content, encoding="utf-8")
                path.chmod(0o755)
        cfg = HOME_DIR / ".config" / "pcmanfm" / "lingdesktop-wallpaper" / "desktop-items-0.conf"
        cfg.parent.mkdir(parents=True, exist_ok=True)
        if not cfg.exists():
            cfg.write_text(chr(10).join(["[*]", "wallpaper_mode=color", "wallpaper_common=1",
                "desktop_bg=#211d30", "desktop_fg=#ffffff", "desktop_shadow=#000000",
                "desktop_font=Sans 12", "show_wm_menu=0", "show_documents=1", "show_trash=1", "show_mounts=0", ""]), encoding="utf-8")
        elif not self.audit.get_state("wallpaper_sha256", ""):
            original = cfg.read_text(encoding="utf-8")
            updated = original.replace("desktop_bg=#000000", "desktop_bg=#211d30")
            if updated != original:
                cfg.write_text(updated, encoding="utf-8")

    def _write_lxde_profile(self) -> None:
        profile = HOME_DIR / ".config" / "lxsession" / "LingDesktop"
        profile.mkdir(parents=True, exist_ok=True)
        cfg = profile / "desktop.conf"
        if not cfg.exists():
            cfg.write_text(chr(10).join(["[Session]", "window_manager=openbox", "", "[GTK]",
                "sNet/ThemeName=Adwaita-dark", "sNet/IconThemeName=Adwaita", "sGtk/FontName=Sans 10",
                "iGtk/ToolbarStyle=3", "iGtk/ButtonImages=1", "iGtk/MenuImages=1", ""]), encoding="utf-8")
        autostart = profile / "autostart"
        if not autostart.exists():
            autostart.write_text("# LingDesktop manages PCManFM, panel and notifications separately.\n", encoding="utf-8")
        panel_dir = HOME_DIR / ".config" / "lxpanel" / "LingDesktop" / "panels"
        panel_dir.mkdir(parents=True, exist_ok=True)
        panel = panel_dir / "panel"
        if not panel.exists():
            panel.write_text("""Global {
    edge=bottom
    align=left
    widthtype=percent
    width=100
    height=38
    setdocktype=1
    setpartialstrut=1
    transparent=0
    background=0
    usefontcolor=1
    fontcolor=#eeeeee
}
Plugin {
    type=menu
    Config {
        image=/usr/share/lxde/images/lxde-icon.png
        system {
        }
        separator {
        }
        item {
            name=Appearance
            image=preferences-desktop-theme
            action=/usr/bin/lxappearance
        }
        item {
            name=Display
            image=preferences-desktop-display
            action=/usr/bin/lxrandr
        }
    }
}
Plugin {
    type=launchbar
    Config {
        Button {
            id=pcmanfm.desktop
        }
        Button {
            id=lxterminal.desktop
        }
    }
}
Plugin {
    type=wincmd
    Config {
        Button1=iconify
        Button2=shade
    }
}
Plugin {
    type=pager
}
Plugin {
    type=taskbar
    expand=1
    Config {
        tooltips=1
        ShowIconified=1
        ShowMapped=1
        ShowAllDesks=0
        MaxTaskWidth=220
        spacing=2
    }
}
Plugin {
    type=tray
}
Plugin {
    type=dclock
    Config {
        ClockFmt=%R
        TooltipFmt=%A %x
    }
}
""", encoding="utf-8")

    def _spawn_desktop_component(self, name: str, argv: list[str]) -> subprocess.Popen:
        with open(LOG_DIR / (name + ".log"), "ab") as log:
            proc = subprocess.Popen(argv, env=self.desktop_env(), cwd=str(HOME_DIR),
                stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
                preexec_fn=apply_desktop_child_sandbox)
        self._procs[name] = proc
        return proc

    async def _window_manager_ready(self) -> bool:
        result = await self._run_cmd(["/usr/bin/wmctrl", "-m"], timeout=3.0)
        return result.returncode == 0 and "Name: Openbox" in result.stdout

    async def _start_window_manager(self) -> None:
        if await self._window_manager_ready():
            return
        if Path("/usr/bin/lxsession").is_file() and not self._lxde_session_failed:
            self._write_lxde_profile()
            session = self._spawn_desktop_component("lxsession",
                ["/usr/bin/lxsession", "-s", "LingDesktop", "-e", "LXDE", "--noautostart"])
            for _ in range(20):
                await asyncio.sleep(0.2)
                if session.poll() is not None:
                    break
                if await self._window_manager_ready():
                    return
            self._lxde_session_failed = True
            if session.poll() is None:
                self._terminate_pg(session.pid, timeout=1.0)
            self.audit.record_audit("system", "lxsession_fallback", False, "LXSession WM startup did not become ready")
        if not await self._window_manager_ready():
            self._spawn_desktop_component("openbox", ["/usr/bin/openbox"])

    async def _start_native_desktop(self) -> None:
        self._ensure_desktop_shortcuts()
        manager = self._procs.get("wallpaper")
        if manager is None or manager.poll() is not None:
            try:
                sha256 = self.audit.get_state("wallpaper_sha256", "")
                if sha256:
                    await self._apply_wallpaper_unlocked(sha256, self.audit.get_state("wallpaper_mode", "fit"))
                else:
                    await self._apply_wallpaper_unlocked("", "color")
            except Exception as exc:
                self.audit.record_audit("desktop", "native_desktop_start", False, str(exc))
        lxpanel = self._procs.get("lxpanel")
        if Path("/usr/bin/lxpanel").is_file() and not self._lxpanel_failed:
            if lxpanel is None or lxpanel.poll() is not None:
                self._write_lxde_profile()
                lxpanel = self._spawn_desktop_component("lxpanel", ["/usr/bin/lxpanel", "--profile", "LingDesktop"])
                await asyncio.sleep(1.0)
                if lxpanel.poll() is not None:
                    self._lxpanel_failed = True
                    self.audit.record_audit("system", "lxpanel_fallback", False, "LXPanel exited")
        if lxpanel is not None and lxpanel.poll() is None:
            panel = self._procs.get("native_panel")
            if panel is not None and panel.poll() is None:
                self._terminate_pg(panel.pid, timeout=1.0)
        else:
            await self._start_fallback_panel()
        notify = self._procs.get("dunst")
        if Path("/usr/bin/dunst").is_file() and (notify is None or notify.poll() is not None) and time.monotonic() >= self._notify_retry_at:
            self._notify_retry_at = time.monotonic() + 60.0
            self._spawn_desktop_component("dunst", ["/usr/bin/dunst"])

    async def _start_fallback_panel(self) -> None:
        panel = self._procs.get("native_panel")
        if panel is None or panel.poll() is not None:
            with open(LOG_DIR / "native-panel.log", "ab") as log:
                proc = subprocess.Popen([sys.executable, str(APP_DIR / "native_panel.py")],
                    env={**self.desktop_env(), "GTK_THEME": "Adwaita:dark"}, cwd=str(HOME_DIR), stdout=log,
                    stderr=subprocess.STDOUT, start_new_session=True, preexec_fn=apply_desktop_child_sandbox)
            self._procs["native_panel"] = proc
            self.audit.record_audit("desktop", "native_panel_start", True, {"pid": proc.pid})

    async def start_background_tasks(self) -> None:
        if self._idle_task is None or self._idle_task.done():
            self._idle_task = asyncio.create_task(self._idle_monitor_loop())

    async def shutdown(self) -> None:
        if self._idle_task and not self._idle_task.done():
            self._idle_task.cancel()
        if self.is_running():
            await self.stop(force=True, reason="service_shutdown")

    async def _idle_monitor_loop(self) -> None:
        while True:
            try:
                await asyncio.sleep(15)
                if not self.is_running():
                    continue
                # Auto-recover core desktop daemons if Openbox or AT-SPI crashed unexpectedly
                await self._check_and_recover_core_daemons()
                # Check idle auto-shutdown
                if self._idle_timeout_sec > 0 and self._vnc_active_clients == 0 and not self._active_batch_running:
                    idle_for = time.time() - self._last_activity
                    if idle_for >= self._idle_timeout_sec:
                        unsaved = await self.check_unsaved_work()
                        if unsaved["has_unsaved"]:
                            self.audit.record_audit(
                                "system",
                                "idle_shutdown_deferred",
                                True,
                                {"idle_sec": round(idle_for, 1), "unsaved_windows": unsaved["unsaved_windows"]},
                            )
                            self._last_activity = time.time() - max(0, self._idle_timeout_sec - 120)
                        else:
                            self.audit.record_audit("system", "idle_auto_shutdown", True, {"idle_sec": round(idle_for, 1)})
                            await self.stop(force=True, reason="idle_timeout")
            except asyncio.CancelledError:
                break
            except Exception as err:
                self.audit.record_audit("system", "idle_monitor_error", False, str(err))

    async def _check_and_recover_core_daemons(self) -> None:
        if not self.is_running():
            return
        session = self._procs.get("lxsession")
        if session is not None and session.poll() is not None:
            self._lxde_session_failed = True
        if not await self._window_manager_ready():
            if session is not None and session.poll() is None:
                self._terminate_pg(session.pid, timeout=1.0)
                self._lxde_session_failed = True
            await self._start_window_manager()
        await self._start_native_desktop()

    def _check_resource_guard(self) -> None:
        res = self.audit.collect_resources(self._tracked_pids())
        if res["over_threshold"]:
            raise RuntimeError(f"Resource protection threshold reached: {', '.join(res['protection_warnings'])}")

    # ---------------- Control & Locking ----------------

    def get_control_state(self) -> dict[str, Any]:
        self._expire_human_offer()
        now = time.time()
        if not self._ai_input_active and self._control.lock_expires_at <= now:
            self._control.owner_client_id = ""
            self._control.lock_expires_at = 0.0
        return {
            "mode": self._control.mode,
            "owner_client_id": self._control.owner_client_id or None,
            "lock_remaining_sec": round(max(0.0, self._control.lock_expires_at - now), 1)
            if self._control.owner_client_id
            else 0.0,
            "human_takeover_active": self._control.mode == "human",
            "human_viewer_connected": self._human_viewer_id is not None and not self._human_disconnected,
            "human_reason": self._control.human_reason,
            "vnc_enabled": self._vnc_enabled,
            "vnc_active_clients": self._vnc_active_clients,
            "active_batch_running": self._active_batch_running,
        }

    def check_ai_input_allowed(self, client_id: str) -> None:
        """Enforce human takeover pause and exclusive AI session lock to prevent ChatGPT/Gemini conflict."""
        self._expire_human_offer()
        now = time.time()
        if self._control.mode == "view_only":
            raise PermissionError("VIEW_ONLY: Resume AI control before sending input.")
        if self._control.mode == "human":
            raise PermissionError(
                "HUMAN_TAKEOVER_ACTIVE: A human operator currently controls the desktop via noVNC. "
                "AI keyboard/mouse input is paused until the human hands back control."
            )
        if self._control.owner_client_id and (self._ai_input_active or self._control.lock_expires_at > now):
            if self._control.owner_client_id != client_id:
                rem = round(self._control.lock_expires_at - now, 1)
                raise PermissionError(
                    f"EXCLUSIVE_LOCK_HELD: Another AI client ({self._control.owner_client_id[:12]}...) "
                    f"holds exclusive desktop input control for {rem}s. Wait or hand over control via desktop_control."
                )
        # Auto-acquire/refresh short exclusive lease for active AI client
        self._control.owner_client_id = client_id
        self._control.lock_expires_at = now + DEFAULT_LOCK_TTL_SEC
        self._control.updated_at = now

    @contextmanager
    def ai_input_operation(self, client_id: str, *, required: bool):
        if not required:
            yield
            return
        if self._ai_input_active:
            raise PermissionError("AI_INPUT_BUSY: A desktop input operation is still in progress.")
        self.check_ai_input_allowed(client_id)
        self._ai_input_active = True
        try:
            yield
        finally:
            self._ai_input_active = False

    def _expire_human_offer(self) -> None:
        if self._human_offer_until and time.monotonic() >= self._human_offer_until:
            self._clear_human_control()
            self._control.mode = "ai"

    def _clear_human_control(self) -> None:
        if self._human_release is not None:
            self._human_release()
        self._human_viewer_id = None
        self._human_release = None
        self._human_offer_until = 0.0
        self._human_disconnected = False
        self._control.human_reason = ""

    def is_human_controller(self, viewer_id: str) -> bool:
        return self._human_viewer_id == viewer_id and not self._human_disconnected

    def claim_human_control(self, viewer_id: str, release: Callable[[], None]) -> None:
        if self._human_viewer_id == viewer_id and not self._human_disconnected:
            return
        if self._human_viewer_id is not None:
            raise PermissionError("另一窗口正在控制桌面。")
        self.set_control_mode("human", actor="human", reason="novnc_takeover")
        self._human_viewer_id = viewer_id
        self._human_release = release
        self._human_offer_until = 0.0

    def release_human_control(self, viewer_id: str, *, disconnected: bool = False) -> None:
        if self._human_viewer_id != viewer_id:
            return
        if self._human_input_active and disconnected:
            self._human_disconnected = True
            return
        self.set_control_mode("ai", actor="human", reason="novnc_disconnected" if disconnected else "novnc_handoff")

    @contextmanager
    def human_input_operation(self, viewer_id: str):
        if not self.is_human_controller(viewer_id) or self._human_input_active:
            raise PermissionError("仅当前控制窗口可发送安全输入，一次处理一条请求。")
        self._human_input_active = True
        try:
            yield
        finally:
            self._human_input_active = False
            if self._human_disconnected:
                self.release_human_control(viewer_id, disconnected=True)

    def set_control_mode(
        self,
        mode: str,
        *,
        actor: str,
        client_id: str = "",
        lock_ttl_sec: int = DEFAULT_LOCK_TTL_SEC,
        reason: str = "",
        force: bool = False,
    ) -> dict[str, Any]:
        if mode not in {"ai", "human", "view_only"}:
            raise ValueError("mode must be one of: ai, human, view_only")
        self._expire_human_offer()
        now = time.time()
        if self._human_input_active and mode != "human":
            raise PermissionError("安全输入正在完成，请稍后交还控制权。")
        if self._control.mode == "human" and mode != "human" and actor != "human" and not force:
            raise PermissionError("Cannot take control back from human without force=true or human handoff.")
        if self._ai_input_active and (mode != "ai" or self._control.owner_client_id != client_id):
            if mode == "human":
                self._active_batch_cancel.set()
            raise PermissionError("AI_INPUT_BUSY: 正在完成当前 AI 操作，请稍后重试。")
        if mode == "human":
            if self._human_viewer_id is not None:
                return self.get_control_state()
            self._control.mode = "human"
            self._control.human_reason = reason or "manual_takeover"
            self._control.updated_at = now
            self._control.owner_client_id = ""
            self._control.lock_expires_at = 0.0
            # A legacy MCP takeover can wait briefly for a viewer to connect.
            self._human_offer_until = time.monotonic() + 30
        elif mode == "view_only":
            self._clear_human_control()
            self._control.mode = "view_only"
            self._control.human_reason = reason or "read_only_observe"
            self._control.updated_at = now
        else:
            if client_id and self._control.owner_client_id != client_id and self._control.lock_expires_at > now and not force:
                raise PermissionError("EXCLUSIVE_LOCK_HELD: Another AI client holds desktop input control.")
            self._clear_human_control()
            self._control.mode = "ai"
            self._control.human_reason = ""
            if client_id:
                self._control.owner_client_id = client_id
                self._control.lock_expires_at = now + max(15, min(lock_ttl_sec, 900))
            self._control.updated_at = now
        self._touch()
        self.audit.record_audit(actor, f"control_mode:{mode}", True, {"reason": reason, "force": force})
        return self.get_control_state()

    def release_ai_lock(self, client_id: str, force: bool = False) -> dict[str, Any]:
        if not self._ai_input_active and (force or self._control.owner_client_id == client_id):
            self._control.owner_client_id = ""
            self._control.lock_expires_at = 0.0
            self._control.updated_at = time.time()
        return self.get_control_state()

    def cancel_active_batch(self) -> dict[str, Any]:
        was_running = self._active_batch_running
        self._active_batch_cancel.set()
        return {"ok": True, "was_running": was_running, "cancel_signaled": True}

    def set_idle_timeout(self, seconds: int) -> dict[str, Any]:
        if seconds < 0 or seconds > 86400:
            raise ValueError("idle_timeout_sec must be between 0 (disabled) and 86400.")
        self._idle_timeout_sec = int(seconds)
        self.audit.set_state("idle_timeout_sec", self._idle_timeout_sec)
        self._touch()
        return {"idle_timeout_sec": self._idle_timeout_sec, "auto_shutdown_enabled": self._idle_timeout_sec > 0}

    def set_vnc_enabled(self, enabled: bool) -> dict[str, Any]:
        self._vnc_enabled = bool(enabled)
        self._touch()
        return {"vnc_enabled": self._vnc_enabled, "vnc_active_clients": self._vnc_active_clients}

    def on_vnc_client_change(self, delta: int) -> None:
        self._vnc_active_clients = max(0, self._vnc_active_clients + delta)
        self._touch()

    # ---------------- Lifecycle ----------------

    async def start(
        self,
        *,
        width: int | None = None,
        height: int | None = None,
        enable_vnc: bool = False,
        client_id: str = "",
    ) -> dict[str, Any]:
        async with self._op_lock:
            self._touch()
            if self.is_running():
                if width and height and (width != self._width or height != self._height):
                    await self._set_resolution_unlocked(width, height)
                if enable_vnc:
                    self._vnc_enabled = True
                return await self.status()

            self._check_resource_guard()
            if width and height:
                self._validate_resolution(width, height)
                self._width, self._height = width, height
                self.audit.set_state("width", self._width)
                self.audit.set_state("height", self._height)

            # Clean stale sockets
            for sock in (self.rfb_socket_path, self.dbus_socket_path, self.atspi_socket_path):
                try:
                    sock.unlink(missing_ok=True)
                except OSError:
                    pass
            x_sock = Path(f"/tmp/.X11-unix/X{DISPLAY_NUM}")
            x_lock = Path(f"/tmp/.X{DISPLAY_NUM}-lock")
            for p in (x_sock, x_lock):
                try:
                    p.unlink(missing_ok=True)
                except OSError:
                    pass

            session_cfg, a11y_cfg = self._write_dbus_configs()
            self._write_openbox_config()
            env = self.desktop_env()

            # 1. Start Xvnc bound ONLY to private 0600 Unix socket (-rfbport -1 => ZERO TCP listeners!)
            xvnc_log = open(LOG_DIR / "xvnc.log", "wb")
            self._procs["xvnc"] = subprocess.Popen(
                [
                    "/usr/bin/Xvnc",
                    DISPLAY_STR,
                    "-geometry",
                    f"{self._width}x{self._height}",
                    "-depth",
                    "24",
                    "-rfbport",
                    "-1",
                    "-rfbunixpath",
                    str(self.rfb_socket_path),
                    "-rfbunixmode",
                    "0600",
                    "-SecurityTypes",
                    "None",
                    "-AlwaysShared",
                    "-nolisten",
                    "tcp",
                    "-ac",
                ],
                env=env,
                stdout=xvnc_log,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )

            # Wait for X11 + RFB Unix socket ready
            for _ in range(40):
                if self._procs["xvnc"].poll() is not None:
                    raise RuntimeError("Xvnc exited unexpectedly during startup; check /opt/lingdesktop/log/xvnc.log")
                if self.rfb_socket_path.exists() and x_sock.exists():
                    break
                await asyncio.sleep(0.1)
            else:
                raise RuntimeError("Timed out waiting for Xvnc display to become ready.")

            # 2. Private D-Bus session bus (ANONYMOUS auth for PRoot)
            dbus_log = open(LOG_DIR / "dbus-session.log", "wb")
            self._procs["dbus"] = subprocess.Popen(
                ["/usr/bin/dbus-daemon", f"--config-file={session_cfg}", "--nofork"],
                env=env,
                stdout=dbus_log,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )

            # 3. Private AT-SPI accessibility bus + registryd
            a11y_log = open(LOG_DIR / "atspi-bus.log", "wb")
            self._procs["atspi_bus"] = subprocess.Popen(
                ["/usr/bin/dbus-daemon", f"--config-file={a11y_cfg}", "--nofork"],
                env=env,
                stdout=a11y_log,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )

            for _ in range(25):
                if self.atspi_socket_path.exists() and self.dbus_socket_path.exists():
                    break
                await asyncio.sleep(0.1)

            # Advertise AT_SPI_BUS on X11 root window
            subprocess.run(
                ["/usr/bin/xprop", "-root", "-f", "AT_SPI_BUS", "8s", "-set", "AT_SPI_BUS", env["AT_SPI_BUS_ADDRESS"]],
                env=env,
                capture_output=True,
                timeout=5,
            )

            if Path("/usr/libexec/at-spi2-registryd").exists():
                reg_log = open(LOG_DIR / "atspi-registryd.log", "wb")
                self._procs["atspi_reg"] = subprocess.Popen(
                    ["/usr/libexec/at-spi2-registryd"],
                    env=env,
                    stdout=reg_log,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )

            # LXSession owns the window manager; other GUI daemons remain supervised individually.
            self._lxde_session_failed = False
            self._lxpanel_failed = False
            await self._start_window_manager()

            # Set neutral dark-slate desktop background
            await asyncio.sleep(0.4)
            subprocess.run(["/usr/bin/xsetroot", "-solid", "#1e222a"], env=env, capture_output=True, timeout=5)

            self._running = True
            await self._start_native_desktop()
            self._started_at = time.time()
            self._vnc_enabled = bool(enable_vnc)
            if client_id and self._control.mode == "ai":
                self._control.owner_client_id = client_id
                self._control.lock_expires_at = time.time() + DEFAULT_LOCK_TTL_SEC
            self.audit.record_audit("desktop", "desktop_start", True, {"resolution": f"{self._width}x{self._height}", "vnc": enable_vnc})
            return await self.status()

    async def upload_wallpaper(self, *, client_id: str, sha256: str, total_bytes: int,
                               offset: int, data_b64: str, finalize: bool) -> dict[str, Any]:
        async with self._op_lock:
            return await asyncio.to_thread(upload_chunk, client_id, sha256, total_bytes, offset, data_b64, finalize)

    async def _apply_wallpaper_unlocked(self, sha256: str, mode: str) -> None:
        if mode not in {"fit", "crop", "stretch", "center", "tile"} and not (not sha256 and mode == "color"):
            raise ValueError("Unsupported wallpaper mode")
        path = image_path(sha256) if sha256 else None
        previous = self._procs.get("wallpaper")
        if previous is not None and previous.poll() is None:
            if path is None:
                return
            result = await self._run_cmd(["/usr/bin/pcmanfm", "--profile=lingdesktop-wallpaper",
                                          "--set-wallpaper=" + str(path), "--wallpaper-mode=" + mode])
            if result.returncode != 0:
                raise RuntimeError("Wallpaper update failed")
            return
        args = ["/usr/bin/pcmanfm", "--profile=lingdesktop-wallpaper", "--desktop"]
        if path is not None:
            args.extend(["--set-wallpaper=" + str(path), "--wallpaper-mode=" + mode])
        else:
            args.append("--wallpaper-mode=color")
        with open(LOG_DIR / "wallpaper.log", "ab") as log:
            proc = subprocess.Popen(
                args,
                env=self.desktop_env(), cwd=str(HOME_DIR), stdout=log,
                stderr=subprocess.STDOUT, start_new_session=True,
                preexec_fn=apply_desktop_child_sandbox,
            )
        self._procs["wallpaper"] = proc
        await asyncio.sleep(0.8)
        if proc.poll() is not None:
            raise RuntimeError("Wallpaper manager exited; check wallpaper.log")

    async def wallpaper_status(self) -> dict[str, Any]:
        sha256 = self.audit.get_state("wallpaper_sha256", "")
        proc = self._procs.get("wallpaper")
        return {"ok": True, "sha256": sha256 or None,
                "mode": self.audit.get_state("wallpaper_mode", "fit"),
                "running": bool(proc is not None and proc.poll() is None),
                "persistent": bool(sha256)}

    async def set_wallpaper(self, *, client_id: str, sha256: str, mode: str) -> dict[str, Any]:
        async with self._op_lock:
            self._require_running()
            if self.get_control_state()["mode"] != "ai":
                raise PermissionError("Desktop is not in AI control mode")
            self.check_ai_input_allowed(client_id)
            self._check_resource_guard()
            await self._apply_wallpaper_unlocked(sha256, mode)
            self.audit.set_state("wallpaper_sha256", sha256)
            self.audit.set_state("wallpaper_mode", mode)
            self._touch()
            return await self.wallpaper_status()

    async def set_wallpaper_from_viewer(self, *, viewer_id: str, data: bytes, sha256: str,
                                        total_bytes: int, offset: int, mode: str = "fit") -> dict[str, Any]:
        import base64
        if not self.is_human_controller(viewer_id) or not self._human_input_active:
            raise PermissionError("Human control required")
        if (not 0 < len(data) <= 192 * 1024 or not 0 < total_bytes <= 8 * 1024 * 1024
                or not 0 <= offset < total_bytes or offset + len(data) > total_bytes
                or mode not in {"fit", "crop", "stretch", "center", "tile"}):
            raise ValueError("Invalid wallpaper chunk or mode")
        async with self._op_lock:
            self._require_running()
            self._check_resource_guard()
            result = await asyncio.to_thread(upload_chunk, "viewer:" + viewer_id, sha256, total_bytes,
                offset, base64.b64encode(data).decode(), offset + len(data) == total_bytes)
            if not result.get("ok"):
                return result
            if result.get("complete"):
                await self._apply_wallpaper_unlocked(sha256, mode)
                self.audit.set_state("wallpaper_sha256", sha256)
                self.audit.set_state("wallpaper_mode", mode)
                result["wallpaper"] = await self.wallpaper_status()
            self._touch()
            return result

    async def check_unsaved_work(self) -> dict[str, Any]:
        """Inspect open windows and running batch tasks before shutdown."""
        unsaved_windows: list[dict[str, Any]] = []
        if self.is_running():
            wins = await self.list_windows()
            for w in wins:
                title = w.get("title", "")
                if title.startswith("*") or " *" in title or "* " in title or "unsaved" in title.lower():
                    unsaved_windows.append({"window_id": w["window_id"], "title": title})
        return {
            "has_unsaved": bool(unsaved_windows) or self._active_batch_running,
            "unsaved_windows": unsaved_windows,
            "active_batch_running": self._active_batch_running,
        }

    async def stop(self, *, force: bool = False, reason: str = "requested") -> dict[str, Any]:
        async with self._op_lock:
            if not self.is_running():
                return {"ok": True, "running": False, "already_stopped": True}

            if not force:
                unsaved = await self.check_unsaved_work()
                if unsaved["has_unsaved"]:
                    return {
                        "ok": False,
                        "running": True,
                        "blocked_reason": "UNSAVED_WORK_OR_ACTIVE_TASK",
                        "unsaved_windows": unsaved["unsaved_windows"],
                        "active_batch_running": unsaved["active_batch_running"],
                        "hint": "Save open documents first or call desktop_stop(force=true) to proceed.",
                    }

            if self._active_batch_running:
                self._active_batch_cancel.set()

            # Gracefully close browser first to flush persistent profile cleanly
            if self._browser_manager is not None:
                try:
                    await self._browser_manager.close()
                except Exception:
                    pass

            # Gracefully close launched GUI apps
            for pid in list(self._launched_apps.keys()):
                self._terminate_pg(pid, timeout=1.5)
            self._launched_apps.clear()

            # Stop core daemons in reverse order
            for name in ("dunst", "lxpanel", "native_panel", "wallpaper", "lxsession", "openbox", "atspi_reg", "atspi_bus", "dbus", "xvnc"):
                proc = self._procs.pop(name, None)
                if proc is not None and proc.poll() is None:
                    self._terminate_pg(proc.pid, timeout=2.0)

            for sock in (self.rfb_socket_path, self.dbus_socket_path, self.atspi_socket_path):
                try:
                    sock.unlink(missing_ok=True)
                except OSError:
                    pass

            self._running = False
            self._vnc_enabled = False
            self._control.owner_client_id = ""
            self._control.lock_expires_at = 0.0
            self.audit.record_audit("desktop", "desktop_stop", True, {"reason": reason, "force": force})
            return {"ok": True, "running": False, "reason": reason, "profile_preserved": True}

    async def restart(self, *, width: int | None = None, height: int | None = None, force: bool = False, client_id: str = "") -> dict[str, Any]:
        enable_vnc = self._vnc_enabled
        if self.is_running():
            stopped = await self.stop(force=force, reason="restart")
            if not stopped.get("ok"):
                return stopped
        return await self.start(width=width, height=height, enable_vnc=enable_vnc, client_id=client_id)

    @staticmethod
    def _terminate_pg(pid: int, timeout: float = 2.0) -> None:
        try:
            pgid = os.getpgid(pid)
            os.killpg(pgid, signal.SIGTERM)
        except OSError:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                return
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
                time.sleep(0.1)
            except OSError:
                return
        try:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        except OSError:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass

    async def status(self) -> dict[str, Any]:
        running = self.is_running()
        browser_st = self._browser_manager.status_snapshot() if self._browser_manager else {"running": False}
        now = time.time()
        idle_sec = round(max(0.0, now - self._last_activity), 1)
        remaining_idle = (
            round(max(0.0, self._idle_timeout_sec - idle_sec), 1)
            if (running and self._idle_timeout_sec > 0)
            else None
        )
        return {
            "ok": True,
            "running": running,
            "display": DISPLAY_STR,
            "desktop_components": {name: bool(self._procs.get(name) and self._procs[name].poll() is None) for name in ("lxsession", "openbox", "lxpanel", "native_panel", "wallpaper", "dunst")},
            "resolution": {"width": self._width, "height": self._height},
            "uptime_sec": round(now - self._started_at, 1) if running else 0.0,
            "idle": {
                "idle_sec": idle_sec,
                "idle_timeout_sec": self._idle_timeout_sec,
                "auto_shutdown_enabled": self._idle_timeout_sec > 0,
                "shutdown_in_sec": remaining_idle,
            },
            "control": self.get_control_state(),
            "browser": browser_st,
            "resources": self.audit.collect_resources(self._tracked_pids()),
            "persistence": {
                "home_dir": str(HOME_DIR),
                "browser_profile_dir": str(HOME_DIR / "browser-profile"),
            },
            "isolation": isolation_summary(),
            "audio_interface": AUDIO_INTERFACE_SPEC,
        }

    # ---------------- Resolution ----------------

    @staticmethod
    def _validate_resolution(width: int, height: int) -> None:
        if not (MIN_RES[0] <= width <= MAX_RES[0] and MIN_RES[1] <= height <= MAX_RES[1]):
            raise ValueError(f"Resolution must be within {MIN_RES[0]}x{MIN_RES[1]}..{MAX_RES[0]}x{MAX_RES[1]}")

    async def get_or_set_resolution(self, width: int | None = None, height: int | None = None) -> dict[str, Any]:
        if width is None and height is None:
            return {
                "ok": True,
                "running": self.is_running(),
                "width": self._width,
                "height": self._height,
                "presets": [f"{w}x{h}" for w, h in PRESET_RESOLUTIONS],
            }
        if width is None or height is None:
            raise ValueError("Provide both width and height to change resolution.")
        self._validate_resolution(width, height)
        async with self._op_lock:
            self._touch()
            return await self._set_resolution_unlocked(width, height)

    async def _set_resolution_unlocked(self, width: int, height: int) -> dict[str, Any]:
        self._validate_resolution(width, height)
        if not self.is_running():
            self._store_resolution(width, height)
            return {"ok": True, "running": False, "width": width, "height": height, "applied_on_next_start": True}

        env = self.desktop_env()
        mode_name = f"{width}x{height}"
        res = await self._run_cmd(["/usr/bin/xrandr", "-s", mode_name], env=env)
        if res.returncode != 0:
            # Dynamically add custom mode via cvt or simple modeline calculation
            custom_name = f"{mode_name}_60"
            h_total = int(width * 1.32)
            v_total = int(height * 1.04)
            pclk = round((h_total * v_total * 60) / 1_000_000.0, 2)
            await self._run_cmd(
                [
                    "/usr/bin/xrandr", "--newmode", custom_name, str(pclk),
                    str(width), str(width + 48), str(width + 160), str(h_total),
                    str(height), str(height + 3), str(height + 8), str(v_total),
                    "-hsync", "+vsync",
                ],
                env=env,
            )
            await self._run_cmd(["/usr/bin/xrandr", "--addmode", "VNC-0", custom_name], env=env)
            res2 = await self._run_cmd(["/usr/bin/xrandr", "--output", "VNC-0", "--mode", custom_name], env=env)
            if res2.returncode != 0:
                raise RuntimeError(f"xrandr failed to switch resolution to {mode_name}: {res2.stderr.strip()}")
        self._store_resolution(width, height)
        return {"ok": True, "running": True, "width": width, "height": height, "hot_switched": True}

    def _store_resolution(self, width: int, height: int) -> None:
        self._width, self._height = int(width), int(height)
        self.audit.set_state("width", self._width)
        self.audit.set_state("height", self._height)

    # ---------------- Helper Subprocess ----------------

    async def _run_cmd(self, argv: list[str], *, env: dict[str, str] | None = None, input_bytes: bytes | None = None, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
        def _exec():
            p = subprocess.run(
                argv,
                env=env or self.desktop_env(),
                input=input_bytes.decode("utf-8") if input_bytes is not None else None,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            return p

        return await asyncio.to_thread(_exec)

    async def _run_input(self, argv: list[str], *, env: dict[str, str] | None = None) -> None:
        # Input may include private text. Report only the program and status.
        try:
            result = await self._run_cmd(argv, env=env)
        except subprocess.TimeoutExpired:
            raise TimeoutError(f"{Path(argv[0]).name} timed out") from None
        if result.returncode:
            raise RuntimeError(f"{Path(argv[0]).name} exited with code {result.returncode}")

    def _require_running(self) -> None:
        if not self.is_running():
            raise RuntimeError("Desktop is not running. Call desktop_start first.")

    # ---------------- Windows & Cursor ----------------

    async def get_cursor_position(self) -> dict[str, int]:
        if not self.is_running():
            return {"x": 0, "y": 0}
        res = await self._run_cmd(["/usr/bin/xdotool", "getmouselocation", "--shell"])
        pos = {"x": 0, "y": 0}
        for line in res.stdout.splitlines():
            if line.startswith("X="):
                pos["x"] = int(line.split("=", 1)[1])
            elif line.startswith("Y="):
                pos["y"] = int(line.split("=", 1)[1])
        return pos

    async def get_active_window_id(self) -> str:
        res = await self._run_cmd(["/usr/bin/xdotool", "getactivewindow"])
        if res.returncode == 0 and res.stdout.strip().isdigit():
            return f"0x{int(res.stdout.strip()):08x}"
        return ""

    async def list_windows(self, *, touch: bool = True) -> list[dict[str, Any]]:
        self._require_running()
        if touch:
            self._touch()
        res = await self._run_cmd(["/usr/bin/wmctrl", "-lpGx"])
        active_id = await self.get_active_window_id()
        windows: list[dict[str, Any]] = []
        for raw in res.stdout.splitlines():
            parts = raw.split(None, 8)
            if len(parts) < 8:
                continue
            wid = parts[0].lower()
            desktop_idx = int(parts[1]) if parts[1].lstrip("-").isdigit() else 0
            pid = int(parts[2]) if parts[2].isdigit() else 0
            x, y, w, h = int(parts[3]), int(parts[4]), int(parts[5]), int(parts[6])
            wm_class = parts[7]
            if desktop_idx == -1 and ("native_panel" in wm_class.lower() or "pcmanfm" in wm_class.lower()):
                continue
            title_and_host = parts[8] if len(parts) > 8 else ""
            # wmctrl -lpGx format: <wid> <desk> <pid> <x> <y> <w> <h> <wm_class> <host> <title>
            th = title_and_host.split(None, 1)
            title = th[1] if len(th) > 1 else th[0] if th else ""
            if desktop_idx == -1 and title == "LingDesktop Panel":
                continue
            unsaved = title.startswith("*") or " *" in title or "* " in title or "unsaved" in title.lower()
            windows.append(
                {
                    "window_id": wid,
                    "desktop": desktop_idx,
                    "pid": pid,
                    "wm_class": wm_class,
                    "title": redact_text(title, max_chars=200),
                    "geometry": {"x": x, "y": y, "width": w, "height": h},
                    "active": (wid == active_id.lower()),
                    "unsaved_hint": unsaved,
                }
            )
        return windows

    async def resolve_window(self, window_id: str) -> dict[str, Any]:
        target = window_id.strip().lower()
        wins = await self.list_windows()
        for w in wins:
            if w["window_id"].lower() == target or target in w["title"].lower() or target in w["wm_class"].lower():
                return w
        raise LookupError(f"Window not found: {window_id}")

    async def resolve_coords(self, x: int, y: int, window_id: str | None = None) -> tuple[int, int, dict[str, Any] | None]:
        if window_id:
            win = await self.resolve_window(window_id)
            g = win["geometry"]
            ax = max(0, min(self._width - 1, g["x"] + int(x)))
            ay = max(0, min(self._height - 1, g["y"] + int(y)))
            return ax, ay, win
        ax = max(0, min(self._width - 1, int(x)))
        ay = max(0, min(self._height - 1, int(y)))
        return ax, ay, None

    # ---------------- Screenshots ----------------

    async def screenshot(
        self,
        *,
        region: dict[str, int] | None = None,
        window_id: str | None = None,
        fmt: str = "jpeg",
        quality: int = 72,
        max_width: int = 1280,
    ) -> tuple[dict[str, Any], bytes, str]:
        self._require_running()
        self._touch()
        fmt_low = (fmt or "jpeg").lower()
        if fmt_low not in {"jpeg", "jpg", "webp", "png"}:
            raise ValueError("format must be jpeg, webp, or png")
        pil_fmt = "JPEG" if fmt_low in {"jpeg", "jpg"} else fmt_low.upper()
        mime = "image/jpeg" if pil_fmt == "JPEG" else ("image/webp" if pil_fmt == "WEBP" else "image/png")
        quality = max(20, min(int(quality), 95))
        max_width = max(320, min(int(max_width), 2560))

        win_meta = None
        crop_box = None
        if window_id:
            win_meta = await self.resolve_window(window_id)
            g = win_meta["geometry"]
            crop_box = (
                max(0, g["x"]),
                max(0, g["y"]),
                min(self._width, g["x"] + g["width"]),
                min(self._height, g["y"] + g["height"]),
            )
        elif region:
            rx = max(0, int(region.get("x", 0)))
            ry = max(0, int(region.get("y", 0)))
            rw = max(1, int(region.get("width", self._width)))
            rh = max(1, int(region.get("height", self._height)))
            crop_box = (rx, ry, min(self._width, rx + rw), min(self._height, ry + rh))

        cursor = await self.get_cursor_position()
        active_win = await self.get_active_window_id()

        def _grab() -> tuple[bytes, tuple[int, int], tuple[int, int], float]:
            old_disp = os.environ.get("DISPLAY")
            os.environ["DISPLAY"] = DISPLAY_STR
            try:
                with mss.MSS() as sct:
                    mon = sct.monitors[1]
                    raw = sct.grab(mon)
                    img = Image.frombytes("RGB", raw.size, raw.rgb)
            finally:
                if old_disp is None:
                    os.environ.pop("DISPLAY", None)
                else:
                    os.environ["DISPLAY"] = old_disp

            orig_size = img.size
            if crop_box and crop_box[2] > crop_box[0] and crop_box[3] > crop_box[1]:
                img = img.crop(crop_box)
            cropped_size = img.size
            scale = 1.0
            if img.width > max_width:
                scale = max_width / float(img.width)
                img = img.resize((max_width, max(1, int(img.height * scale))), Image.Resampling.LANCZOS)
            buf = BytesIO()
            if pil_fmt == "PNG":
                img.save(buf, format="PNG", optimize=True)
            else:
                img.save(buf, format=pil_fmt, quality=quality)
            return buf.getvalue(), orig_size, cropped_size, scale

        data, orig_size, cropped_size, scale = await asyncio.to_thread(_grab)
        meta: dict[str, Any] = {
            "ok": True,
            "timestamp": round(time.time(), 3),
            "screen_resolution": {"width": orig_size[0], "height": orig_size[1]},
            "capture_origin": {"x": crop_box[0], "y": crop_box[1]} if crop_box else {"x": 0, "y": 0},
            "capture_size": {"width": cropped_size[0], "height": cropped_size[1]},
            "image_scale_factor": round(scale, 4),
            "format": pil_fmt.lower(),
            "quality": quality,
            "bytes": len(data),
            "cursor": cursor,
            "active_window_id": active_win or None,
            "window": win_meta,
            "untrusted_external_content": True,
            "notice": UNTRUSTED_CONTENT_NOTICE,
        }
        return meta, data, mime

    # ---------------- AT-SPI Inspect & Find ----------------

    async def inspect_controls(self, *, window_filter: str = "", max_depth: int = 6, max_nodes: int = 160) -> dict[str, Any]:
        self._require_running()
        self._touch()
        helper = APP_DIR / "atspi_helper.py"
        argv = [
            "/usr/bin/python3",
            str(helper),
            "inspect",
            "--max-depth",
            str(max(1, min(max_depth, 10))),
            "--max-nodes",
            str(max(10, min(max_nodes, 400))),
        ]
        if window_filter:
            argv.extend(["--window", window_filter])
        res = await self._run_cmd(argv, timeout=15.0)
        if not res.stdout.strip():
            return {"ok": False, "error": f"AT-SPI inspect failed: {res.stderr.strip()}"}
        parsed = json.loads(res.stdout)
        parsed = redact_obj(parsed, max_str=300)
        parsed["untrusted_external_content"] = True
        parsed["notice"] = UNTRUSTED_CONTENT_NOTICE
        return parsed

    async def find_elements(
        self,
        *,
        query: str = "",
        role: str = "",
        include_windows: bool = True,
        include_controls: bool = True,
        wait_timeout_sec: float = 0.0,
        max_results: int = 40,
    ) -> dict[str, Any]:
        self._require_running()
        self._touch()
        deadline = time.monotonic() + max(0.0, min(wait_timeout_sec, 30.0))
        while True:
            matched_windows: list[dict[str, Any]] = []
            matched_controls: list[dict[str, Any]] = []
            q = (query or "").strip().lower()

            if include_windows:
                for w in await self.list_windows():
                    if not q or q in w["title"].lower() or q in w["wm_class"].lower():
                        matched_windows.append(w)

            if include_controls:
                helper = APP_DIR / "atspi_helper.py"
                argv = [
                    "/usr/bin/python3",
                    str(helper),
                    "find",
                    "--query",
                    query or "",
                    "--role",
                    role or "",
                    "--max-nodes",
                    str(max(1, min(max_results, 80))),
                ]
                res = await self._run_cmd(argv, timeout=12.0)
                if res.stdout.strip():
                    try:
                        data = json.loads(res.stdout)
                        if data.get("ok"):
                            matched_controls = redact_obj(data.get("controls", []), max_str=200)
                    except json.JSONDecodeError:
                        pass

            if matched_windows or matched_controls or time.monotonic() >= deadline:
                return {
                    "ok": True,
                    "query": query,
                    "role": role,
                    "windows": matched_windows[:max_results],
                    "controls": matched_controls[:max_results],
                    "found": bool(matched_windows or matched_controls),
                    "untrusted_external_content": True,
                    "notice": UNTRUSTED_CONTENT_NOTICE,
                }
            await asyncio.sleep(0.4)

    # ---------------- Mouse & Keyboard & Clipboard ----------------

    async def click(
        self,
        *,
        x: int,
        y: int,
        button: str = "left",
        clicks: int = 1,
        window_id: str | None = None,
        modifiers: list[str] | None = None,
        client_id: str = "",
    ) -> dict[str, Any]:
        self._require_running()
        self.check_ai_input_allowed(client_id)
        self._touch()
        btn_map = {"left": "1", "middle": "2", "right": "3"}
        b = btn_map.get(button.lower())
        if not b:
            raise ValueError("button must be left, middle, or right")
        clicks = max(1, min(int(clicks), 3))
        ax, ay, win = await self.resolve_coords(x, y, window_id)
        env = self.desktop_env()
        mods = [normalize_key_combo(m) for m in (modifiers or []) if m.strip()]
        pressed = []
        try:
            for m in mods:
                pressed.append(m)
                await self._run_input(["/usr/bin/xdotool", "keydown", m], env=env)
            await self._run_input(["/usr/bin/xdotool", "mousemove", "--sync", str(ax), str(ay)], env=env)
            await self._run_input(["/usr/bin/xdotool", "click", "--repeat", str(clicks), "--delay", "60", b], env=env)
        finally:
            for m in reversed(pressed):
                await self._run_cmd(["/usr/bin/xdotool", "keyup", m], env=env)
        return {"ok": True, "x": ax, "y": ay, "button": button, "clicks": clicks, "window_id": win["window_id"] if win else None}

    async def move(self, *, x: int, y: int, window_id: str | None = None, client_id: str = "") -> dict[str, Any]:
        self._require_running()
        self.check_ai_input_allowed(client_id)
        self._touch()
        ax, ay, win = await self.resolve_coords(x, y, window_id)
        await self._run_input(["/usr/bin/xdotool", "mousemove", "--sync", str(ax), str(ay)])
        return {"ok": True, "x": ax, "y": ay, "window_id": win["window_id"] if win else None}

    async def drag(
        self,
        *,
        start_x: int,
        start_y: int,
        end_x: int,
        end_y: int,
        button: str = "left",
        steps: int = 12,
        window_id: str | None = None,
        client_id: str = "",
    ) -> dict[str, Any]:
        self._require_running()
        self.check_ai_input_allowed(client_id)
        self._touch()
        btn_map = {"left": "1", "middle": "2", "right": "3"}
        b = btn_map.get(button.lower(), "1")
        sx, sy, _ = await self.resolve_coords(start_x, start_y, window_id)
        ex, ey, _ = await self.resolve_coords(end_x, end_y, window_id)
        steps = max(2, min(int(steps), 40))
        env = self.desktop_env()
        await self._run_input(["/usr/bin/xdotool", "mousemove", "--sync", str(sx), str(sy)], env=env)
        await self._run_input(["/usr/bin/xdotool", "mousedown", b], env=env)
        try:
            for i in range(1, steps + 1):
                ix = int(sx + (ex - sx) * (i / steps))
                iy = int(sy + (ey - sy) * (i / steps))
                await self._run_input(["/usr/bin/xdotool", "mousemove", str(ix), str(iy)], env=env)
                await asyncio.sleep(0.015)
        finally:
            await self._run_input(["/usr/bin/xdotool", "mouseup", b], env=env)
        return {"ok": True, "from": {"x": sx, "y": sy}, "to": {"x": ex, "y": ey}, "button": button}

    async def scroll(
        self,
        *,
        direction: str = "down",
        amount: int = 3,
        x: int | None = None,
        y: int | None = None,
        window_id: str | None = None,
        client_id: str = "",
    ) -> dict[str, Any]:
        self._require_running()
        self.check_ai_input_allowed(client_id)
        self._touch()
        dir_map = {"up": "4", "down": "5", "left": "6", "right": "7"}
        btn = dir_map.get(direction.lower())
        if not btn:
            raise ValueError("direction must be up, down, left, or right")
        amount = max(1, min(int(amount), 30))
        if x is not None and y is not None:
            ax, ay, _ = await self.resolve_coords(x, y, window_id)
            await self._run_input(["/usr/bin/xdotool", "mousemove", "--sync", str(ax), str(ay)])
        await self._run_input(["/usr/bin/xdotool", "click", "--repeat", str(amount), "--delay", "35", btn])
        return {"ok": True, "direction": direction, "amount": amount}

    async def clipboard_get(self, *, max_chars: int = 4000, redact: bool = True) -> dict[str, Any]:
        self._require_running()
        self._touch()
        res = await self._run_cmd(["/usr/bin/xclip", "-o", "-selection", "clipboard"], timeout=5.0)
        text = res.stdout if res.returncode == 0 else ""
        out_text = redact_text(text, max_chars=max_chars) if redact else text[:max_chars]
        return {
            "ok": True,
            "length": len(text),
            "text": out_text,
            "untrusted_external_content": True,
        }

    async def clipboard_set(self, text: str, *, client_id: str = "") -> dict[str, Any]:
        self._require_running()
        self.check_ai_input_allowed(client_id)
        self._touch()
        if len(text) > 65536:
            raise ValueError("Clipboard text exceeds 64 KiB limit.")
        env = self.desktop_env()

        def _set_clip():
            # xclip stays alive in background to serve X11 selection; detach stdout/stderr cleanly
            p = subprocess.Popen(
                ["/usr/bin/xclip", "-i", "-selection", "clipboard"],
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=env,
                start_new_session=True,
            )
            assert p.stdin is not None
            p.stdin.write(text.encode("utf-8"))
            p.stdin.close()
            time.sleep(0.08)

        await asyncio.to_thread(_set_clip)
        return {"ok": True, "length": len(text)}

    async def type_text(
        self,
        *,
        text: str,
        enter: bool = False,
        delay_ms: int = 12,
        method: str = "auto",
        client_id: str = "",
    ) -> dict[str, Any]:
        """Type ASCII or Chinese/Unicode text reliably (auto clipboard paste for non-ASCII)."""
        self._require_running()
        self.check_ai_input_allowed(client_id)
        self._touch()
        if len(text) > 16384:
            raise ValueError("Text exceeds 16 KiB limit.")
        is_ascii_simple = all(32 <= ord(ch) <= 126 for ch in text)
        use_paste = method == "clipboard" or (method == "auto" and not is_ascii_simple)

        if use_paste:
            prev = await self.clipboard_get(max_chars=65536, redact=False)
            prev_text = prev.get("text", "")
            try:
                await self.clipboard_set(text, client_id=client_id)
                await asyncio.sleep(0.06)
                # Check if focused window is a terminal (needs Ctrl+Shift+V)
                active_id = await self.get_active_window_id()
                paste_key = "ctrl+v"
                if active_id:
                    for w in await self.list_windows():
                        if w["window_id"].lower() == active_id.lower() and "terminal" in w["wm_class"].lower():
                            paste_key = "ctrl+shift+v"
                            break
                await self._run_input(["/usr/bin/xdotool", "key", "--clearmodifiers", paste_key])
                await asyncio.sleep(0.1)
            finally:
                await self.clipboard_set(prev_text, client_id=client_id)
            used = f"clipboard({paste_key})"
        else:
            delay_ms = max(1, min(int(delay_ms), 100))
            await self._run_input(["/usr/bin/xdotool", "type", "--clearmodifiers", "--delay", str(delay_ms), "--", text])
            used = "xdotool"

        if enter:
            await self._run_input(["/usr/bin/xdotool", "key", "--clearmodifiers", "Return"])
        return {"ok": True, "length": len(text), "method": used, "enter": enter}

    async def secure_type_credential(self, *, text: str, enter: bool = False) -> dict[str, Any]:
        """Human-only zero-trace credential injection into the focused desktop window.

        Never exposed to MCP/AI, never logs plaintext, prefers direct xdotool typing (no clipboard),
        and scrubs clipboard immediately if ephemeral Unicode paste is required.
        """
        self._require_running()
        if self._control.mode != "human":
            raise PermissionError("HUMAN_TAKEOVER_REQUIRED: Switch to '人工接管' mode before using secure credential input.")
        if not text or "\x00" in text:
            raise ValueError("Credential text cannot be empty or contain NUL bytes.")
        if len(text) > 1024:
            raise ValueError("Credential text exceeds 1024 character limit.")
        self._touch()

        is_ascii_printable = all(32 <= ord(ch) <= 126 for ch in text)
        if is_ascii_printable:
            await self._run_input(["/usr/bin/xdotool", "type", "--clearmodifiers", "--delay", "15", "--", text])
            method = "direct_key_no_clipboard"
        else:
            prev = await self.clipboard_get(max_chars=65536, redact=False)
            prev_text = prev.get("text", "")
            try:
                env = self.desktop_env()
                def _set_clip_raw(val: str) -> None:
                    p = subprocess.Popen(
                        ["/usr/bin/xclip", "-i", "-selection", "clipboard"],
                        stdin=subprocess.PIPE,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        env=env,
                        start_new_session=True,
                    )
                    assert p.stdin is not None
                    p.stdin.write(val.encode("utf-8"))
                    p.stdin.close()
                    time.sleep(0.06)

                await asyncio.to_thread(_set_clip_raw, text)
                active_id = await self.get_active_window_id()
                paste_key = "ctrl+v"
                if active_id:
                    for w in await self.list_windows():
                        if w["window_id"].lower() == active_id.lower() and "terminal" in w["wm_class"].lower():
                            paste_key = "ctrl+shift+v"
                            break
                await self._run_input(["/usr/bin/xdotool", "key", "--clearmodifiers", paste_key])
                await asyncio.sleep(0.12)
            finally:
                # Restore even when focus lookup, paste or cancellation interrupts the operation.
                await asyncio.to_thread(_set_clip_raw, prev_text)
            method = "ephemeral_paste_scrubbed"

        if enter:
            await self._run_input(["/usr/bin/xdotool", "key", "--clearmodifiers", "Return"])
        self.audit.record_audit(
            "human",
            "vnc_secure_input",
            True,
            {"length": len(text), "enter": bool(enter), "method": method, "redacted": True},
        )
        return {"ok": True, "length": len(text), "enter": bool(enter), "method": method}

    async def press_key(self, *, key: str, repeat: int = 1, client_id: str = "") -> dict[str, Any]:
        self._require_running()
        self.check_ai_input_allowed(client_id)
        self._touch()
        norm = normalize_key_combo(key)
        repeat = max(1, min(int(repeat), 20))
        await self._run_input(["/usr/bin/xdotool", "key", "--clearmodifiers", "--repeat", str(repeat), "--delay", "40", norm])
        return {"ok": True, "key": norm, "repeat": repeat}

    # ---------------- Applications & Window Management ----------------

    def app_registry(self) -> dict[str, Any]:
        disabled = set(self.audit.get_state("disabled_optional_apps", []))
        return {**APP_REGISTRY, **{key: spec for key, (spec, _) in OPTIONAL_APP_CATALOG.items()
                                   if key not in disabled and Path(spec.command[0]).is_file()}}

    async def configure_app(self, action: str, app_id: str, client_id: str) -> dict[str, Any]:
        self.check_ai_input_allowed(client_id)
        key = app_id.strip().lower()
        if key not in OPTIONAL_APP_CATALOG or action not in {"enable", "disable"}:
            raise ValueError("Only enable/disable of catalogued optional apps is supported")
        disabled = set(self.audit.get_state("disabled_optional_apps", []))
        if action == "enable":
            if not Path(OPTIONAL_APP_CATALOG[key][0].command[0]).is_file():
                raise FileNotFoundError("Install the indicated system package first")
            disabled.discard(key)
        else:
            disabled.add(key)
        self.audit.set_state("disabled_optional_apps", sorted(disabled))
        return await self.list_apps()

    async def list_apps(self) -> dict[str, Any]:
        available = []
        for spec in self.app_registry().values():
            available.append(
                {
                    "app_id": spec.app_id,
                    "name": spec.name,
                    "category": spec.category,
                    "description": spec.description,
                    "installed": Path(spec.command[0]).exists(),
                    "accepts_file_arg": spec.accepts_file_arg,
                }
            )
        # Also include Playwright Firefox status
        available.append(
            {
                "app_id": "firefox",
                "name": "Playwright Firefox (Default Sandbox)",
                "category": "browser",
                "description": "Structured browser via desktop_browser (full default sandbox, persistent profile)",
                "installed": True,
                "via_tool": "desktop_browser",
            }
        )
        running_apps = []
        for pid, meta in list(self._launched_apps.items()):
            if self._pid_alive(pid):
                running_apps.append({"pid": pid, **meta})
            else:
                self._launched_apps.pop(pid, None)
        return {
            "ok": True,
            "available_apps": available,
            "running_apps": running_apps,
            "optional_catalog": [{"app_id": key, "name": spec.name, "package": pkg, "installed": Path(spec.command[0]).is_file(), "enabled": key in self.app_registry()} for key, (spec, pkg) in OPTIONAL_APP_CATALOG.items()],
            "audio_interface": AUDIO_INTERFACE_SPEC,
        }

    async def launch_app(
        self,
        *,
        app_id: str,
        file_path: str | None = None,
        wait_window_sec: float = 4.0,
        client_id: str = "",
        human_viewer_id: str = "",
    ) -> dict[str, Any]:
        self._require_running()
        if human_viewer_id:
            if not self.is_human_controller(human_viewer_id) or not self._human_input_active:
                raise PermissionError("Human control required")
        else:
            self.check_ai_input_allowed(client_id)
        self._check_resource_guard()
        self._touch()

        key = app_id.strip().lower()
        if key == "firefox" or key == "browser":
            if self._browser_manager is None:
                raise RuntimeError("Browser manager not attached.")
            return await self._browser_manager.ensure_started()

        registry = self.app_registry()
        spec = registry.get(key)
        if spec is None:
            raise ValueError(f"Unknown app_id: {app_id!r}. Available: {sorted(registry.keys()) + ['firefox']}")
        if not Path(spec.command[0]).exists():
            raise FileNotFoundError(f"App binary is not installed: {spec.command[0]}")

        argv = list(spec.command)
        if file_path:
            if not spec.accepts_file_arg:
                raise ValueError(f"App {key} does not accept a file argument.")
            safe_path = validate_user_path(file_path, allow_create=(key == "mousepad"))
            if key == "ffplay":
                argv.extend(["-an", "-autoexit", "-i", str(safe_path)])
            else:
                argv.append(str(safe_path))
        elif key == "ffplay":
            raise ValueError("Media Viewer requires a file path")
        elif key == "pcmanfm":
            argv.append(str(HOME_DIR))

        before_wids = {w["window_id"] for w in await self.list_windows()}
        env = self.desktop_env()
        with open(LOG_DIR / f"app-{key}.log", "ab") as log_f:
            proc = subprocess.Popen(
                argv,
                cwd=str(HOME_DIR),
                env=env,
                stdout=log_f,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                preexec_fn=apply_desktop_child_sandbox,
            )
        self._launched_apps[proc.pid] = {
            "app_id": key,
            "name": spec.name,
            "started_at": round(time.time(), 3),
        }

        new_win = None
        deadline = time.monotonic() + max(0.0, min(wait_window_sec, 15.0))
        while time.monotonic() < deadline:
            await asyncio.sleep(0.3)
            for w in await self.list_windows():
                if w["window_id"] not in before_wids and (
                    w.get("pid") == proc.pid or
                    (spec.wm_class_hint and spec.wm_class_hint.lower() in w["wm_class"].lower())
                ):
                    new_win = w
                    break
            if new_win or proc.poll() not in (None, 0):
                break

        code = proc.poll()
        if code is not None:
            self._launched_apps.pop(proc.pid, None)
        if code not in (None, 0) and new_win is None:
            return {"ok": False, "app_id": key, "error": "app_launch_failed", "exit_code": code}
        return {
            "ok": True,
            "app_id": key,
            "pid": proc.pid,
            "window": new_win,
            "sandbox": "landlock-write+signal+seccomp-anti-ptrace",
        }

    async def close_app(
        self,
        *,
        window_id: str | None = None,
        pid: int | None = None,
        app_id: str | None = None,
        force: bool = False,
        client_id: str = "",
    ) -> dict[str, Any]:
        self._require_running()
        self.check_ai_input_allowed(client_id)
        self._touch()

        if app_id and app_id.strip().lower() in {"firefox", "browser"} and self._browser_manager is not None:
            return await self._browser_manager.close()

        closed: list[Any] = []
        if window_id:
            win = await self.resolve_window(window_id)
            if win.get("unsaved_hint") and not force:
                return {"ok": False, "blocked_reason": "UNSAVED_WINDOW", "window": win}
            if force and win["pid"] > 0:
                self._terminate_pg(win["pid"], timeout=1.5)
            else:
                await self._run_input(["/usr/bin/wmctrl", "-i", "-c", win["window_id"]])
            closed.append(win["window_id"])
        elif pid:
            if pid not in self._launched_apps and not force:
                raise PermissionError("PID is not a tracked LingDesktop app; pass force=true only for desktop windows.")
            self._terminate_pg(pid, timeout=1.5)
            self._launched_apps.pop(pid, None)
            closed.append(pid)
        elif app_id:
            key = app_id.strip().lower()
            for p, meta in list(self._launched_apps.items()):
                if meta.get("app_id") == key:
                    self._terminate_pg(p, timeout=1.5)
                    self._launched_apps.pop(p, None)
                    closed.append(p)
        else:
            raise ValueError("Provide window_id, pid, or app_id.")
        return {"ok": True, "closed": closed, "force": force}

    async def manage_window(
        self,
        *,
        window_id: str,
        action: str,
        x: int | None = None,
        y: int | None = None,
        width: int | None = None,
        height: int | None = None,
        client_id: str = "",
    ) -> dict[str, Any]:
        self._require_running()
        self.check_ai_input_allowed(client_id)
        self._touch()
        win = await self.resolve_window(window_id)
        wid = win["window_id"]
        act = action.strip().lower()
        if act in {"focus", "activate", "raise"}:
            await self._run_input(["/usr/bin/wmctrl", "-i", "-a", wid])
        elif act == "maximize":
            await self._run_input(["/usr/bin/wmctrl", "-i", "-r", wid, "-b", "add,maximized_vert,maximized_horz"])
        elif act == "unmaximize":
            await self._run_input(["/usr/bin/wmctrl", "-i", "-r", wid, "-b", "remove,maximized_vert,maximized_horz"])
        elif act == "minimize":
            await self._run_input(["/usr/bin/xdotool", "windowminimize", str(int(wid, 16))])
        elif act == "close":
            await self._run_input(["/usr/bin/wmctrl", "-i", "-c", wid])
        elif act in {"move", "resize", "move_resize"}:
            # First remove maximize so geometry applies cleanly
            await self._run_input(["/usr/bin/wmctrl", "-i", "-r", wid, "-b", "remove,maximized_vert,maximized_horz"])
            gx = x if x is not None else -1
            gy = y if y is not None else -1
            gw = width if width is not None else -1
            gh = height if height is not None else -1
            await self._run_input(["/usr/bin/wmctrl", "-i", "-r", wid, "-e", f"0,{gx},{gy},{gw},{gh}"])
        else:
            raise ValueError(f"Unsupported window action: {action!r}")
        await asyncio.sleep(0.15)
        updated = None
        if act != "close":
            for w in await self.list_windows():
                if w["window_id"] == wid:
                    updated = w
                    break
        return {"ok": True, "action": act, "window_id": wid, "window": updated}
