"""Configuration, paths, thresholds, and application registry for LingDesktop v1."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any


def load_env_file(path: Path) -> None:
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k and k not in os.environ:
            os.environ[k] = v


BASE_DIR = Path(os.environ.get("LING_DESKTOP_BASE_DIR", "/opt/lingdesktop"))
APP_DIR = Path(os.environ.get("LING_DESKTOP_APP_DIR", str(BASE_DIR / "app")))
STATE_DIR = Path(os.environ.get("LING_DESKTOP_STATE_DIR", str(BASE_DIR / "state")))
HOME_DIR = Path(os.environ.get("LING_DESKTOP_HOME_DIR", str(BASE_DIR / "home")))
RUNTIME_DIR = Path(os.environ.get("LING_DESKTOP_RUNTIME_DIR", str(BASE_DIR / "runtime")))
CACHE_DIR = Path(os.environ.get("LING_DESKTOP_CACHE_DIR", str(BASE_DIR / "cache")))
LOG_DIR = Path(os.environ.get("LING_DESKTOP_LOG_DIR", str(BASE_DIR / "log")))
BROWSERS_DIR = Path(os.environ.get("PLAYWRIGHT_BROWSERS_PATH", str(BASE_DIR / "browsers")))
ENV_FILE = Path(os.environ.get("LING_DESKTOP_ENV", str(STATE_DIR / "lingdesktop.env")))
DB_PATH = Path(os.environ.get("LING_DESKTOP_DB", str(STATE_DIR / "lingdesktop.sqlite3")))
NOVNC_DIR = Path(os.environ.get("LING_DESKTOP_NOVNC_DIR", "/usr/share/novnc"))

DISPLAY_NUM = int(os.environ.get("LING_DESKTOP_DISPLAY", "10") or 10)
DISPLAY_STR = f":{DISPLAY_NUM}"
DEFAULT_WIDTH = int(os.environ.get("LING_DESKTOP_WIDTH", "1280") or 1280)
DEFAULT_HEIGHT = int(os.environ.get("LING_DESKTOP_HEIGHT", "720") or 720)
_RAW_IDLE_TIMEOUT = os.environ.get("LING_DESKTOP_IDLE_TIMEOUT_SEC", "0").strip()
DEFAULT_IDLE_TIMEOUT_SEC = int(_RAW_IDLE_TIMEOUT) if _RAW_IDLE_TIMEOUT else 0
AUTO_START_DESKTOP = os.environ.get("LING_DESKTOP_AUTO_START", "1").strip().lower() not in ("0", "false", "no", "off")
DEFAULT_LOCK_TTL_SEC = int(os.environ.get("LING_DESKTOP_LOCK_TTL_SEC", "120") or 120)

# Resource protection thresholds (tuned for Altare ai1: 4.4 GiB RAM / 155% CPU / 20 GiB disk)
MAX_CGROUP_MEM_RATIO = float(os.environ.get("LING_DESKTOP_MAX_MEM_RATIO", "0.85") or 0.85)
MAX_DESKTOP_RSS_MB = int(os.environ.get("LING_DESKTOP_MAX_RSS_MB", "2400") or 2400)
MAX_DESKTOP_PROCS = int(os.environ.get("LING_DESKTOP_MAX_PROCS", "120") or 120)
MIN_FREE_DISK_MB = int(os.environ.get("LING_DESKTOP_MIN_FREE_DISK_MB", "1024") or 1024)

# Allowed resolutions (preset + safe custom range)
PRESET_RESOLUTIONS: tuple[tuple[int, int], ...] = (
    (800, 600),
    (1024, 768),
    (1280, 720),
    (1360, 768),
    (1600, 900),
    (1920, 1080),
)
MIN_RES = (640, 480)
MAX_RES = (2560, 1440)

# Sensitive credential/secret paths strictly protected from desktop/browser file access
# (general file path whitelist removed in Phase 1)
PROTECTED_CREDENTIAL_PATHS: tuple[str, ...] = (
    "/opt/lingserver-v2/state",
    "/opt/lingbili/state",
    "/opt/lingdesktop/state",
    "/root/.ssh",
    "/root/.config/altr",
    "/etc/shadow",
    "/etc/gshadow",
)
FORBIDDEN_PATH_PREFIXES = PROTECTED_CREDENTIAL_PATHS

# Internal loopback ports blocked from browser SSRF and desktop apps
BLOCKED_INTERNAL_PORTS: frozenset[int] = frozenset({
    8765,   # ling-caddy
    18770,  # ling-mcp
    18773,  # ling-oauth
    18775,  # ling-translate
    18776,  # ling-bili
    18777,  # ling-desktop
    18778,  # ling-hub
    25349,  # legacy sshd
    25454,  # old sg-sgp01 sshd
    25722,  # current sg-sgp05 altare-sshd
})


@dataclass(frozen=True)
class AppSpec:
    app_id: str
    name: str
    command: tuple[str, ...]
    category: str
    description: str
    wm_class_hint: str = ""
    accepts_file_arg: bool = False
    accepts_url_arg: bool = False


APP_REGISTRY: dict[str, AppSpec] = {
    "mousepad": AppSpec(
        app_id="mousepad",
        name="Mousepad Text Editor",
        command=("/usr/bin/mousepad",),
        category="editor",
        description="Lightweight GTK text editor (AT-SPI accessible)",
        wm_class_hint="mousepad",
        accepts_file_arg=True,
    ),
    "pcmanfm": AppSpec(
        app_id="pcmanfm",
        name="PCManFM File Manager",
        command=("/usr/bin/pcmanfm",),
        category="files",
        description="Lightweight file manager rooted in LingDesktop home",
        wm_class_hint="pcmanfm",
        accepts_file_arg=True,
    ),
    "lxterminal": AppSpec(
        app_id="lxterminal",
        name="LXTerminal",
        command=("/usr/bin/lxterminal", "-e", "/bin/bash"),
        category="terminal",
        description="Lightweight X11 terminal emulator",
        wm_class_hint="lxterminal",
    ),
    "mupdf": AppSpec(
        app_id="mupdf",
        name="MuPDF Viewer",
        command=("/usr/bin/mupdf",),
        category="pdf",
        description="Fast lightweight PDF / XPS / EPUB viewer",
        wm_class_hint="mupdf",
        accepts_file_arg=True,
    ),
    "xcalc": AppSpec(
        app_id="xcalc",
        name="X11 Calculator",
        command=("/usr/bin/xcalc",),
        category="utility",
        description="Minimal X11 calculator",
        wm_class_hint="xcalc",
    ),
}

# Optional installed applications are discovered on each list/launch, not loaded at startup.
OPTIONAL_APP_CATALOG: dict[str, tuple[AppSpec, str]] = {
    key: (AppSpec(key, name, ("/usr/bin/" + binary,), category, description,
                  wm_class_hint=binary, accepts_file_arg=accepts_file), package)
    for key, name, binary, category, description, accepts_file, package in (
        ("ffplay", "Media Viewer", "ffplay", "media", "Lightweight FFmpeg media player", True, "ffmpeg"),
        ("xclock", "Clock", "xclock", "utility", "X11 clock", False, "x11-apps"),
        ("lxappearance", "Appearance Settings", "lxappearance", "settings", "LXDE themes and fonts", False, "lxappearance"),
        ("lxrandr", "Display Settings", "lxrandr", "settings", "LXDE display settings", False, "lxrandr"),
        ("ristretto", "Image Viewer", "ristretto", "media", "Lightweight image viewer", True, "ristretto"),
        ("geany", "Geany", "geany", "editor", "Lightweight code editor", True, "geany"),
        ("xarchiver", "Archive Manager", "xarchiver", "files", "Archive viewer and extractor", True, "xarchiver"),
        ("galculator", "Calculator", "galculator", "utility", "Desktop calculator", False, "galculator"),
        ("gimp", "GIMP", "gimp", "media", "Image editor", True, "gimp"),
        ("libreoffice", "LibreOffice", "libreoffice", "office", "Office documents", True, "libreoffice"),
    )
}

# Reserved extension interface metadata (future audio/software expansion)
AUDIO_INTERFACE_SPEC: dict[str, Any] = {
    "playback_supported": False,
    "capture_supported": False,
    "status": "reserved_v1",
    "planned_backend": "pipewire-pulse-null-sink",
    "note": "Audio interfaces are reserved for v2 without adding idle daemon overhead.",
}
