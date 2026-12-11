"""Bounded, content-addressed image upload for LingDesktop wallpapers."""
from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import time
from pathlib import Path
from PIL import Image

from config import STATE_DIR

MAX_IMAGE = 8 * 1024 * 1024
MAX_CHUNK = 192 * 1024
MAX_STORAGE = 64 * 1024 * 1024
MAX_PIXELS = 20_000_000
_DIGEST = re.compile(r"[0-9a-f]{64}")


def _dir() -> Path:
    path = STATE_DIR / "wallpapers"
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or not path.is_dir():
        raise ValueError("Invalid wallpaper storage directory")
    return path


def _digest(value: str) -> str:
    if not _DIGEST.fullmatch(value):
        raise ValueError("sha256 must be 64 lowercase hex characters")
    return value


def image_path(sha256: str) -> Path:
    digest = _digest(sha256)
    root = _dir()
    for suffix in (".png", ".jpg", ".webp"):
        path = root / (digest + suffix)
        if path.is_file() and not path.is_symlink():
            return path
    raise FileNotFoundError("Wallpaper image has not been uploaded")


def upload_chunk(client_id: str, sha256: str, total_bytes: int, offset: int,
                 data_b64: str, finalize: bool = False) -> dict:
    digest = _digest(sha256)
    if not 1 <= total_bytes <= MAX_IMAGE or not 0 <= offset <= total_bytes:
        raise ValueError("Invalid upload size or offset (maximum 8 MiB)")
    if len(data_b64) > ((MAX_CHUNK + 2) // 3) * 4:
        raise ValueError("Chunk exceeds 192 KiB")
    try:
        chunk = base64.b64decode(data_b64, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("Invalid base64 chunk") from exc
    if len(chunk) > MAX_CHUNK or offset + len(chunk) > total_bytes:
        raise ValueError("Invalid chunk length")
    root = _dir()
    try:
        existing = image_path(digest)
    except FileNotFoundError:
        existing = None
    if existing is not None:
        if existing.stat().st_size != total_bytes:
            raise ValueError("Existing image size mismatch")
        return {"ok": True, "sha256": digest, "next_offset": total_bytes, "complete": True}
    owner = hashlib.sha256(client_id.encode()).hexdigest()
    part = root / (owner + "-" + digest + ".part")
    now = time.time()
    for stale in root.glob("*.part"):
        if not stale.is_symlink() and now - stale.stat().st_mtime > 86400:
            stale.unlink(missing_ok=True)
    if part.is_symlink():
        raise ValueError("Invalid upload staging file")
    current = part.stat().st_size if part.exists() else 0
    if offset != current:
        return {"ok": False, "error": "offset_mismatch", "next_offset": current}
    if sum(p.stat().st_size for p in root.iterdir() if p.is_file() and not p.is_symlink()) + len(chunk) > MAX_STORAGE:
        raise ValueError("Wallpaper storage quota exceeded")
    if chunk:
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "ab") as f:
            f.write(chunk)
    next_offset = current + len(chunk)
    if not finalize:
        return {"ok": True, "sha256": digest, "next_offset": next_offset, "complete": False}
    if next_offset != total_bytes:
        raise ValueError("Upload is incomplete")
    try:
        if hashlib.sha256(part.read_bytes()).hexdigest() != digest:
            raise ValueError("SHA-256 mismatch")
        with Image.open(part) as im:
            fmt = im.format
            width, height = im.size
            if fmt not in {"PNG", "JPEG", "WEBP"} or width * height > MAX_PIXELS or getattr(im, "n_frames", 1) != 1:
                raise ValueError("Only static PNG/JPEG/WebP images up to 20 megapixels are supported")
            im.verify()
        with Image.open(part) as im:
            im.load()
        suffix = {"PNG": ".png", "JPEG": ".jpg", "WEBP": ".webp"}[fmt]
        os.replace(part, root / (digest + suffix))
    except Exception:
        part.unlink(missing_ok=True)
        raise
    return {"ok": True, "sha256": digest, "next_offset": total_bytes,
            "complete": True, "width": width, "height": height}
