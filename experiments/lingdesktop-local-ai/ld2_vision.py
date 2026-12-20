"""Dependency-light fallback for trusted, fixed-scale interface icons."""

from hashlib import sha256
from io import BytesIO

from PIL import Image


def pixels(png, limit):
    if not isinstance(png, bytes) or len(png) > 4_000_000:
        raise ValueError("image size")
    with Image.open(BytesIO(png), formats=["PNG"]) as src:
        if (
            src.width > limit[0]
            or src.height > limit[1]
            or getattr(src, "n_frames", 1) != 1
        ):
            raise ValueError("image dimensions")
        return src.convert("RGB")


def locate(scene, icon):
    """Find a unique exact RGB patch. Reject duplicates and repetitive patterns."""
    w, h = scene.size
    a, b = icon.size
    if not (8 <= a <= 128 and 8 <= b <= 128 and a <= w <= 1280 and b <= h <= 800):
        raise ValueError("bounds")
    if scene.mode != "RGB" or icon.mode != "RGB":
        raise ValueError("mode")
    data = scene.tobytes()
    raw = icon.tobytes()
    rows = [raw[i : i + a * 3] for i in range(0, len(raw), a * 3)]
    rank = lambda r: len(set(zip(r[0::3], r[1::3], r[2::3])))
    anchor = max(range(b), key=lambda k: rank(rows[k]))
    if rank(rows[anchor]) < 2:
        return None
    start = 0
    hit = None
    for _ in range(256):
        pos = data.find(rows[anchor], start)
        if pos < 0:
            return hit
        start = pos + 1
        if pos % 3:
            continue
        y, x = divmod(pos // 3, w)
        y -= anchor
        if not (0 <= y <= h - b and x + a <= w):
            continue
        off = (y * w + x) * 3
        if all(data.startswith(row, off + i * w * 3) for i, row in enumerate(rows)):
            if hit is not None:
                return None
            hit = (x + a // 2, y + b // 2)
    return None


class FrameCache:
    """Within a task only. No persistent screenshots."""

    def __init__(self):
        self.last = None
        self.hit = None

    def match(self, png, icon):
        key = sha256(png).digest(), sha256(icon).digest()
        if key == self.last:
            return self.hit, False
        result = locate(pixels(png, (1280, 800)), pixels(icon, (128, 128)))
        self.hit = result
        self.last = key
        return result, True
