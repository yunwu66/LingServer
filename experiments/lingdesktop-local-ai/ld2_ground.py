"""Only a visual observation can cross this boundary. Never pass text to the driver."""

import json
import re


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate keys")
    return dict(pairs)


def center(text, width, height):
    if len(text) > 1600 or not (0 < width <= 1280 and 0 < height <= 800):
        raise ValueError("size")
    hit = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", text.strip(), re.S)
    data = json.loads(hit[1] if hit else text, object_pairs_hook=unique)
    if isinstance(data, dict) and set(data) == {"detected"}:
        data = data["detected"]
    if type(data) != list or len(data) > 1:
        raise ValueError("ambiguous")
    if not data:
        return None
    item = data[0]
    if (
        type(item) != dict
        or set(item) - {"bbox_2d", "description"}
        or type(item.get("description", "")) != str
    ):
        raise ValueError("unexpected fields")
    box = item.get("bbox_2d")
    if type(box) != list or len(box) != 4 or any(type(k) != int for k in box):
        raise ValueError("coordinates")
    x, y, u, v = box
    if not (0 <= x < u <= 1000 and 0 <= y < v <= 1000):
        raise ValueError("bounds")
    return ((x + u) * width // 2000, (y + v) * height // 2000)
