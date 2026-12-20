"""Evidence gate owned exclusively by LingDesktop. No model-defined actions."""

import asyncio
import hashlib
import io
import os

from infer_client import Client, read_key
from ld2_ground import center
from ld2_vision import pixels
from PIL import Image


def configured():
    path = os.environ.get("LING_INFERENCE_KEY_FILE")
    if path:
        return Client(18787, read_key(path))


async def capture(page):
    w, h = await page.evaluate("()=>[innerWidth,innerHeight]")
    if not (1 <= w <= 1280 and 1 <= h <= 800):
        raise ValueError("viewport")
    png = await page.screenshot(type="png", scale="css", timeout=1200)
    im = pixels(png, (1280, 800))
    if im.size != (w, h):
        raise ValueError("scale")
    if w > 512 or h > 320:
        im.thumbnail((512, 320), Image.Resampling.LANCZOS)
        stream = io.BytesIO()
        im.save(stream, format="PNG")
        small = stream.getvalue()
    else:
        small = png
    return hashlib.sha256(png).digest(), small, w, h


async def verify(page, client, name, elem=None, icon_verified=False, guard=None):
    if client is None:
        raise ValueError("inference_offline")
    original, png, w, h = await capture(page)
    result = await asyncio.to_thread(client.call, png, name)
    point = center(result["raw"], w, h)
    if point is None:
        raise ValueError("missing")
    fresh = await capture(page)
    if fresh[0] != original:
        raise ValueError("changed")
    # Independent evidence from a unique displayed label, or exact reviewed template.
    if not icon_verified:
        loc = page.get_by_text(name, exact=True)
        if await loc.count() != 1 or not await loc.is_visible():
            raise ValueError("no independent label")
        label = await loc.element_handle(timeout=500)
        if (await label.inner_text()).strip() != name:
            raise ValueError("label")
        if elem is not None and not await elem.evaluate(
            "(e,t)=>e===t||e.contains(t)", label
        ):
            raise ValueError("wrong label")
        if elem is None:
            elem = label
    if not elem:
        raise ValueError("no identity")
    box = await elem.bounding_box()
    # Retry only a positional disagreement, never an explicit absence or bad parse.
    # A crop still needs a unique, independently verified target and a stable full frame.
    retried = False
    if (
        os.environ.get("LING_LAB_RETRY") == "1"
        and box
        and not icon_verified
        and guard
        and not (
            box["x"] + 1 <= point[0] < box["x"] + box["width"] - 1
            and box["y"] + 1 <= point[1] < box["y"] + box["height"] - 1
        )
    ):
        guard()
        if not (8 <= box["width"] <= 300 and 8 <= box["height"] <= 180):
            raise ValueError("crop range")
        x0 = max(0, int(box["x"]) - 46)
        y0 = max(0, int(box["y"]) - 38)
        cw = min(w - x0, int(box["width"]) + 92)
        ch = min(h - y0, int(box["height"]) + 76)
        if not (cw > 0 and ch > 0 and await elem.is_visible()):
            raise ValueError("offscreen")
        clip = await page.screenshot(
            type="png",
            scale="css",
            clip={"x": x0, "y": y0, "width": cw, "height": ch},
            timeout=1200,
        )
        if (await capture(page))[0] != original:
            raise ValueError("changed")
        guard()
        second = await asyncio.to_thread(client.call, clip, name)
        offset = center(second["raw"], cw, ch)
        guard()
        if (
            offset is None
            or (await capture(page))[0] != original
            or box != await elem.bounding_box()
            or await loc.count() != 1
            or not await loc.is_visible()
            or not await elem.evaluate(
                "(e,t)=>e===t||e.contains(t)", await loc.element_handle(timeout=500)
            )
        ):
            raise ValueError("retry unverified")
        point = (x0 + offset[0], y0 + offset[1])
        retried = True
    x, y = point
    if not box or not (
        box["x"] + 1 <= x < box["x"] + box["width"] - 1
        and box["y"] + 1 <= y < box["y"] + box["height"] - 1
    ):
        raise ValueError("wrong target")
    if not await elem.evaluate(
        """(e,p)=>{const at=document.elementFromPoint(...p);
      return e.isConnected && (at===e||e.contains(at)) && e.checkVisibility({opacityProperty:true,visibilityProperty:true})}""",
        list(point),
    ):
        raise ValueError("occluded")
    return original, dict(
        ok=True,
        source="Qwen+template" if icon_verified else "Qwen+label",
        confidence="corroborated",
        retried=retried,
        bounds=box,
        untrusted_external_content=True,
    )


async def readback(page, client, name, elem, guard):
    """Independent, blind transcription of an already authorized, unique text button."""
    import re

    if (
        client is None
        or name == "EMPTY"
        or not re.fullmatch(r"[\w .-]{1,32}", name)
        or not name.strip()
    ):
        raise ValueError("unsupported")

    async def confirm():
        loc = page.get_by_text(name, exact=True)
        if (
            await loc.count() != 1
            or not await loc.is_visible()
            or (await elem.inner_text()).strip() != name
            or not await elem.is_enabled()
            or not await elem.evaluate(
                """(e,t)=>{
            const r=e.getBoundingClientRect(), at=document.elementFromPoint(r.x+r.width/2,r.y+r.height/2);
            return (e===t||e.contains(t)) && e.isConnected && e.checkVisibility({opacityProperty:true,visibilityProperty:true}) &&
            r.left>=0 && r.top>=0 && r.right<=innerWidth && r.bottom<=innerHeight && (at===e||e.contains(at))
            }""",
                await loc.element_handle(timeout=400),
            )
        ):
            raise ValueError("unverified")
        rect = await elem.bounding_box()
        if not rect or not (12 <= rect["width"] <= 320 and 10 <= rect["height"] <= 150):
            raise ValueError("unsupported crop")
        return rect

    guard()
    original = (await capture(page))[0]
    box = await confirm()
    clip = await page.screenshot(type="png", scale="css", clip=box, timeout=1200)
    im = pixels(clip, (322, 152))
    im = im.resize((im.width * 2, im.height * 2), Image.Resampling.LANCZOS)
    im.thumbnail((512, 320), Image.Resampling.LANCZOS)
    out = io.BytesIO()
    im.save(out, format="PNG")
    if (await capture(page))[0] != original:
        raise ValueError("changed")
    guard()
    response = await asyncio.to_thread(client.call, out.getvalue(), "@read")
    guard()
    raw = response["raw"]
    if (
        type(raw) != str
        or raw.strip() != name
        or await confirm() != box
        or (await capture(page))[0] != original
        or clip
        != await page.screenshot(type="png", scale="css", clip=box, timeout=1200)
    ):
        raise ValueError("readback mismatch")
    return original, dict(
        source="Qwen+DOM", confidence="corroborated", untrusted_external_content=True
    )
