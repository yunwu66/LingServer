#!/usr/bin/python3
"""System-Python helper for AT-SPI2 accessibility tree inspection and control search.

Executed with /usr/bin/python3 so /opt/lingdesktop/venv stays clean without building PyGObject.
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any


def _safe_str(fn, default: str = "") -> str:
    try:
        val = fn()
        return val if isinstance(val, str) else (str(val) if val is not None else default)
    except Exception:
        return default


def _get_extents(node) -> dict[str, int] | None:
    try:
        comp = node.get_component_iface()
        if comp is None:
            return None
        rect = comp.get_extents(0)  # Atspi.CoordType.SCREEN = 0
        if rect.width <= 0 or rect.height <= 0:
            return None
        return {
            "x": int(rect.x),
            "y": int(rect.y),
            "width": int(rect.width),
            "height": int(rect.height),
            "cx": int(rect.x + rect.width // 2),
            "cy": int(rect.y + rect.height // 2),
        }
    except Exception:
        return None


def _get_states(node) -> list[str]:
    try:
        ss = node.get_state_set()
        if ss is None:
            return []
        interesting = []
        for s in ss.get_states():
            name = s.value_nick
            if name in {
                "focused", "focusable", "sensitive", "showing", "visible",
                "enabled", "checked", "selected", "editable", "active", "expanded",
            }:
                interesting.append(name)
        return interesting
    except Exception:
        return []


def _get_text_snippet(node, max_len: int = 120) -> str:
    try:
        ti = node.get_text_iface()
        if ti is None:
            return ""
        cnt = ti.get_character_count()
        if cnt <= 0:
            return ""
        txt = ti.get_text(0, min(cnt, max_len)) or ""
        return txt.strip()
    except Exception:
        return ""


def _walk_node(
    node,
    depth: int,
    max_depth: int,
    counter: list[int],
    max_nodes: int,
    window_filter: str = "",
) -> dict[str, Any] | None:
    if node is None or depth > max_depth or counter[0] >= max_nodes:
        return None
    name = _safe_str(node.get_name)
    role = _safe_str(node.get_role_name)
    if depth == 2 and window_filter and window_filter.lower() not in name.lower():
        return None

    counter[0] += 1
    item: dict[str, Any] = {"role": role, "name": name}
    desc = _safe_str(node.get_description)
    if desc and desc != name:
        item["description"] = desc[:160]
    text = _get_text_snippet(node)
    if text and text != name:
        item["text"] = text
    bounds = _get_extents(node)
    if bounds:
        item["bounds"] = bounds
    states = _get_states(node)
    if states:
        item["states"] = states

    try:
        child_count = int(node.get_child_count())
    except Exception:
        child_count = 0

    children: list[dict[str, Any]] = []
    if depth < max_depth and child_count > 0:
        for i in range(min(child_count, 80)):
            if counter[0] >= max_nodes:
                item["truncated_children"] = True
                break
            try:
                child = node.get_child_at_index(i)
            except Exception:
                continue
            parsed = _walk_node(child, depth + 1, max_depth, counter, max_nodes, window_filter)
            if parsed is not None:
                children.append(parsed)
    if children:
        item["children"] = children
    return item


def _find_controls(
    node,
    depth: int,
    max_depth: int,
    query: str,
    role_filter: str,
    app_name: str,
    results: list[dict[str, Any]],
    max_results: int,
) -> None:
    if node is None or depth > max_depth or len(results) >= max_results:
        return
    name = _safe_str(node.get_name)
    role = _safe_str(node.get_role_name)
    if depth == 1 and name:
        app_name = name
    text = _get_text_snippet(node, 100) if depth >= 2 else ""

    q = query.lower()
    rf = role_filter.lower()
    matched_q = (not q) or (q in name.lower()) or (q in text.lower())
    matched_r = (not rf) or (rf in role.lower())

    if depth >= 2 and matched_q and matched_r and (name or text or rf):
        bounds = _get_extents(node)
        if bounds or depth <= 3:
            results.append(
                {
                    "app": app_name,
                    "role": role,
                    "name": name,
                    "text": text,
                    "bounds": bounds,
                    "states": _get_states(node),
                }
            )
            if len(results) >= max_results:
                return

    try:
        cnt = int(node.get_child_count())
    except Exception:
        cnt = 0
    for i in range(min(cnt, 80)):
        if len(results) >= max_results:
            break
        try:
            child = node.get_child_at_index(i)
        except Exception:
            continue
        _find_controls(child, depth + 1, max_depth, query, role_filter, app_name, results, max_results)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["inspect", "find"])
    parser.add_argument("--window", default="")
    parser.add_argument("--query", default="")
    parser.add_argument("--role", default="")
    parser.add_argument("--max-depth", type=int, default=6)
    parser.add_argument("--max-nodes", type=int, default=160)
    args = parser.parse_args()

    try:
        import gi
        gi.require_version("Atspi", "2.0")
        from gi.repository import Atspi
    except Exception as err:
        print(json.dumps({"ok": False, "error": f"AT-SPI unavailable: {err}"}))
        return 0

    try:
        desktop = Atspi.get_desktop(0)
        if desktop is None:
            print(json.dumps({"ok": False, "error": "AT-SPI desktop object unavailable"}))
            return 0

        if args.mode == "inspect":
            counter = [0]
            tree = _walk_node(desktop, 0, max(1, min(args.max_depth, 10)), counter, max(10, min(args.max_nodes, 400)), args.window)
            print(json.dumps({"ok": True, "node_count": counter[0], "tree": tree}, ensure_ascii=False))
        else:
            results: list[dict[str, Any]] = []
            _find_controls(
                desktop,
                0,
                max(2, min(args.max_depth, 10)),
                args.query,
                args.role,
                "",
                results,
                max(1, min(args.max_nodes, 80)),
            )
            print(json.dumps({"ok": True, "count": len(results), "controls": results}, ensure_ascii=False))
    except Exception as err:
        print(json.dumps({"ok": False, "error": f"{type(err).__name__}: {err}"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
