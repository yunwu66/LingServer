"""MCP result and schema adapters shared by the cloud service builds."""

from __future__ import annotations

import base64
import json
from collections.abc import Iterable
from typing import Any

from mcp import types as mt


def compact_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _object(value: Any) -> dict:
    return value if isinstance(value, dict) else {"result": value}


def make_tool_result(
    payload: Any,
    *,
    images: Iterable[tuple[bytes, str]] | None = None,
    is_error: bool = False,
) -> mt.CallToolResult:
    body = _object(payload)
    return mt.CallToolResult(
        structuredContent=body,
        isError=is_error,
        content=[
            mt.TextContent(type="text", text=compact_json(body)),
            *(
                mt.ImageContent(
                    type="image",
                    data=base64.b64encode(raw).decode("ascii"),
                    mimeType=mime,
                )
                for raw, mime in images or ()
            ),
        ],
    )


def make_error_result(
    code: str, message: str, *, extra: dict | None = None
) -> mt.CallToolResult:
    return make_tool_result(
        {**(extra or {}), "ok": False, "error": code, "message": message}, is_error=True
    )


def normalize_call_result(
    result: mt.CallToolResult, *, wrap_top_level_content: bool = False
) -> mt.CallToolResult:
    """Normalize legacy text-only responses without changing cached input or nontext blocks."""
    body = result.structuredContent
    blocks = list(result.content)
    indexes = [i for i, block in enumerate(blocks) if isinstance(block, mt.TextContent)]
    if body is None and indexes:
        value = blocks[indexes[0]].text
        try:
            body = _object(json.loads(value, parse_constant=_reject_constant))
        except (ValueError, RecursionError):
            body = _object(value)
    if body is None:
        return result
    if wrap_top_level_content and "content" in body:
        body = {"result": body}
        text = compact_json(body)
        if indexes:
            i = indexes[0]
            blocks[i] = blocks[i].model_copy(update={"text": text})
        else:
            blocks.insert(0, mt.TextContent(type="text", text=text))
    return result.model_copy(update={"structuredContent": body, "content": blocks})


def _reject_constant(value: str):
    raise ValueError(value)


def sanitize_tool_schema(tool: mt.Tool, *, client_family: str) -> mt.Tool:
    """Only strip incompatible output schemas. Never mutate the shared catalog."""
    schema = tool.outputSchema or {}
    props = schema.get("properties")
    if (
        isinstance(props, dict)
        and set(props) == {"result"}
        and isinstance(props["result"], dict)
    ):
        item = props["result"]
        if item.get("type") == "string" or (
            item.get("type") == "array" and not item.get("items")
        ):
            return tool.model_copy(update={"outputSchema": None})
    if client_family == "chatgpt":
        return tool.model_copy(update={"outputSchema": None})
    return tool
