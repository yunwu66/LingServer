import json

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.fastmcp import FastMCP
from mcp.types import TextContent, ToolAnnotations

from oauth import RESOURCE, SCOPES


READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
CREATE_ONLY = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False)
MODIFY = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)


class LingMCP(FastMCP):
    async def call_tool(self, name, arguments):
        result = await super().call_tool(name, arguments)
        if not isinstance(result, tuple):
            return result
        blocks, structured = result
        if isinstance(structured, dict) and isinstance(structured.get("result"), list) and all(
            isinstance(block, TextContent) for block in blocks
        ):
            # Some clients keep just one text block. Keep the original output schema
            # and supply the entire array in that single fallback block.
            return [TextContent(type="text", text=json.dumps(structured["result"], ensure_ascii=False))], structured
        return result


def require(scope: str) -> str:
    token = get_access_token()
    required = set(SCOPES[: SCOPES.index(scope) + 1])
    if token is None or token.resource != RESOURCE or not required <= set(token.scopes):
        raise PermissionError(f"Missing required scope: {scope}")
    return token.client_id
