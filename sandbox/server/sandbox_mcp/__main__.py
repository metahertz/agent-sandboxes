"""Aggregating MCP server for the self-built sandbox.

Serves streamable HTTP at /mcp. Owns the sandbox_* tools (sandbox_tools.py) and
forwards browser_* tools to the OSS node browser MCP server running alongside,
over a single persistent upstream session so browser page state is preserved
across calls. The project sees one /mcp endpoint with AIO's tool contract.
"""
from __future__ import annotations

import asyncio
import contextlib
import os

import mcp.types as types
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.server.lowlevel import Server
from mcp.server.transport_security import TransportSecuritySettings
from starlette.responses import PlainTextResponse
from starlette.routing import Route

from sandbox_mcp import sandbox_tools

BROWSER_MCP_URL = os.environ.get("BROWSER_MCP_URL", "http://127.0.0.1:8102/mcp")
HOST = os.environ.get("SANDBOX_MCP_HOST", "127.0.0.1")
PORT = int(os.environ.get("SANDBOX_MCP_PORT", "8101"))

server = Server("sandbox")

_upstream: dict = {"session": None, "tools": [], "lock": asyncio.Lock()}
_SANDBOX_TOOLS = [types.Tool(**t) for t in sandbox_tools.tool_schemas()]


async def on_list_tools(ctx, params) -> types.ListToolsResult:
    return types.ListToolsResult(tools=_SANDBOX_TOOLS + list(_upstream["tools"]))


async def on_call_tool(ctx, params) -> types.CallToolResult:
    name = params.name
    args = params.arguments or {}
    if name in sandbox_tools.SANDBOX_TOOL_NAMES:
        text = await asyncio.to_thread(sandbox_tools.call, name, args)
        return types.CallToolResult(content=[types.TextContent(type="text", text=text)])
    session: ClientSession | None = _upstream["session"]
    if session is None:
        return types.CallToolResult(
            content=[types.TextContent(type="text", text="Error: browser MCP unavailable")],
            isError=True,
        )
    async with _upstream["lock"]:
        return await session.call_tool(name, args)  # same types.CallToolResult


server.add_request_handler("tools/list", types.PaginatedRequestParams, on_list_tools)
server.add_request_handler("tools/call", types.CallToolRequestParams, on_call_tool)


@contextlib.asynccontextmanager
async def _upstream_lifespan():
    """Hold one persistent session to the browser MCP for the server's life.

    Retries the connect so service start order (browser MCP may come up after
    this process) does not matter.
    """
    stack = contextlib.AsyncExitStack()
    for attempt in range(1, 61):
        try:
            read, write = await stack.enter_async_context(streamable_http_client(BROWSER_MCP_URL))
            session = await stack.enter_async_context(ClientSession(read, write))
            await session.initialize()
            tl = await session.list_tools()
            _upstream["session"] = session
            _upstream["tools"] = list(tl.tools)
            print(f"[sandbox-mcp] browser MCP connected: {len(tl.tools)} tools", flush=True)
            break
        except Exception as e:
            await stack.aclose()
            stack = contextlib.AsyncExitStack()
            if attempt == 60:
                print(f"[sandbox-mcp] browser MCP unavailable, serving sandbox_* only: {e}", flush=True)
                _upstream["session"] = None
                _upstream["tools"] = []
            else:
                await asyncio.sleep(1)
    try:
        yield
    finally:
        await stack.aclose()


async def healthz(_request):
    return PlainTextResponse("ok\n")


def build_app():
    # The server binds to loopback only and sits behind the authenticated
    # nginx gateway, which forwards Host: 127.0.0.1:8080. The SDK's DNS-
    # rebinding protection would reject that Host (expecting its own :8101),
    # returning 421. Disable it: the only reachable client is the gateway,
    # and auth is enforced there on the X-AIO-API-Key header.
    app = server.streamable_http_app(
        streamable_http_path="/mcp",
        host=HOST,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=False,
        ),
        max_request_body_size=256 * 1024 * 1024,
        custom_starlette_routes=[Route("/healthz", healthz)],
    )
    inner = app.router.lifespan_context

    @contextlib.asynccontextmanager
    async def combined(a):
        async with inner(a):
            async with _upstream_lifespan():
                yield

    app.router.lifespan_context = combined
    return app


def main() -> None:
    uvicorn.run(build_app(), host=HOST, port=PORT, log_level="warning")


if __name__ == "__main__":
    main()
