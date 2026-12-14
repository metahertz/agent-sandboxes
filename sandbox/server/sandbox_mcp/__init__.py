"""Self-built sandbox MCP server.

Serves /mcp for the project: the sandbox_* tools (file edit, code/bash exec,
markdown, context) implemented here, plus the browser_* tools forwarded to the
OSS @agent-infra/mcp-server-browser running alongside. Clean-room replacement
for the closed python-server in ghcr.io/agent-infra/sandbox.
"""
__version__ = "0.1.0"
