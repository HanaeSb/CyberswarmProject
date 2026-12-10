import asyncio
import sys
from pathlib import Path

OLD_DIR = Path(__file__).resolve().parent.parent / "old"


class ToolGateway:
    """Async wrapper around the old MCPServer (tools.py). Reuses all 7 tools."""

    def __init__(self):
        if str(OLD_DIR) not in sys.path:
            sys.path.insert(0, str(OLD_DIR))
        from MCPServer import MCPServer  # old/MCPServer.py
        self.server = MCPServer()

    async def call(self, tool: str, params: dict) -> dict:
        # tools are blocking (requests, nmap, sqlmap) -> run in a thread
        return await asyncio.to_thread(self.server.call_tool, tool, params)

    def describe(self, names: list) -> list:
        return [t for t in self.server.list_tools() if t["name"] in names]
