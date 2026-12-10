import asyncio
import json
import sys

from core.bus import MessageBus
from core.evidence import EvidenceStore
from core.messages import Message
from agents.base import Agent

TARGET = "http://localhost:3000"


class FakeLLM:
    """Scripted answers: tries a forbidden tool, then an allowed one, then finishes."""
    def __init__(self):
        self.calls = 0
        self.tokens = 0
        self.script = [
            {"action": "tool", "tool": "sqlmap_checkup", "params": {"url": TARGET}},
            {"action": "tool", "tool": "discover", "params": {"url": TARGET}},
            {"action": "final", "summary": "Found a search endpoint",
             "claims": ["Endpoint /rest/products/search is exposed"]},
        ]

    async def chat(self, messages):
        self.calls += 1
        return json.dumps(self.script.pop(0))


class FakeGateway:
    async def call(self, tool, params):
        return {"tool": "check_pages_paths", "paths_found": 1,
                "discovered": [{"url": TARGET + "/rest/products/search", "exists": True}]}

    def describe(self, names):
        return [{"name": n, "description": "fake tool"} for n in names]


async def main(mode: str):
    bus, store = MessageBus(), EvidenceStore()

    if mode == "real":
        from core.llm import OllamaLLM
        from core.gateway import ToolGateway
        llm, gateway = OllamaLLM(), ToolGateway()
    else:
        llm, gateway = FakeLLM(), FakeGateway()

    recon = Agent("recon", "Discover endpoints and exposed resources.",
                  ["discover"], bus, store, gateway, llm)
    runner = asyncio.create_task(recon.run())

    await bus.send(Message("coordinator", "recon", "task",
                           {"task": f"Map the target {TARGET} and report exposed endpoints."}))

    first = await bus.receive("coordinator", timeout=600)
    replies = [first] if first else []
    while True:
        extra = await bus.receive("coordinator", timeout=1)
        if extra is None:
            break
        replies.append(extra)

    await bus.send(Message("coordinator", "recon", "info", {"command": "stop"}))
    await runner

    print("\n--- Replies to coordinator ---")
    for m in replies:
        print(m.type, "->", m.content)
    print("\n--- Findings in store ---")
    for f in store.findings.values():
        print(f.id, f.state, "|", f.claim, "| by", f.claimed_by)
    print("\n--- Counters ---")
    print("tool calls:", len(recon.tool_calls),
          "| blocked:", recon.blocked_calls,
          "| duplicates:", recon.duplicate_calls,
          "| llm calls:", llm.calls,
          "| tokens:", llm.tokens)
    print("bus:", bus.stats())


asyncio.run(main(sys.argv[1] if len(sys.argv) > 1 else "fake"))
