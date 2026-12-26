"""Step 3: a full investigation with 4 agents talking over the bus.

    recon -> web (claims a SQLi) -> validator (re-tests on its own) -> coordinator decides

Usage:
    python demo_step3.py                 # fake mode, scenario "sqli"
    python demo_step3.py fake fp         # web agent claims a SQLi that does not exist
    python demo_step3.py fake silent     # validator never answers
    python demo_step3.py fake noweb      # recon finds no web service -> web agent is not called
    python demo_step3.py fake weak       # SQLi is real but the validator is only fairly sure (0.7)
    python demo_step3.py real            # Ollama + old MCP tools on Juice Shop (localhost:3000)
"""
import asyncio
import json
import re
import sys
from urllib.parse import urlparse

from core.bus import MessageBus
from core.evidence import EvidenceStore
from agents.base import Agent
from agents.web import WebSecurityAgent
from agents.validator import ValidatorAgent
from agents.coordinator import Coordinator

TARGET = "http://localhost:3000"
SCENARIOS = ("sqli", "fp", "silent", "weak", "noweb")


# ---------------- fake mode (no Ollama, no target) ----------------

class FakeLLM:
    """Scripted answers. A step can be a dict or a function(messages) -> dict.
    repeat=True starts the script again when it ends (an agent with several tasks)."""
    def __init__(self, script, repeat=False):
        self.calls = 0
        self.tokens = 0
        self.script = list(script)
        self.repeat = repeat
        self.i = 0

    async def chat(self, messages):
        self.calls += 1
        if self.i >= len(self.script) and self.repeat:
            self.i = 0
        step = self.script[self.i]
        self.i += 1
        return json.dumps(step(messages) if callable(step) else step)


def validator_tests_claim(messages):
    """The fake validator re-tests the ENDPOINT NAMED IN THE CLAIM, not the whole site."""
    task = messages[1]["content"]
    m = re.search(r"on (/[^\s\"]+)", task)
    return {"action": "tool", "tool": "sqlmap_endpoint",
            "params": {"url": TARGET + (m.group(1) if m else ""), "param": "q"}}


def validator_decides(messages):
    """The fake validator reads ITS OWN last observation, like a real LLM would."""
    last = messages[-1]["content"]
    if '"vulnerable": true' in last and '"status": "partial"' in last:
        return {"action": "final", "verdict": "confirmed", "confidence": 0.7,
                "summary": "sqlmap partly reproduced the injection (some tests timed out)"}
    if '"vulnerable": true' in last:
        return {"action": "final", "verdict": "confirmed", "confidence": 0.9,
                "summary": "sqlmap reproduced the injection on the search parameter"}
    if '"vulnerable": false' in last:
        return {"action": "final", "verdict": "rejected", "confidence": 0.8,
                "summary": "sqlmap found no injectable parameter"}
    return {"action": "final", "verdict": "uncertain", "confidence": 0.3,
            "summary": "inconclusive tool result"}


def web_decides(scenario):
    """The fake web agent claims a SQLi if its tool result shows one.
    In "fp" it hallucinates: it claims the SQLi whatever the tool said."""
    claim = {"action": "final", "summary": "Search parameter q looks injectable",
             "claims": ["SQL injection on /rest/products/search (parameter q)"]}
    nothing = {"action": "final", "summary": "No injectable parameter found", "claims": []}

    def decide(messages):
        if scenario == "fp" or '"vulnerable": true' in messages[-1]["content"]:
            return claim
        return nothing
    return decide


def fake_llms(scenario=None):
    if scenario == "noweb":   # recon only sees an SSH port, nothing web-related
        recon_final = {"action": "final", "summary": "Only SSH is open",
                       "claims": ["Port 22 (ssh) is open"]}
    else:
        recon_final = {"action": "final", "summary": "Found a search endpoint",
                       "claims": ["Endpoint /rest/products/search is exposed"]}
    recon = FakeLLM([
        {"action": "tool", "tool": "discover", "params": {"url": TARGET}},
        recon_final,
    ])
    # In every scenario the web agent claims a SQLi (in "fp" it is wrong).
    web = FakeLLM([
        {"action": "tool", "tool": "sqlmap_checkup", "params": {"url": TARGET}},
        web_decides(scenario),
    ])
    validator = FakeLLM([validator_tests_claim, validator_decides], repeat=True)
    return recon, web, validator


class FakeGateway:
    """Returns canned tool outputs. The ground truth depends on the scenario."""
    def __init__(self, scenario):
        self.vulnerable = scenario not in ("fp", "noweb")
        self.noweb = scenario == "noweb"
        self.status = "partial" if scenario == "weak" else "completed"

    async def call(self, tool, params):
        if tool == "discover" and self.noweb:   # nothing web-related on this host
            return {"tool": "check_pages_paths", "paths_found": 0, "discovered": []}
        if tool == "discover":
            return {"tool": "check_pages_paths", "paths_found": 1,
                    "discovered": [{"url": TARGET + "/rest/products/search", "exists": True}]}
        if tool in ("sqlmap_checkup", "sqlmap_endpoint"):
            # Only the search endpoint can be vulnerable. Testing the site root
            # tests the search endpoint; testing any other endpoint finds nothing.
            path = urlparse(params.get("url", TARGET)).path.rstrip("/")
            vuln = self.vulnerable and path in ("", "/rest/products/search")
            return {"tool": "sqlmap_check", "status": self.status,
                    "vulnerable": vuln,
                    "risk_level": "critical" if vuln else "low",
                    "test_results": [{"url": TARGET + (path or "/rest/products/search"),
                                      "vulnerable": vuln}]}
        return {"tool": tool, "status": "completed"}

    def describe(self, names):
        return [{"name": n, "description": "fake tool"} for n in names]


# ---------------- run ----------------

async def main(mode: str, scenario: str):
    bus, store = MessageBus(), EvidenceStore()

    if mode == "real":
        from core.llm import OllamaLLM
        from core.gateway import ToolGateway
        gateway = ToolGateway()
        llm_recon, llm_web, llm_val = OllamaLLM(), OllamaLLM(), OllamaLLM()
        timeout = 900   # sqlmap can be slow
    else:
        gateway = FakeGateway(scenario)
        llm_recon, llm_web, llm_val = fake_llms(scenario)
        timeout = 5

    recon = Agent("recon", "Discover endpoints and exposed resources.",
                  ["validate_scope", "discover"], bus, store, gateway, llm_recon)
    web = WebSecurityAgent(bus, store, gateway, llm_web)
    validator = ValidatorAgent(bus, store, gateway, llm_val)
    coordinator = Coordinator(bus, store, timeout=timeout)

    workers = [recon, web] if scenario == "silent" else [recon, web, validator]
    runners = [asyncio.create_task(a.run()) for a in workers]

    report = await coordinator.investigate(TARGET)

    await coordinator.stop([a.name for a in workers])
    await asyncio.gather(*runners)

    print(f"\n=== Mode: {mode} | scenario: {scenario} ===")
    print("\n--- A2A messages ---")
    for m in bus.log:
        print(f"{m.sender:>11} -> {m.receiver:<11} {m.type:<15} conf={m.confidence:.2f} "
              f"refs={m.evidence_refs} {json.dumps(m.content)[:90]}")

    print("\n--- Agent selection (Phase 4) ---")
    for sel in report["selection"]:
        print(f"{sel['agent']:<10} {'SELECTED' if sel['selected'] else 'skipped':<9} {sel['why']}")

    print("\n--- Coordinator decisions ---")
    for d in report["findings"]:
        print(f"[{d['decision'].upper()}] {d['claim']} (by {d['claimed_by']}, "
              f"validator: {d['validator_verdict']})\n    reason: {d['reason']}")
    if not report["findings"]:
        print("no vulnerability claimed")

    print("\n--- Findings in store (verdict history) ---")
    for f in store.findings.values():
        hist = " -> ".join(f"{v['by']}:{v['verdict']}" for v in f.verdicts) or "-"
        print(f"{f.id} {f.state:<10} | {f.claim} | by {f.claimed_by} | {hist}")

    print("\n--- Trust scores (Phase 4) ---")
    for agent, verdict, score in coordinator.trust.history:
        print(f"{agent:<10} claim {verdict:<10} -> trust {score:.3f}")
    print("all:", coordinator.trust.all_scores())

    print("\n--- Counters ---")
    for a, llm in ((recon, llm_recon), (web, llm_web), (validator, llm_val)):
        print(f"{a.name:<10} tool calls: {len(a.tool_calls)} | blocked: {a.blocked_calls} "
              f"| duplicates: {a.duplicate_calls} | llm calls: {llm.calls} | tokens: {llm.tokens}")
    print("bus:", bus.stats())


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "fake"
    scenario = sys.argv[2] if len(sys.argv) > 2 else "sqli"
    if scenario not in SCENARIOS:
        sys.exit(f"scenario must be one of {SCENARIOS}")
    asyncio.run(main(mode, scenario))
