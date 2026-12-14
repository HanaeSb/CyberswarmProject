"""Phase 7, step 4: the Remediation agent (spec section 8).

Fake mode (seconds, no Docker, no Ollama). Target "webdb": the team confirms
the SQL injection and the open MySQL port, then the Remediation agent acts:
  good    : it picks the good fix (parameterized query)      -> fixed
  bad     : it picks a bad fix (turn the search off)          -> fails: app broken
  denied  : the human says no                                 -> not applied
The MySQL port always gets a MANUAL fix (it is not tried automatically).

Real mode: a real throwaway copy of Juice Shop in Docker (port 3001), the real
fix, real sqlmap re-test and real health check. The LLM choices are scripted
(no Ollama) so that we test the MACHINERY. Needs port 3001 in old/scope.json.

Usage:
    python demo_remediation.py               (fake, the 3 scenarios)
    python demo_remediation.py real          (real, good fix)
    python demo_remediation.py real bad      (real, bad fix)
"""
import asyncio
import re
import sys

from core.bus import MessageBus
from core.evidence import EvidenceStore
from agents.base import Agent
from agents.web import WebSecurityAgent
from agents.network import NetworkAgent
from agents.validator import ValidatorAgent
from agents.remediation import RemediationAgent, auto_approve
from agents.coordinator import Coordinator
from demo_step3 import TARGET, FakeLLM, web_decides, validator_decides
from demo_network import NetGateway, recon_llm, network_decides, validator_judges

SANDBOX = "http://localhost:3001"


class RemGateway(NetGateway):
    """NetGateway + a fake throwaway copy of the app on port 3001."""
    def __init__(self):
        super().__init__("webdb")
        self.fix = None   # which fix was applied to the copy

    async def call(self, tool, params):
        if tool == "sandbox_create":
            return {"tool": tool, "status": "completed", "sandbox_url": SANDBOX}
        if tool == "sandbox_apply":
            self.fix = params["fix"]
            return {"tool": tool, "status": "completed", "fix": self.fix}
        if tool == "health_check":
            search_ok = self.fix != "disable_search"
            return {"tool": tool, "status": "completed", "app_ok": search_ok,
                    "checks": [{"check": "home page answers", "ok": True},
                               {"check": "search 'apple' returns products", "ok": search_ok}]}
        if tool == "sqlmap_endpoint" and params.get("url", "").startswith(SANDBOX):
            if self.fix == "disable_search":   # search returns nothing: nothing to compare
                return {"tool": tool, "status": "inconclusive", "vulnerable": False}
            return {"tool": tool, "status": "completed", "vulnerable": self.fix is None}
        return await super().call(tool, params)


def validator_tool(messages):
    """Fake validator: re-tests on the target NAMED IN ITS TASK (the lab, or the copy)."""
    task = messages[1]["content"]
    target = re.search(r"Target: (\S+)", task).group(1)
    port = re.search(r"Port (\d+)", task)
    if port:
        return {"action": "tool", "tool": "nmap_ports",
                "params": {"url": target, "ports": port.group(1)}}
    m = re.search(r"on (/[^\s\"]+)", task)
    return {"action": "tool", "tool": "sqlmap_endpoint",
            "params": {"url": target + (m.group(1) if m else ""), "param": "q"}}


def remediation_llm(sqli_fix):
    """Fake remediation brain: sqli_fix for the SQL injection, close_port for the port."""
    def choose(messages):
        fixes = []
        for fid, claim in re.findall(r'id (\w+): "([^"]+)"', messages[-1]["content"]):
            fix = sqli_fix if "SQL injection" in claim else "close_port"
            fixes.append({"id": fid, "fix": fix, "why": "scripted choice"})
        return {"action": "final", "fixes": fixes}
    return FakeLLM([choose])


async def says_no(plan):
    return False


def show(fixes, store):
    for f in fixes:
        print(f"  - {f['claim']}")
        print(f"      fix: {f['fix']} | status: {f['status'].upper()}")
        if "retest" in f:
            print(f"      re-test by validator on the copy: {f['retest']} | "
                  f"app still works: {f['app_ok']}")
    tried = [f for f in fixes if "retest" in f]
    if tried:
        ok = sum(f["status"] == "fixed" for f in tried)
        print(f"  remediation success rate: {ok}/{len(tried)}")


async def fake_run(scenario):
    bus, store, gw = MessageBus(), EvidenceStore(), RemGateway()
    recon = Agent("recon", "Discover endpoints, open ports and exposed resources.",
                  ["nmap_ports"], bus, store, gw, recon_llm("webdb"))
    web = WebSecurityAgent(bus, store, gw, FakeLLM(
        [{"action": "tool", "tool": "sqlmap_checkup", "params": {"url": TARGET}},
         web_decides("sqli")]))
    network = NetworkAgent(bus, store, gw, FakeLLM(
        [{"action": "tool", "tool": "nmap_ports", "params": {"url": TARGET}}, network_decides]))
    validator = ValidatorAgent(bus, store, gw, FakeLLM([validator_tool, validator_judges],
                                                       repeat=True))
    remediation = RemediationAgent(
        bus, store, gw,
        remediation_llm("disable_search" if scenario == "bad" else "parameterize_search"),
        approve=says_no if scenario == "denied" else auto_approve)
    coordinator = Coordinator(bus, store, timeout=2, network="network",
                              remediation="remediation")

    workers = [recon, web, network, validator, remediation]
    runners = [asyncio.create_task(a.run()) for a in workers]
    report = await coordinator.investigate(TARGET)
    await coordinator.stop([a.name for a in workers])
    await asyncio.gather(*runners)

    print(f"\n=== scenario: {scenario} ===")
    print("  confirmed:", [d["claim"] for d in report["findings"]
                           if d["decision"] == "confirmed"])
    show(report["remediation"], store)


async def real_run(fix):
    """Only the remediation part, on real Docker + sqlmap. The SQL injection was
    already confirmed on the lab in Phase 6, so we start from that decision."""
    from core.gateway import ToolGateway
    bus, store, gw = MessageBus(), EvidenceStore(), ToolGateway()
    claim = "SQL injection on /rest/products/search (parameter q)"
    finding = store.add_hypothesis(claim, "web", [])
    store.add_verdict(finding.id, "coordinator", "confirmed", "confirmed in Phase 6 real runs")

    validator = ValidatorAgent(bus, store, gw, FakeLLM([validator_tool, validator_decides],
                                                       repeat=True))
    remediation = RemediationAgent(bus, store, gw, remediation_llm(fix))
    coordinator = Coordinator(bus, store, timeout=900, remediation="remediation")
    coordinator.decisions = [{"finding_id": finding.id, "claim": claim,
                              "decision": "confirmed"}]
    runners = [asyncio.create_task(a.run()) for a in (validator, remediation)]
    fixes = await coordinator.remediate(TARGET)
    await coordinator.stop(["validator", "remediation"])
    await asyncio.gather(*runners)

    print(f"\n=== real remediation, fix: {fix} ===")
    show(fixes, store)
    for f in fixes:
        for c in f.get("health", []):
            print(f"      health: {c['check']}: {'OK' if c['ok'] else 'FAILED'}")
        if f.get("error"):
            print("      error:", f["error"])
    print("\nThe copy is still running on port 3001. Remove it with: "
          "docker rm -f cyberswarm-sandbox")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "real":
        asyncio.run(real_run("disable_search" if len(sys.argv) > 2 and sys.argv[2] == "bad"
                             else "parameterize_search"))
    else:
        for s in ("good", "bad", "denied"):
            asyncio.run(fake_run(s))
