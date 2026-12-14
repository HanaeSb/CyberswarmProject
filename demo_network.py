"""Phase 7, step 1b: the Network agent joins the team (fake mode).

Two fake targets:
- webonly : a web app, nothing else open      -> only Web is needed
- webdb   : a web app + a MySQL database open  -> Web AND Network are needed
For each target we run the dynamic team (coordinator chooses) and the fixed team
(everyone is always called) and show who was called and what was decided.

Usage:
    python demo_network.py
"""
import asyncio
import re

from core.bus import MessageBus
from core.evidence import EvidenceStore
from agents.base import Agent
from agents.web import WebSecurityAgent
from agents.network import NetworkAgent
from agents.validator import ValidatorAgent
from agents.coordinator import Coordinator
from demo_step3 import TARGET, FakeLLM, FakeGateway, web_decides, validator_decides


class NetGateway(FakeGateway):
    """FakeGateway + a fake nmap: port 3000 always open, 3306 only in 'webdb'."""
    def __init__(self, scenario):
        super().__init__("sqli")          # the web app has its usual SQLi
        self.ports = [{"port": 3000, "service": "ppp?", "version": "unknown"}]
        if scenario == "webdb":
            self.ports.append({"port": 3306, "service": "mysql", "version": "MySQL 8.0.42"})

    async def call(self, tool, params):
        if tool == "nmap_ports":
            asked = params.get("ports")
            found = [p for p in self.ports if not asked or str(p["port"]) in str(asked).split(",")]
            return {"tool": "nmap_ports", "status": "completed",
                    "num_open_ports": len(found), "open_ports": found}
        return await super().call(tool, params)


def recon_llm(scenario):
    claims = ["Endpoint /rest/products/search is exposed"]
    if scenario == "webdb":
        claims.append("Port 3306 (mysql) is open")
    return FakeLLM([{"action": "tool", "tool": "nmap_ports", "params": {"url": TARGET}},
                    {"action": "final", "summary": "mapped the target", "claims": claims}])


def network_decides(messages):
    """Fake network brain: reports a database port if nmap shows one."""
    last = messages[-1]["content"]
    if '"port": 3306' in last:
        return {"action": "final", "summary": "database reachable from outside",
                "claims": ["Port 3306 (mysql, MySQL 8.0.42) is open"]}
    return {"action": "final", "summary": "only the web app is exposed", "claims": []}


def validator_tool(messages):
    """Fake validator: a port claim -> re-scan that port; a web claim -> sqlmap it."""
    task = messages[1]["content"]
    port = re.search(r"Port (\d+)", task)
    if port:
        return {"action": "tool", "tool": "nmap_ports",
                "params": {"url": TARGET, "ports": port.group(1)}}
    m = re.search(r"on (/[^\s\"]+)", task)
    return {"action": "tool", "tool": "sqlmap_endpoint",
            "params": {"url": TARGET + (m.group(1) if m else ""), "param": "q"}}


def validator_judges(messages):
    last = messages[-1]["content"]
    if '"open_ports"' in last:      # answer to a port re-scan
        if '"num_open_ports": 0' in last:
            return {"action": "final", "verdict": "rejected", "confidence": 0.9,
                    "summary": "the port is closed in my own scan"}
        return {"action": "final", "verdict": "confirmed", "confidence": 0.9,
                "summary": "my own nmap scan shows the port open"}
    return validator_decides(messages)


async def run(scenario, dynamic):
    bus, store, gw = MessageBus(), EvidenceStore(), NetGateway(scenario)
    recon = Agent("recon", "Discover endpoints, open ports and exposed resources.",
                  ["validate_scope", "discover", "nmap_ports"], bus, store, gw, recon_llm(scenario))
    web = WebSecurityAgent(bus, store, gw, FakeLLM(
        [{"action": "tool", "tool": "sqlmap_checkup", "params": {"url": TARGET}},
         web_decides("sqli")]))
    network = NetworkAgent(bus, store, gw, FakeLLM(
        [{"action": "tool", "tool": "nmap_ports", "params": {"url": TARGET}}, network_decides]))
    validator = ValidatorAgent(bus, store, gw, FakeLLM([validator_tool, validator_judges],
                                                       repeat=True))
    coordinator = Coordinator(bus, store, timeout=2, dynamic=dynamic, network="network")

    workers = [recon, web, network, validator]
    runners = [asyncio.create_task(a.run()) for a in workers]
    report = await coordinator.investigate(TARGET)
    await coordinator.stop([a.name for a in workers])
    await asyncio.gather(*runners)

    print(f"\n=== target: {scenario} | team: {'dynamic' if dynamic else 'fixed'} ===")
    for sel in report["selection"]:
        print(f"  {sel['skill']:<8} {'CALLED' if sel['selected'] else 'skipped':<8} "
              f"{sel['agent']:<8} ({sel['why']})")
    for d in report["findings"]:
        print(f"  [{d['decision'].upper()}] {d['claim']} (by {d['claimed_by']})")
    used = [a.name for a in (web, network) if a.llm.calls > 0]
    print(f"  specialists that worked: {used} | messages: {len(bus.log)}")


async def main():
    for scenario in ("webonly", "webdb"):
        for dynamic in (True, False):
            await run(scenario, dynamic)


if __name__ == "__main__":
    asyncio.run(main())
