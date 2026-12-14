"""Phase 7, step 2: the Vulnerability agent joins the team (fake mode).

Two fake targets, both with an SSH server on port 22:
- oldssh : OpenSSH 9.6p1  -> inside the range of CVE-2024-6387 (8.5p1 <= v < 9.8p1)
- newssh : OpenSSH 9.8p1  -> the fixed version, no known CVE in our list
Flow: recon -> Network (finds the version) -> Vulnerability (checks it against
data/known_vulns.json) -> validator (re-reads the version itself + re-checks the CVE).

Usage:
    python demo_vuln.py
"""
import asyncio
import re

from core.bus import MessageBus
from core.evidence import EvidenceStore
from core.gateway import cve_lookup
from agents.base import Agent
from agents.network import NetworkAgent
from agents.vulnerability import VulnerabilityAgent
from agents.validator import ValidatorAgent
from agents.coordinator import Coordinator
from demo_step3 import TARGET, FakeLLM

SSH_VERSION = {"oldssh": "OpenSSH 9.6p1", "newssh": "OpenSSH 9.8p1"}


class SshGateway:
    """Fake nmap (port 22 with the scenario's SSH version) + the REAL offline cve_lookup."""
    def __init__(self, scenario):
        self.ports = [{"port": 22, "service": "ssh", "version": SSH_VERSION[scenario]}]

    async def call(self, tool, params):
        if tool == "nmap_ports":
            asked = params.get("ports")
            found = [p for p in self.ports if not asked or str(p["port"]) in str(asked).split(",")]
            return {"tool": "nmap_ports", "status": "completed",
                    "num_open_ports": len(found), "open_ports": found}
        if tool == "cve_lookup":
            return cve_lookup(params.get("product", ""), params.get("version", ""))
        return {"tool": tool, "status": "completed"}

    def describe(self, names):
        return [{"name": n, "description": "fake tool"} for n in names]


def network_decides(messages):
    m = re.search(r'"version": "([^"]+)"', messages[-1]["content"])
    return {"action": "final", "summary": "ssh exposed",
            "claims": [f"Port 22 (ssh, {m.group(1)}) is open"] if m else []}


def vuln_tool(messages):
    """Fake vulnerability brain: read product + version from the findings, look them up."""
    m = re.search(r"\((ssh), (\w+) ([\w.]+)\)", messages[1]["content"])
    return {"action": "tool", "tool": "cve_lookup",
            "params": {"product": m.group(2), "version": m.group(3)}}


def vuln_decides(messages):
    last = messages[-1]["content"]
    cves = re.findall(r'"cve": "([^"]+)"', last)
    product = re.search(r'"product": "([^"]+)"', last).group(1)
    version = re.search(r'"version_checked": "([^"]+)"', last)
    claims = [f"{product} {version.group(1)} on port 22 is affected by {c}" for c in cves]
    return {"action": "final", "summary": f"{len(cves)} known CVE(s)", "claims": claims}


def validator_tool(messages):
    """Step 1: re-read the real version on the port named in the claim."""
    port = re.search(r"port (\d+)", messages[1]["content"], re.I)
    return {"action": "tool", "tool": "nmap_ports",
            "params": {"url": TARGET, "ports": port.group(1) if port else "22"}}


def validator_lookup(messages):
    """Step 2 (CVE claims only): look up the version it read itself."""
    if "CVE-" not in messages[1]["content"]:
        return {"action": "final", "verdict": "confirmed", "confidence": 0.9,
                "summary": "my own scan shows the port open"}
    version = re.search(r'"version": "(\w+) ([\w.]+)"', messages[-1]["content"])
    return {"action": "tool", "tool": "cve_lookup",
            "params": {"product": version.group(1), "version": version.group(2)}}


def validator_judges(messages):
    claim_cve = re.search(r"(CVE-\d+-\d+)", messages[1]["content"]).group(1)
    if claim_cve in messages[-1]["content"]:
        return {"action": "final", "verdict": "confirmed", "confidence": 0.9,
                "summary": f"the version I read myself is affected by {claim_cve}"}
    return {"action": "final", "verdict": "rejected", "confidence": 0.9,
            "summary": f"the real version is not affected by {claim_cve}"}


class ValidatorBrain(FakeLLM):
    """Port claims take 2 steps (scan, decide); CVE claims take 3 (scan, lookup, decide)."""
    def __init__(self):
        super().__init__([])

    async def chat(self, messages):
        self.calls += 1
        n_obs = sum(1 for m in messages if m["content"].startswith("Observation:"))
        step = [validator_tool, validator_lookup, validator_judges][n_obs](messages)
        import json
        return json.dumps(step)


async def run(scenario):
    bus, store, gw = MessageBus(), EvidenceStore(), SshGateway(scenario)
    recon = Agent("recon", "Discover endpoints, open ports and exposed resources.",
                  ["nmap_ports"], bus, store, gw, FakeLLM([
                      {"action": "tool", "tool": "nmap_ports", "params": {"url": TARGET}},
                      {"action": "final", "summary": "mapped", "claims": ["Port 22 (ssh) is open"]}]))
    network = NetworkAgent(bus, store, gw, FakeLLM(
        [{"action": "tool", "tool": "nmap_ports", "params": {"url": TARGET}}, network_decides]))
    vuln = VulnerabilityAgent(bus, store, gw, FakeLLM([vuln_tool, vuln_decides]))
    validator = ValidatorAgent(bus, store, gw, ValidatorBrain())
    coordinator = Coordinator(bus, store, timeout=2, network="network",
                              vulnerability="vulnerability")

    workers = [recon, network, vuln, validator]
    runners = [asyncio.create_task(a.run()) for a in workers]
    report = await coordinator.investigate(TARGET)
    await coordinator.stop([a.name for a in workers])
    await asyncio.gather(*runners)

    print(f"\n=== target: {scenario} ({SSH_VERSION[scenario]}) ===")
    for d in report["findings"]:
        print(f"  [{d['decision'].upper()}] {d['claim']} (by {d['claimed_by']})")
        print(f"      reason: {d['reason']}")


async def main():
    for scenario in ("oldssh", "newssh"):
        await run(scenario)


if __name__ == "__main__":
    asyncio.run(main())
