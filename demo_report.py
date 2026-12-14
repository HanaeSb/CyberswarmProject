"""Phase 7, step 3: the Reporting agent writes the final report (fake mode).

Target "webdb" (web app + MySQL port), and the web agent HALLUCINATES one extra
SQL injection. The team should confirm 2 findings and reject the lie, and the
report must contain ONLY the 2 confirmed findings (the lie goes to the
"checked but not confirmed" section).

Usage:
    python demo_report.py
"""
import asyncio
import json
import re

from core.bus import MessageBus
from core.evidence import EvidenceStore
from core.faults import FaultyLLM
from agents.base import Agent
from agents.web import WebSecurityAgent
from agents.network import NetworkAgent
from agents.validator import ValidatorAgent
from agents.reporting import ReportingAgent
from agents.coordinator import Coordinator
from demo_step3 import TARGET, FakeLLM, web_decides
from demo_network import NetGateway, recon_llm, network_decides, validator_tool, validator_judges


def reporting_writes(messages):
    """Fake report writer: a severity and a fix for each id it was given."""
    findings = []
    for fid, claim in re.findall(r'id (\w+): "([^"]+)"', messages[-1]["content"]):
        if "SQL injection" in claim:
            findings.append({"id": fid, "severity": "critical",
                             "remediation": "Use parameterized queries for the search."})
        else:
            findings.append({"id": fid, "severity": "medium",
                             "remediation": "Firewall port 3306 so only the app can reach it."})
    return {"action": "final", "findings": findings,
            "summary": f"{len(findings)} verified issue(s). Fix the SQL injection first."}


async def main():
    bus, store, gw = MessageBus(), EvidenceStore(), NetGateway("webdb")
    recon = Agent("recon", "Discover endpoints, open ports and exposed resources.",
                  ["nmap_ports"], bus, store, gw, recon_llm("webdb"))
    web = WebSecurityAgent(bus, store, gw, FaultyLLM(FakeLLM(
        [{"action": "tool", "tool": "sqlmap_checkup", "params": {"url": TARGET}},
         web_decides("sqli")]), "hallucinate"))
    network = NetworkAgent(bus, store, gw, FakeLLM(
        [{"action": "tool", "tool": "nmap_ports", "params": {"url": TARGET}}, network_decides]))
    validator = ValidatorAgent(bus, store, gw, FakeLLM([validator_tool, validator_judges],
                                                       repeat=True))
    reporting = ReportingAgent(bus, store, gw, FakeLLM([reporting_writes]))
    coordinator = Coordinator(bus, store, timeout=2, network="network", reporting="reporting")

    workers = [recon, web, network, validator, reporting]
    runners = [asyncio.create_task(a.run()) for a in workers]
    result = await coordinator.investigate(TARGET)
    await coordinator.stop([a.name for a in workers])
    await asyncio.gather(*runners)

    print("--- decisions ---")
    for d in result["findings"]:
        print(f"  [{d['decision'].upper()}] {d['claim']} (by {d['claimed_by']})")
    print(f"\n--- report written to {result.get('report_file')} ---")
    report = json.loads(open(result["report_file"]).read())
    print("summary:", report["summary"])
    for f in report["confirmed_findings"]:
        print(f"  CONFIRMED [{f['severity']}] {f['title']}")
        print(f"      found by {f['found_by']}, confirmed by {f['confirmed_by']}, "
              f"evidence: {f['evidence_tools']}")
        print(f"      fix: {f['remediation']}")
    for f in report["checked_but_not_confirmed"]:
        print(f"  not confirmed ({f['state']}): {f['title']}")


if __name__ == "__main__":
    asyncio.run(main())
