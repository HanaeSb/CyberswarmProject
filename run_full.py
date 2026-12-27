"""Step 1, Part B: ONE full real investigation with the whole team.

All 8 agents work together on the real Juice Shop (http://localhost:3000):
  recon -> coordinator chooses web / network -> vulnerability (CVE check of the
  versions found) -> validator re-tests every claim -> coordinator decides and
  updates trust -> remediation proposes a fix, YOU approve it, it is tested on a
  throwaway copy -> reporting writes the JSON + PDF report.

Everything is saved in results/full_<date>_<time>.json (decisions, fixes, cost per
agent, every A2A message, every tool call): this file will feed the dashboard.

Usage:
    python run_full.py                 Ollama (qwen2.5:7b), you approve fixes (y/n)
    python run_full.py --auto          same, the fix approval is simulated (logged)
    python run_full.py --model NAME    another Ollama model
    python run_full.py --provider groq cloud models, very fast (needs GROQ_API_KEY)
    python run_full.py --provider groq --model llama-3.1-8b-instant   pick the model
    python run_full.py --scripted      no Ollama: scripted brains + REAL tools
                                       (a quick check that all the plumbing works)

Needs: Docker + Juice Shop running, port 3001 in old/scope.json, and (not
--scripted) Ollama running with the model pulled. Expect 15-25 min with Ollama.
"""
import argparse
import asyncio
import json
import time
from datetime import datetime
from pathlib import Path

from core.bus import MessageBus
from core.evidence import EvidenceStore
from core.gateway import ToolGateway
from core.trust import TrustTracker
from agents.base import Agent
from agents.web import WebSecurityAgent
from agents.network import NetworkAgent
from agents.vulnerability import VulnerabilityAgent
from agents.validator import ValidatorAgent
from agents.remediation import RemediationAgent, auto_approve, ask_in_terminal
from agents.reporting import ReportingAgent
from agents.coordinator import Coordinator

DEFAULT_TARGET = "http://localhost:3000"
RESULTS_DIR = Path("results")
RECON_ROLE = ("Map the target: use crawl to explore the web app and list its pages, forms "
              "and parameters, and nmap_ports to find open ports. Each claim is ONE exposed endpoint or ONE open port, e.g. "
              "'Endpoint /rest/products/search is exposed' or 'Port 3306 (mysql) is open'. "
              "Call each tool at most once, then give your final answer.")


DEFAULT_GROQ_MODEL = "llama-3.3-70b-versatile"


def make_llms(args):
    """One LLM object per agent, so that we can measure the cost of each agent."""
    names = ["recon", "web", "network", "vulnerability", "validator",
             "remediation", "reporting"]
    if args.scripted:
        from scripted_brains import scripted_llms
        return scripted_llms()
    if getattr(args, "provider", "ollama") == "groq":
        from core.llm import GroqLLM
        # if the user did not pick a model, use a sensible Groq default (the
        # --model default is an Ollama name that Groq would not recognise)
        model = DEFAULT_GROQ_MODEL if args.model == "qwen2.5:7b" else args.model
        print(f"[LLM] provider: Groq | model: {model}")
        return {n: GroqLLM(model=model) for n in names}
    from core.llm import OllamaLLM
    return {n: OllamaLLM(model=args.model) for n in names}


def summary_of(obs_id, obs):
    raw = obs["raw"] if isinstance(obs["raw"], dict) else {}
    return {"id": obs_id, "agent": obs["agent"], "tool": obs["tool"],
            "timestamp": obs["timestamp"], "status": raw.get("status"),
            "vulnerable": raw.get("vulnerable"), "url": raw.get("url")}


async def main(args):
    TARGET = args.target
    bus, store, gateway, trust = MessageBus(), EvidenceStore(), ToolGateway(), TrustTracker()
    llms = make_llms(args)
    approve = auto_approve if (args.auto or args.scripted) else ask_in_terminal

    if args.known_endpoints:
        gateway.discovery = "known"   # comparison: use the built-in list of vulnerable URLs
    recon = Agent("recon", RECON_ROLE, ["validate_scope", "discover", "crawl", "nmap_ports"],
                  bus, store, gateway, llms["recon"], max_steps=4)
    workers = [
        recon,
        WebSecurityAgent(bus, store, gateway, llms["web"]),
        NetworkAgent(bus, store, gateway, llms["network"]),
        VulnerabilityAgent(bus, store, gateway, llms["vulnerability"]),
        ValidatorAgent(bus, store, gateway, llms["validator"], max_steps=5),
        RemediationAgent(bus, store, gateway, llms["remediation"], approve=approve),
        ReportingAgent(bus, store, gateway, llms["reporting"]),
    ]
    coordinator = Coordinator(bus, store, timeout=1800, trust=trust, network="network",
                              vulnerability="vulnerability", reporting="reporting",
                              remediation="remediation")

    if args.scripted:
        brain = "scripted"
    elif getattr(args, "provider", "ollama") == "groq":
        brain = "groq:" + (DEFAULT_GROQ_MODEL if args.model == "qwen2.5:7b" else args.model)
    else:
        brain = "ollama:" + args.model
    print(f"=== full run on {TARGET} | brains: {brain} | approval: {approve.__name__} ===")
    start = time.perf_counter()
    runners = [asyncio.create_task(a.run()) for a in workers]
    try:
        report = await coordinator.investigate(TARGET)
    finally:
        await coordinator.stop([a.name for a in workers])
        await asyncio.gather(*runners)
    seconds = round(time.perf_counter() - start, 1)

    # ---------- what happened ----------
    print("\n--- 1. agents chosen by the coordinator ---")
    for s in report["selection"]:
        print(f"  {s['skill']:<8} {'CALLED' if s['selected'] else 'skipped':<8} "
              f"{s['agent']:<8} ({s['why']})")
    print("\n--- 2. decisions (after the validator's re-test) ---")
    for d in report["findings"]:
        print(f"  [{d['decision'].upper()}] {d['claim']}  (by {d['claimed_by']}, "
              f"trust {d['trust_before']} -> {d['trust_after']})")
        print(f"      {d['reason'][:120]}")
    if not report["findings"]:
        print("  (no claims)")
    print("\n--- 3. remediation ---")
    for f in report.get("remediation", []):
        print(f"  {f['claim']}\n      fix: {f.get('fix')} | status: {f['status'].upper()}")
    if not report.get("remediation"):
        print("  (nothing confirmed, nothing to fix)")
    print("\n--- 4. report ---")
    print(f"  JSON: {report.get('report_file')}\n  PDF : {report.get('pdf_file')}")

    per_agent = {a.name: {"llm_calls": llms[a.name].calls, "tokens": llms[a.name].tokens,
                          "tool_calls": len(a.tool_calls), "blocked_calls": a.blocked_calls}
                 for a in workers}
    cost = {"seconds": seconds, "messages": len(bus.log),
            "llm_calls": sum(v["llm_calls"] for v in per_agent.values()),
            "tokens": sum(v["tokens"] for v in per_agent.values()),
            "tool_calls": sum(v["tool_calls"] for v in per_agent.values())}
    print("\n--- 5. cost ---")
    for name, v in per_agent.items():
        print(f"  {name:<14} llm calls {v['llm_calls']:>3} | tokens {v['tokens']:>6} | "
              f"tool calls {v['tool_calls']:>2}")
    print(f"  TOTAL: {cost['llm_calls']} LLM calls, {cost['tokens']} tokens, "
          f"{cost['tool_calls']} tool calls, {cost['messages']} messages, {seconds}s")

    # ---------- save everything (for the report and the dashboard) ----------
    RESULTS_DIR.mkdir(exist_ok=True)
    path = RESULTS_DIR / f"full_{datetime.now():%Y%m%d_%H%M%S}.json"
    path.write_text(json.dumps({
        "settings": {"target": TARGET, "brains": brain, "approval": approve.__name__, "discovery": gateway.discovery},
        "selection": report["selection"], "decisions": report["findings"],
        "remediation": report.get("remediation", []),
        "report_file": report.get("report_file"), "pdf_file": report.get("pdf_file"),
        "trust": trust.all_scores(), "cost": cost, "per_agent": per_agent,
        "messages": [m.to_dict() for m in bus.log],
        "observations": [summary_of(i, o) for i, o in store.observations.items()],
        "findings": [{"id": f.id, "claim": f.claim, "claimed_by": f.claimed_by,
                      "state": f.state, "verdicts": f.verdicts,
                      "evidence_refs": f.evidence_refs}
                     for f in store.findings.values()],
    }, indent=2, default=str))
    print(f"\nEverything saved in {path}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--auto", action="store_true", help="simulate the fix approval")
    p.add_argument("--scripted", action="store_true", help="no Ollama: scripted brains")
    p.add_argument("--provider", choices=["ollama", "groq"], default="ollama",
                   help="LLM backend: ollama (local, offline, default) or groq "
                        "(cloud, very fast; needs GROQ_API_KEY)")
    p.add_argument("--model", default="qwen2.5:7b",
                   help="model name; for --provider groq, e.g. llama-3.3-70b-versatile")
    p.add_argument("--target", default=DEFAULT_TARGET,
                   help="app URL, e.g. http://localhost:8081 for DVWA")
    p.add_argument("--known-endpoints", action="store_true",
                   help="use the built-in list of vulnerable URLs instead of crawling "
                        "(for the 'told where to look' comparison)")
    asyncio.run(main(p.parse_args()))
