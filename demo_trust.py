"""Phase 4, step 3: trust builds up over several investigations.

The SAME TrustTracker is passed to a new Coordinator at each round, so the
web agent's score keeps its history: T_web(t) for t = 1, 2, 3, ...
Each round uses a scenario from demo_step3 (sqli = the web agent is right,
fp = it hallucinates a SQLi, silent = validator absent,
weak = real SQLi but the validator is only fairly sure, confidence 0.7).

Usage:
    python demo_trust.py                       # default: unreliable web agent
    python demo_trust.py sqli sqli fp sqli     # your own sequence of rounds
"""
import asyncio
import time
import sys

from core.bus import MessageBus
from core.evidence import EvidenceStore
from core.trust import TrustTracker
from agents.base import Agent
from agents.web import WebSecurityAgent
from agents.validator import ValidatorAgent
from agents.coordinator import Coordinator
from demo_step3 import TARGET, SCENARIOS, FakeGateway, fake_llms

# Same "weak" evidence at round 1 and round 5: only the web agent's trust differs.
DEFAULT_ROUNDS = ["weak", "fp", "fp", "fp", "weak"]


async def one_round(scenario: str, trust: TrustTracker, dynamic: bool = True,
                    real: bool = False, fault: str = None, n_validators: int = 1) -> dict:
    """One full investigation (fresh agents, bus and store), shared trust.
    real=True: Ollama + the real MCP tools on Juice Shop (scenario is ignored).
    n_validators>1 (Phase 6 redundancy): several independent validators re-test every
    claim; the coordinator's decide_many combines their verdicts (disagreement is
    treated as uncertain, a reject blocks a confirm). This is the mitigation for a
    single unreliable validator."""
    bus, store = MessageBus(), EvidenceStore()
    if real:
        from core.llm import OllamaLLM
        from core.gateway import ToolGateway
        gateway = ToolGateway()
        llm_recon, llm_web = OllamaLLM(), OllamaLLM()
        val_llms = [OllamaLLM() for _ in range(n_validators)]
        timeout = 900   # sqlmap can be slow
    else:
        gateway = FakeGateway(scenario)
        llm_recon, llm_web, _ = fake_llms(scenario)
        val_llms = [fake_llms(scenario)[2] for _ in range(n_validators)]
        timeout = 2

    if fault:   # Phase 6: one agent becomes unreliable ("fault" or "fault@agent")
        from core.faults import FaultyLLM, parse_fault
        kind, target = parse_fault(fault)
        if target == "web":
            llm_web = FaultyLLM(llm_web, kind)
        elif target == "recon":
            llm_recon = FaultyLLM(llm_recon, kind)
        elif target == "validator":
            # Redundancy test: the fault hits only ONE validator; any others stay
            # honest, so we can see whether redundancy rescues the decision.
            val_llms[0] = FaultyLLM(val_llms[0], kind)

    recon = Agent("recon", "Discover endpoints and exposed resources.",
                  ["validate_scope", "discover"], bus, store, gateway, llm_recon)
    web = WebSecurityAgent(bus, store, gateway, llm_web)
    validators = [ValidatorAgent(bus, store, gateway, vl,
                                 name="validator" if i == 0 else f"validator{i + 1}")
                  for i, vl in enumerate(val_llms)]
    coordinator = Coordinator(bus, store, timeout=timeout, trust=trust, dynamic=dynamic,
                              validators=[v.name for v in validators])

    workers = [recon, web] if scenario == "silent" else [recon, web, *validators]
    start = time.perf_counter()
    runners = [asyncio.create_task(a.run()) for a in workers]
    report = await coordinator.investigate(TARGET)
    await coordinator.stop([a.name for a in workers])
    await asyncio.gather(*runners)
    agent_llms = [(recon, llm_recon), (web, llm_web)] + list(zip(validators, val_llms))
    report["cost"] = measure_cost(bus, agent_llms, report, time.perf_counter() - start)
    return report


def measure_cost(bus, agents_llms, report, seconds) -> dict:
    """Phase 5, step 3: how much did this investigation cost?

    - messages   : A2A messages on the bus (communication overhead)
    - llm_calls  : calls to the LLMs of all agents
    - tokens     : LLM tokens (always 0 in fake mode, real numbers with Ollama)
    - tool_calls : tool executions by all agents
    - wasted     : tool calls by a specialist that ended up claiming nothing
                   ("unnecessary tool calls" in the spec)
    - agents     : number of agents that actually worked (made >= 1 LLM call)
    - seconds    : wall-clock time to reach a conclusion
    """
    claimants = {d["claimed_by"] for d in report["findings"]}
    specialists = {s["agent"] for s in report.get("selection", []) if s["selected"]}
    return {
        "messages": len(bus.log),
        "llm_calls": sum(llm.calls for _, llm in agents_llms),
        "tokens": sum(llm.tokens for _, llm in agents_llms),
        "tool_calls": sum(len(a.tool_calls) for a, _ in agents_llms),
        "wasted": sum(len(a.tool_calls) for a, _ in agents_llms
                      if a.name in specialists and a.name not in claimants),
        "agents": sum(1 for _, llm in agents_llms if llm.calls > 0),
        "seconds": round(seconds, 2),
    }


async def main(rounds):
    trust = TrustTracker()   # created ONCE, outside the loop
    print(f"{'round':<6}{'scenario':<9}{'trust before':>12}  {'decision':<11}{'trust after':>11}  bar")
    for t, scenario in enumerate(rounds, start=1):
        report = await one_round(scenario, trust)
        if not report["findings"]:
            print(f"{t:<6}{scenario:<9}{'-':>12}  {'no claim':<11}{'-':>11}  (web agent not selected)")
        for d in report["findings"]:
            score = d["trust_after"]
            print(f"{t:<6}{scenario:<9}{d['trust_before']:>12.3f}  {d['decision']:<11}"
                  f"{score:>11.3f}  " + "#" * round(score * 20))
            if d["decision"] == "uncertain":
                print(f"{'':<6}reason: {d['reason']}")
    print("\nfinal scores:", trust.all_scores())


if __name__ == "__main__":
    rounds = sys.argv[1:] or DEFAULT_ROUNDS
    bad = [r for r in rounds if r not in SCENARIOS]
    if bad:
        sys.exit(f"unknown scenario(s) {bad}; use {SCENARIOS}")
    asyncio.run(main(rounds))
