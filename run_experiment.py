"""Phase 5: run every fake scenario with 3 team setups and score them.

Setups (spec, section 7):
- single  : ONE agent with all the tools; what it claims is accepted as is (no validator)
- fixed   : the multi-agent team, every specialist ALWAYS called, validator checks claims
- dynamic : the multi-agent team, the coordinator CHOOSES the specialists (Phase 4)

For each setup we measure QUALITY (precision, recall: step 2)
and COST (messages, LLM calls, tokens, tool calls, wasted calls, time: step 3).

Usage:
    python run_experiment.py
"""
import asyncio
import time

from core.bus import MessageBus
from core.evidence import EvidenceStore
from core.metrics import evaluate, summarize
from core.trust import TrustTracker
from agents.base import Agent
from demo_step3 import TARGET, FakeGateway, FakeLLM, web_decides
from demo_trust import one_round

SQLI = "sql injection on /rest/products/search"
# Ground truth: what is REALLY vulnerable in each fake scenario (see demo_step3.py)
SCENARIO_TRUTH = {
    "sqli":   {SQLI},   # web agent right, validator confirms
    "fp":     set(),    # web agent hallucinates, target is safe
    "weak":   {SQLI},   # real SQLi, validator only fairly sure (0.7)
    "silent": {SQLI},   # real SQLi, but validator never answers
    "noweb":  set(),    # no web service at all
}
SETUPS = ("single", "fixed", "dynamic")


COST_KEYS = ("messages", "llm_calls", "tokens", "tool_calls", "wasted", "agents", "seconds")


async def run_single(scenario: str) -> tuple:
    """One agent does everything. Nobody checks it: every claim becomes 'confirmed'.
    It uses the same fake brain as the web agent, so the comparison is fair."""
    solo = Agent("solo", "Find and report web vulnerabilities on the target.",
                 ["discover", "sqlmap_checkup", "check_headers", "check_cookies"],
                 MessageBus(), EvidenceStore(), FakeGateway(scenario),
                 FakeLLM([{"action": "tool", "tool": "sqlmap_checkup", "params": {"url": TARGET}},
                          web_decides(scenario)]))
    start = time.perf_counter()
    result = await solo.react(f"Find vulnerabilities on {TARGET}.")
    decisions = [{"claim": c, "decision": "confirmed", "claimed_by": "solo"}
                 for c in result["claims"]]
    cost = {"messages": 0,   # nobody to talk to
            "llm_calls": solo.llm.calls, "tokens": solo.llm.tokens,
            "tool_calls": len(solo.tool_calls),
            "wasted": 0 if decisions else len(solo.tool_calls),
            "agents": 1, "seconds": round(time.perf_counter() - start, 2)}
    return decisions, cost


async def run(setup: str, scenario: str) -> tuple:
    """Returns (decisions, cost) for one scenario with one setup."""
    if setup == "single":
        return await run_single(scenario)
    report = await one_round(scenario, TrustTracker(), dynamic=(setup == "dynamic"))
    return report["findings"], report["cost"]


async def main():
    totals, costs = {}, {}
    print(f"{'setup':<9}{'scenario':<9}{'decisions':<12}{'tp':>3}{'fp':>4}{'tn':>4}{'fn':>4}{'unc':>5}"
          f"   |{'msgs':>5}{'llm':>5}{'tools':>6}{'wasted':>7}{'agents':>7}{'sec':>6}")
    for setup in SETUPS:
        results = []
        costs[setup] = dict.fromkeys(COST_KEYS, 0)
        for scenario, truth in SCENARIO_TRUTH.items():
            decisions, cost = await run(setup, scenario)
            r = evaluate(decisions, truth)
            results.append(r)
            for k in COST_KEYS:
                costs[setup][k] += cost[k]
            names = ",".join(d["decision"] for d in decisions) or "-"
            print(f"{setup:<9}{scenario:<9}{names:<12}{r['tp']:>3}{r['fp']:>4}{r['tn']:>4}"
                  f"{r['fn']:>4}{r['uncertain']:>5}   |{cost['messages']:>5}{cost['llm_calls']:>5}"
                  f"{cost['tool_calls']:>6}{cost['wasted']:>7}{cost['agents']:>7}{cost['seconds']:>6}")
        totals[setup] = summarize(results)
        print()

    print(f"{'setup':<9}{'TP':>4}{'FP':>4}{'TN':>4}{'FN':>4}{'unc':>5}{'precision':>11}{'recall':>8}")
    for setup, t in totals.items():
        print(f"{setup:<9}{t['tp']:>4}{t['fp']:>4}{t['tn']:>4}{t['fn']:>4}{t['uncertain']:>5}"
              f"{str(t['precision']):>11}{str(t['recall']):>8}")

    print(f"\n{'setup':<9}{'messages':>9}{'llm_calls':>10}{'tokens':>7}{'tool_calls':>11}"
          f"{'wasted':>7}{'seconds':>8}   (totals over the {len(SCENARIO_TRUTH)} scenarios)")
    for setup, c in costs.items():
        print(f"{setup:<9}{c['messages']:>9}{c['llm_calls']:>10}{c['tokens']:>7}{c['tool_calls']:>11}"
              f"{c['wasted']:>7}{round(c['seconds'], 2):>8}")


if __name__ == "__main__":
    asyncio.run(main())
