"""Phase 5: run every fake scenario with 3 team setups and score them.

Setups (spec, section 7):
- single  : ONE agent with all the tools; what it claims is accepted as is (no validator)
- fixed   : the multi-agent team, every specialist ALWAYS called, validator checks claims
- dynamic : the multi-agent team, the coordinator CHOOSES the specialists (Phase 4)

For each setup we measure QUALITY (precision, recall: step 2)
and COST (messages, LLM calls, tokens, tool calls, wasted calls, time: step 3).

Every run is also SAVED (step 4), so results can be compared later and used
in the report:
    results/run_<date>_<time>.json : everything about this run (settings, rows, totals)
    results/results.csv            : one line per setup x scenario, appended at each run

Usage:
    python run_experiment.py                  # fake mode, 5 scenarios, 3 setups (seconds)
    python run_experiment.py real             # Ollama + real tools on Juice Shop (long!)
    python run_experiment.py real dynamic     # real mode, only the setups you name
    python run_experiment.py fault=hallucinate        # Phase 6: the web agent (and the
                                                      # single agent) add a fake vuln
    python run_experiment.py fault=rubberstamp@validator   # a validator that confirms all
"""
import asyncio
import csv
import json
import sys
import time
from datetime import datetime
from pathlib import Path

from core.bus import MessageBus
from core.evidence import EvidenceStore
from core.metrics import evaluate, normalize, summarize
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
# Real mode: one real target. Juice Shop's product search is known to be
# SQL-injectable (parameter q), so that is our ground truth there.
REAL_TRUTH = {"juiceshop": {SQLI}}
SETUPS = ("single", "fixed", "dynamic", "redundant")

RESULTS_DIR = Path("results")
MODE = "fake"   # set from the command line: "fake" or "real"
FAULT = None    # Phase 6: e.g. "hallucinate" makes the web/single agent unreliable
COST_KEYS = ("messages", "llm_calls", "tokens", "tool_calls", "wasted", "agents", "seconds")


async def run_single(scenario: str) -> tuple:
    """One agent does everything. Nobody checks it: every claim becomes 'confirmed'.
    In fake mode it uses the same fake brain as the web agent, so the comparison is fair."""
    if MODE == "real":
        from core.llm import OllamaLLM
        from core.gateway import ToolGateway
        gateway, llm, steps = ToolGateway(), OllamaLLM(), 6   # it does recon + web alone
    else:
        gateway, steps = FakeGateway(scenario), 4
        llm = FakeLLM([{"action": "tool", "tool": "sqlmap_checkup", "params": {"url": TARGET}},
                       web_decides(scenario)])
    if FAULT:   # the single agent plays the web agent's role: it gets the web agent's fault
        from core.faults import FaultyLLM, parse_fault
        kind, target = parse_fault(FAULT)
        if target == "web":
            llm = FaultyLLM(llm, kind)
    solo = Agent("solo",
                 "Map the target, then find and report web vulnerabilities "
                 "(SQL injection, security headers, cookies). Each claim must name the "
                 "vulnerability type and the endpoint, e.g. 'SQL injection on /rest/x'.",
                 ["discover", "sqlmap_checkup", "check_headers", "check_cookies"],
                 MessageBus(), EvidenceStore(), gateway, llm, max_steps=steps)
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
    report = await one_round(scenario, TrustTracker(),
                             dynamic=(setup in ("dynamic", "redundant")),
                             real=(MODE == "real"), fault=FAULT,
                             n_validators=2 if setup == "redundant" else 1)
    return report["findings"], report["cost"]


def save_results(rows, totals, costs):
    """Phase 5, step 4: write this run to JSON (full detail) and CSV (one line per row)."""
    RESULTS_DIR.mkdir(exist_ok=True)
    now = datetime.now()
    run_id = now.strftime("%Y%m%d_%H%M%S")
    settings = {"mode": MODE, "fault": FAULT, "setups": list(SETUPS), "scenarios": list(SCENARIO_TRUTH),
                "target": TARGET, "model": "qwen2.5:7b" if MODE == "real" else "fake",
                "coordinator_timeout": 900 if MODE == "real" else 2, "min_confidence": 0.6,
                "low_trust": 0.4, "strict_confidence": 0.85}

    json_path = RESULTS_DIR / f"run_{run_id}.json"
    json_path.write_text(json.dumps(
        {"run_id": run_id, "date": now.isoformat(timespec="seconds"), "settings": settings,
         "rows": rows, "quality": totals, "cost": costs}, indent=2))

    csv_path = RESULTS_DIR / "results.csv"
    new_file = not csv_path.exists()
    with csv_path.open("a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["run_id", "date", "mode", *rows[0].keys()])
        if new_file:
            writer.writeheader()   # column names only the first time
        for row in rows:
            writer.writerow({"run_id": run_id, "date": now.isoformat(timespec="seconds"),
                             "mode": MODE, **row})
    return json_path, csv_path


def scored(decisions: list) -> list:
    """Which decisions are scored against the truth.
    Fake mode: all of them. Real mode: only SQL-injection claims, because our ground
    truth only lists the SQLi; other real claims (headers, cookies...) are saved in
    the 'claims' column so you can check them by hand."""
    if MODE != "real":
        return decisions
    return [d for d in decisions if "sql injection" in normalize(d["claim"])]


async def main():
    totals, costs, rows = {}, {}, []
    print(f"{'setup':<9}{'scenario':<11}{'decisions':<22}{'tp':>3}{'fp':>4}{'tn':>4}{'fn':>4}{'unc':>5}"
          f"   |{'msgs':>5}{'llm':>5}{'tokens':>8}{'tools':>6}{'wasted':>7}{'agents':>7}{'sec':>9}")
    for setup in SETUPS:
        results = []
        costs[setup] = dict.fromkeys(COST_KEYS, 0)
        for scenario, truth in SCENARIO_TRUTH.items():
            decisions, cost = await run(setup, scenario)
            r = evaluate(scored(decisions), truth)
            results.append(r)
            for k in COST_KEYS:
                costs[setup][k] += cost[k]
            names = ",".join(d["decision"] for d in decisions) or "-"
            claims = " | ".join(f"{d['decision']}: {d['claim']}" for d in decisions)
            rows.append({"setup": setup, "scenario": scenario, "decisions": names,
                         **{k: r[k] for k in ("tp", "fp", "tn", "fn", "uncertain")}, **cost,
                         "claims": claims})
            print(f"{setup:<9}{scenario:<11}{names:<22}{r['tp']:>3}{r['fp']:>4}{r['tn']:>4}"
                  f"{r['fn']:>4}{r['uncertain']:>5}   |{cost['messages']:>5}{cost['llm_calls']:>5}"
                  f"{cost['tokens']:>8}{cost['tool_calls']:>6}{cost['wasted']:>7}{cost['agents']:>7}"
                  f"{cost['seconds']:>9}")
            for d in decisions:   # show every claim, so we can see what the agents said
                print(f"{'':<20}-> [{d['decision']}] {d['claim']} (by {d['claimed_by']})")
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

    json_path, csv_path = save_results(rows, totals, costs)
    print(f"\nsaved: {json_path} and {csv_path} (one line added per setup x scenario)")


if __name__ == "__main__":
    args = sys.argv[1:]
    if args and args[0] in ("fake", "real"):
        MODE = args.pop(0)
    for a in list(args):
        if a.startswith("fault="):
            FAULT = a.split("=", 1)[1]
            args.remove(a)
            from core.faults import parse_fault
            kind, target = parse_fault(FAULT)
            who = "the web agent and the single agent" if target == "web" else f"the {target} agent"
            print(f"FAULT injected: {who} will '{kind}'.\n")
    if MODE == "real":
        SCENARIO_TRUTH = REAL_TRUTH
        print("REAL mode: Ollama + real tools on", TARGET,
              "- sqlmap runs, this can take a long time.\n")
    if args:
        bad = [a for a in args if a not in SETUPS]
        if bad:
            sys.exit(f"unknown setup(s) {bad}; use {SETUPS}")
        SETUPS = tuple(args)
    asyncio.run(main())
