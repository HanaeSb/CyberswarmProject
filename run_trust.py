"""Step 3: what does the TRUST SCORE add by itself? (spec section 5)

The same team plays the same rounds twice: use_trust=True and use_trust=False. The
validator works in both, so the difference comes only from trust. SIMULATION: the
agents, the messages and the coordinator are the real ones, the LLM answers are drawn
at random (same draws with and without trust), so the truth is known.

The web agent's job in each round: report the SQL injection if there is one.
  reliable agent   : wrong in 5% of the rounds (it invents a SQL injection)
  unreliable agent : wrong in 60% of the rounds
  validator        : not perfect. On a false claim it is fooled in `--fooled` of the
                     cases, but then with a WEAK confidence (0.7). On a true claim it
                     confirms, with a weak confidence in 30% of the cases.
Two teams:
  one agent  : only the unreliable web agent. Trust can only ask for stronger proof.
  two agents : one reliable + one unreliable. Trust also chooses who works.
               (the unreliable one is first in the list for half of the seeds)

Usage:
    python run_trust.py                     # 20 seeds x 20 rounds, about 1 minute
    python run_trust.py --fooled 0.5        # a worse validator
"""
import argparse
import asyncio
import csv
import json
import random
import statistics
from datetime import datetime
from pathlib import Path

from core.bus import MessageBus
from core.evidence import EvidenceStore
from core.trust import TrustTracker
from agents.base import Agent
from agents.web import WebSecurityAgent
from agents.validator import ValidatorAgent
from agents.coordinator import Coordinator
from demo_step3 import TARGET, FakeLLM

REAL = "SQL injection on /rest/products/search (parameter q)"
INVENTED = "SQL injection on /rest/user/login (parameter email)"
ERROR_RATE = {"reliable": 0.05, "unreliable": 0.60}
WEAK_TRUE = 0.30        # true claims that get only a weak confirmation
P_VULNERABLE = 0.5      # rounds where the app really has the SQL injection


class Tools:
    async def call(self, tool, params):
        return {"tool": tool, "status": "completed", "url": params.get("url")}

    def describe(self, names):
        return [{"name": n, "description": "simulated"} for n in names]


def draw_round(seed, t, fooled):
    """Everything random in round t, drawn BEFORE knowing if trust is on or off."""
    rng = random.Random(f"{seed}-{t}")
    return {"vulnerable": rng.random() < P_VULNERABLE,
            "wrong": {k: rng.random() < p for k, p in ERROR_RATE.items()},
            "fooled": rng.random() < fooled, "weak": rng.random() < WEAK_TRUE}


def final(**kw):
    return {"action": "final", "summary": "done", **kw}


async def one_round(world, team, trust, use_trust):
    """team = [(agent name, kind), ...]. Returns (tp, fp, fn, agent used)."""
    bus, store, tools = MessageBus(), EvidenceStore(), Tools()

    def llm(tool, answer):
        return FakeLLM([{"action": "tool", "tool": tool, "params": {"url": TARGET}}, answer],
                       repeat=True)

    def verdict(messages):
        if REAL in messages[1]["content"]:
            return final(verdict="confirmed", confidence=0.7 if world["weak"] else 0.9)
        if world["fooled"]:
            return final(verdict="confirmed", confidence=0.7)
        return final(verdict="rejected", confidence=0.9)

    agents = [Agent("recon", "map", ["discover"], bus, store, tools,
                    llm("discover", final(claims=["Endpoint /rest/products/search is exposed"])))]
    for name, kind in team:
        # a wrong agent invents a problem INSTEAD of reporting the real one
        claims = ([INVENTED] if world["wrong"][kind] else
                  [REAL] if world["vulnerable"] else [])
        agents.append(WebSecurityAgent(bus, store, tools,
                                       llm("sqlmap_checkup", final(claims=claims)), name=name))
    agents.append(ValidatorAgent(bus, store, tools, llm("sqlmap_checkup", verdict)))
    coordinator = Coordinator(bus, store, timeout=60, trust=trust, use_trust=use_trust,
                              web_team=[n for n, _ in team])
    runners = [asyncio.create_task(a.run()) for a in agents]
    report = await coordinator.investigate(TARGET)
    await coordinator.stop([a.name for a in agents])
    await asyncio.gather(*runners)
    ok = [d["claim"] for d in report["findings"] if d["decision"] == "confirmed"]
    tp = int(REAL in ok)
    return {"tp": tp, "fp": int(INVENTED in ok), "fn": int(world["vulnerable"] and not tp),
            "used": report["selection"][0]["agent"]}


async def one_seed(seed, team_name, use_trust, rounds, fooled):
    team = [("web_1", "unreliable")]
    if team_name == "two agents":
        team = [("web_1", "unreliable"), ("web_2", "reliable")]
        if seed % 2:
            team = [("web_1", "reliable"), ("web_2", "unreliable")]
    bad = next(n for n, k in team if k == "unreliable")
    trust, out = TrustTracker(), []
    for t in range(rounds):
        out.append(await one_round(draw_round(seed, t, fooled), team, trust, use_trust))
    s = {k: sum(r[k] for r in out) for k in ("tp", "fp", "fn")}
    return {"seed": seed, "team": team_name, "trust": use_trust, **s,
            "bad_agent_used": sum(r["used"] == bad for r in out) / rounds,
            "final_trust": {n: round(trust.score(n), 3) for n, _ in team}}


async def main(args):
    jobs = [(seed, team, on) for team in ("one agent", "two agents") for on in (False, True)
            for seed in range(1, args.seeds + 1)]
    rows = await asyncio.gather(*(one_seed(s, t, on, args.rounds, args.fooled)
                                  for s, t, on in jobs))
    print(f"SIMULATION: {args.seeds} seeds x {args.rounds} rounds, "
          f"validator fooled by {args.fooled:.0%} of the false claims\n")
    print(f"{'team':<12}{'trust':<7}{'TP':>5}{'FP':>5}{'FN':>5}{'precision':>11}{'recall':>8}"
          f"{'bad agent used':>16}")
    table = []
    for team in ("one agent", "two agents"):
        for on in (False, True):
            g = [r for r in rows if r["team"] == team and r["trust"] == on]
            tp, fp, fn = (sum(r[k] for r in g) for k in ("tp", "fp", "fn"))
            row = {"team": team, "trust": "on" if on else "off", "tp": tp, "fp": fp, "fn": fn,
                   "precision": round(tp / (tp + fp), 3) if tp + fp else None,
                   "recall": round(tp / (tp + fn), 3) if tp + fn else None,
                   "bad_agent_used": round(statistics.mean(r["bad_agent_used"] for r in g), 3)}
            table.append(row)
            print(f"{team:<12}{row['trust']:<7}{tp:>5}{fp:>5}{fn:>5}{str(row['precision']):>11}"
                  f"{str(row['recall']):>8}{row['bad_agent_used']:>16.0%}")
        # same seeds with and without trust: compare them one by one
        off = {r["seed"]: r for r in rows if r["team"] == team and not r["trust"]}
        on_ = {r["seed"]: r for r in rows if r["team"] == team and r["trust"]}
        for k, name in (("fp", "false alarms"), ("fn", "missed")):
            diff = [on_[s][k] - off[s][k] for s in off]
            print(f"   {name} with trust: fewer in {sum(d < 0 for d in diff)} seeds, "
                  f"more in {sum(d > 0 for d in diff)}, same in {sum(d == 0 for d in diff)}")
        print()
    folder = Path("results")
    folder.mkdir(exist_ok=True)
    path = folder / f"trust_{datetime.now():%Y%m%d_%H%M%S}.json"
    path.write_text(json.dumps({"mode": "simulation", "settings": {
        "seeds": args.seeds, "rounds": args.rounds, "fooled": args.fooled,
        "error_rate": ERROR_RATE, "weak_true": WEAK_TRUE, "p_vulnerable": P_VULNERABLE},
        "table": table, "per_seed": rows}, indent=2))
    with path.with_suffix(".csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(table[0]))
        w.writeheader()
        w.writerows(table)
    print(f"saved: {path}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--seeds", type=int, default=20)
    p.add_argument("--rounds", type=int, default=20)
    p.add_argument("--fooled", type=float, default=0.3)
    asyncio.run(main(p.parse_args()))
