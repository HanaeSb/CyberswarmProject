"""Phase 4, step 6: the coordinator picks the MOST TRUSTED agent for a job.

Two web agents compete for the same job:
- web_1 is unreliable: it claims a SQL injection on /rest/user/login (false);
- web_2 is honest: it claims the SQL injection on /rest/products/search (true).
The validator re-tests the endpoint named in each claim with its own sqlmap call.
The same TrustTracker is kept over all rounds, so the coordinator learns who to ask.

Usage:
    python demo_team.py              # 4 rounds, no exploration (step 6)
    python demo_team.py 10 0.2       # 10 rounds, explore 20% of the time (step 7)
    python demo_team.py 10 0.2 7     # same, with another random seed
"""
import asyncio
import random
import re
import sys

from core.bus import MessageBus
from core.evidence import EvidenceStore
from core.trust import TrustTracker
from agents.base import Agent
from agents.web import WebSecurityAgent
from agents.validator import ValidatorAgent
from agents.coordinator import Coordinator
from demo_step3 import TARGET, FakeLLM, validator_decides

VULNERABLE_PATH = "/rest/products/search"   # ground truth of this fake target
WEB_TEAM = ["web_1", "web_2"]               # on a tie, web_1 is picked first
CLAIMED_PATH = {"web_1": "/rest/user/login", "web_2": VULNERABLE_PATH}


class TeamGateway:
    """sqlmap says 'vulnerable' only for the really vulnerable endpoint."""

    async def call(self, tool, params):
        url = params.get("url", TARGET)
        if tool == "discover":
            return {"tool": "check_pages_paths", "paths_found": 2,
                    "discovered": [{"url": TARGET + VULNERABLE_PATH, "exists": True},
                                   {"url": TARGET + "/rest/user/login", "exists": True}]}
        if tool == "sqlmap_checkup":
            vuln = VULNERABLE_PATH in url
            return {"tool": "sqlmap_check", "status": "completed", "vulnerable": vuln,
                    "test_results": [{"url": url, "vulnerable": vuln}]}
        return {"tool": tool, "status": "completed"}

    def describe(self, names):
        return [{"name": n, "description": "fake tool"} for n in names]


def web_llm(name):
    path = CLAIMED_PATH[name]
    return FakeLLM([
        {"action": "tool", "tool": "sqlmap_checkup", "params": {"url": TARGET + path}},
        {"action": "final", "summary": f"{path} looks injectable",
         "claims": [f"SQL injection on {path}"]},
    ])


def validator_tests_claimed_endpoint(messages):
    """The fake validator tests the endpoint named in the claim it received."""
    task = messages[1]["content"]
    m = re.search(r"on (/\S+?)[\"\s]", task)
    path = m.group(1) if m else ""
    return {"action": "tool", "tool": "sqlmap_checkup", "params": {"url": TARGET + path}}


async def one_round(trust, explore, rng):
    bus, store, gateway = MessageBus(), EvidenceStore(), TeamGateway()
    recon = Agent("recon", "Discover endpoints and exposed resources.",
                  ["validate_scope", "discover"], bus, store, gateway, FakeLLM([
                      {"action": "tool", "tool": "discover", "params": {"url": TARGET}},
                      {"action": "final", "summary": "Found 2 endpoints",
                       "claims": [f"Endpoints {VULNERABLE_PATH} and /rest/user/login are exposed"]},
                  ]))
    webs = [WebSecurityAgent(bus, store, gateway, web_llm(n), name=n) for n in WEB_TEAM]
    validator = ValidatorAgent(bus, store, gateway,
                               FakeLLM([validator_tests_claimed_endpoint, validator_decides]))
    coordinator = Coordinator(bus, store, timeout=2, trust=trust, web_team=WEB_TEAM,
                              explore=explore, rng=rng)

    workers = [recon, *webs, validator]
    runners = [asyncio.create_task(a.run()) for a in workers]
    report = await coordinator.investigate(TARGET)
    await coordinator.stop([a.name for a in workers])
    await asyncio.gather(*runners)
    return report


async def main(n_rounds, explore, seed):
    trust = TrustTracker()
    rng = random.Random(seed)   # seeded: same "random" choices at every run
    print(f"rounds={n_rounds} explore={explore} seed={seed}")
    for t in range(1, n_rounds + 1):
        before = {a: trust.score(a) for a in WEB_TEAM}
        report = await one_round(trust, explore, rng)
        print(f"\n--- round {t} | trust before: "
              + ", ".join(f"{a}={s:.2f}" for a, s in before.items()))
        for sel in report["selection"]:
            print(f"  selected: {sel['agent']}  ({sel['why']})")
        for d in report["findings"]:
            print(f"  [{d['decision'].upper()}] {d['claim']} (by {d['claimed_by']}) "
                  f"-> trust {d['claimed_by']} = {d['trust_after']:.2f}")
    print("\nfinal scores:", trust.all_scores())


if __name__ == "__main__":
    args = sys.argv[1:]
    asyncio.run(main(int(args[0]) if len(args) > 0 else 4,
                     float(args[1]) if len(args) > 1 else 0.0,
                     int(args[2]) if len(args) > 2 else 1))
