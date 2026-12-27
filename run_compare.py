"""Step 3: single agent vs fixed team vs dynamic team on the REAL apps (spec section 9).

Every setup gets the same model, the same tools, the same token budget and the same
way of finding pages (crawl, never the built-in list), on Juice Shop, DVWA and WebGoat.
  single  : ONE agent with all the tools; nobody checks what it claims
  fixed   : the team, every specialist always called, a validator re-tests each claim
  dynamic : the team, the coordinator chooses the specialists
Remediation and reporting are left out: we compare finding and checking.

sqlmap/nmap/crawl results are saved the first time and REUSED by the next runs (their
original duration is added back to the time). So all setups see the same scans, and
what differs is the agents. --fresh runs every tool again instead.

Every finished run is saved at once. If something stops (Ctrl+C, laptop asleep, Groq
limit), launch the SAME command again: it continues where it stopped.

Usage:
    python run_compare.py --fake                      # check, seconds, no Docker/LLM
    python run_compare.py --apps juiceshop --repeats 1     # first real try
    python run_compare.py                             # 3 apps x 3 setups x 3 repeats
    python run_compare.py --provider groq             # same, with Groq
    python run_compare.py --table                     # only print the saved results
"""
import argparse
import asyncio
import csv
import json
import re
import statistics
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

import httpx

from core.bus import MessageBus
from core.evidence import EvidenceStore
from core.metrics import normalize
from core.trust import TrustTracker
from agents.base import Agent
from agents.web import WebSecurityAgent
from agents.network import NetworkAgent
from agents.vulnerability import VulnerabilityAgent
from agents.validator import ValidatorAgent, tool_verdict
from agents.coordinator import Coordinator
from run_full import RECON_ROLE

SETUPS = ("single", "fixed", "dynamic")
APPS = ("juiceshop", "dvwa", "webgoat")
KEYS = Path("scenarios/real")
MODELS = {"ollama": "qwen2.5:7b", "groq": "openai/gpt-oss-120b"}
SOLO_TOOLS = ["crawl", "nmap_ports", "sqlmap_checkup", "sqlmap_endpoint",
              "check_headers", "check_cookies", "cve_lookup"]
# Same claim wording as the specialists, and it is told to re-test before claiming:
# the single agent must be STRONG, otherwise beating it proves nothing.
SOLO_ROLE = (
    "Do the whole investigation alone: map the target, then look for web vulnerabilities "
    "(SQL injection, missing security headers, insecure cookies), exposed ports and known "
    "CVEs. Each claim must name the problem, the endpoint AND the parameter, exactly as "
    "your tool results show them, e.g. 'SQL injection on /rest/products/search (parameter q)', "
    "'Missing security header Content-Security-Policy on /' or "
    "'Port 3306 (mysql, MySQL 5.7.31) is open'. If sqlmap_checkup lists several "
    "vulnerable_endpoints, make one claim for EACH of them. Make ONE claim per problem. "
    "Re-test a finding yourself if you are not sure of it. Use every tool that is useful, "
    "each at most once with the same parameters, then give your final answer.")
SOLO_STEPS = 15      # the team's agents together have about as many steps to investigate
NUM_CTX = 8192       # Ollama context window, the same for every agent
SLOW_TOOLS = ("crawl", "nmap_ports", "sqlmap_checkup", "sqlmap_endpoint")


# ---------- same budget and same tools for everybody ----------

class Budget:
    def __init__(self, limit):
        self.limit, self.used, self.hit, self.errors = limit, 0, False, []


class MeteredLLM:
    """Wraps one agent's LLM: all the agents of a run share ONE token budget."""
    STOP = json.dumps({"action": "final", "summary": "Token budget reached", "claims": [],
                       "verdict": "uncertain", "confidence": 0})

    def __init__(self, llm, budget):
        self.llm, self.budget = llm, budget

    calls = property(lambda self: self.llm.calls)
    tokens = property(lambda self: self.llm.tokens)

    async def chat(self, messages):
        if self.budget.used >= self.budget.limit:
            self.budget.hit = True
            return self.STOP
        before = self.llm.tokens
        try:
            return await self.llm.chat(messages)
        except Exception as e:      # an LLM failure is not a wrong answer: run not valid
            self.budget.errors.append(f"{type(e).__name__}: {e}"[:300])
            raise
        finally:
            self.budget.used += self.llm.tokens - before


class OllamaWide:
    """Same as OllamaLLM, with a fixed context window. Ollama's default window can be
    small (4096 tokens): the single agent keeps ALL its observations in one conversation,
    so the start of it would be cut silently and the comparison would not be fair."""

    def __init__(self, model, url="http://localhost:11434/api/chat"):
        self.model, self.url = model, url
        self.calls = self.tokens = self.max_prompt = 0

    async def chat(self, messages):
        async with httpx.AsyncClient() as client:
            r = await client.post(self.url, timeout=900, json={
                "model": self.model, "messages": messages, "stream": False, "format": "json",
                "options": {"temperature": 0.1, "num_ctx": NUM_CTX}})
            r.raise_for_status()
            data = r.json()
        self.calls += 1
        self.tokens += data.get("prompt_eval_count", 0) + data.get("eval_count", 0)
        self.max_prompt = max(self.max_prompt, data.get("prompt_eval_count", 0))
        return data["message"]["content"]


class ReplayGateway:
    """The real gateway + a memory of the slow tools, shared by all the runs."""

    def __init__(self, gateway, path, app, fresh=False):
        self.gateway, self.path, self.app, self.fresh = gateway, path, app, fresh
        self.cache = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        self.saved_seconds = 0.0    # time the reused tools took when they really ran
        self.replayed = 0
        self.seen = set()

    def describe(self, names):
        return self.gateway.describe(names)

    def reusable(self, key, tool, result):
        """Never remember a tool that failed or timed out: it must be tried again.
        One page of a full scan can fail while the rest works. Then the scan is done
        again next time, and it is only remembered if it gives the same answers twice."""
        if not isinstance(result, dict) or result.get("status") != "completed":
            return False
        tests = result.get("test_results", [])
        bad = [t.get("url") for t in tests if t.get("status") in ("timeout", "failed")]
        if not bad:
            return True
        answers = sorted([str(t.get("url")), str(t.get("param")), str(t.get("status")),
                          bool(t.get("vulnerable"))] for t in tests)
        again = self.cache.get("seen once: " + key) == answers
        self.cache["seen once: " + key] = answers
        print(f"[Compare] {tool}: no answer from {bad}; "
              + ("same result twice, so it will be reused" if again
                 else "this scan will be done once more in a later run"))
        return again

    async def call(self, tool, params):
        if self.fresh or tool not in SLOW_TOOLS:
            return await self.gateway.call(tool, params)
        clean = {k: (v.rstrip("/") if k == "url" and isinstance(v, str) else v)
                 for k, v in params.items()}
        if tool in ("crawl", "sqlmap_checkup"):
            # these tools always work on the whole site, whatever page the LLM gives
            u = urlparse(str(clean.get("url", "")))
            clean = {"url": f"{u.scheme}://{u.netloc}"}
        key = json.dumps([self.app, tool, clean], sort_keys=True)
        first = key not in self.seen
        self.seen.add(key)
        if key in self.cache:
            # the gateway already remembers a full scan inside one run: count it once
            if first or tool != "sqlmap_checkup":
                self.saved_seconds += self.cache[key]["seconds"]
            self.replayed += 1
            return self.cache[key]["result"]
        start = time.perf_counter()
        result = await self.gateway.call(tool, params)
        seconds = round(time.perf_counter() - start, 1)
        if self.reusable(key, tool, result):
            self.cache[key] = {"seconds": seconds, "result": result}
        if isinstance(result, dict) and result.get("status") == "completed":
            self.path.write_text(json.dumps(self.cache), encoding="utf-8")
        return result


# ---------- one run ----------

def claim_text(c):
    return c if isinstance(c, str) else json.dumps(c)


async def run_single(target, gateway, make_llm):
    llm = make_llm("solo")
    solo = Agent("solo", SOLO_ROLE, SOLO_TOOLS, MessageBus(), EvidenceStore(), gateway, llm,
                 max_steps=SOLO_STEPS)
    result = await solo.react(f"Target: {target}\nFind its vulnerabilities, "
                              "especially SQL injection.")
    decisions = [{"claim": claim_text(c), "decision": "confirmed", "claimed_by": "solo",
                  "reason": "accepted without a check"} for c in result["claims"]]
    return decisions, [solo], [llm], 0, []


async def run_team(setup, target, gateway, make_llm):
    bus, store = MessageBus(), EvidenceStore()
    llms = {n: make_llm(n) for n in ("recon", "web", "network", "vulnerability", "validator")}
    agents = [
        Agent("recon", RECON_ROLE, ["validate_scope", "discover", "crawl", "nmap_ports"],
              bus, store, gateway, llms["recon"], max_steps=4),
        WebSecurityAgent(bus, store, gateway, llms["web"]),
        NetworkAgent(bus, store, gateway, llms["network"]),
        VulnerabilityAgent(bus, store, gateway, llms["vulnerability"]),
        ValidatorAgent(bus, store, gateway, llms["validator"], max_steps=5)]
    coordinator = Coordinator(bus, store, timeout=5400, trust=TrustTracker(),
                              network="network", vulnerability="vulnerability",
                              dynamic=(setup == "dynamic"))
    runners = [asyncio.create_task(a.run()) for a in agents]
    try:
        report = await coordinator.investigate(target)
    finally:
        await coordinator.stop([a.name for a in agents])
        await asyncio.gather(*runners)
    failed = [m.content["summary"] for m in bus.log
              if m.type == "info" and " failed: " in str(m.content.get("summary", ""))]
    if failed:
        raise RuntimeError("; ".join(failed)[:400])
    return report["findings"], agents, list(llms.values()), len(bus.log), report["selection"]


# ---------- scoring: only AFTER the run, with the hidden answer key ----------

def endpoint_in(text):
    """'SQL injection on http://localhost:8081/a/b/?id=1 (parameter id)' -> '/a/b'"""
    text = re.sub(r"https?://[^/\s'\"]+", "", text)
    m = re.search(r"(?<![\w/])/[\w./%-]*", text)
    return m.group().rstrip("/.").lower() if m else ""


def score_sqli(decisions, key):
    truth = {endpoint_in(e) for e in key["expected_findings"]}
    state = {}      # each endpoint counts once, even if it is claimed twice
    for d in decisions:
        if "sql injection" in normalize(d["claim"]):
            ep = endpoint_in(d["claim"])
            state[ep] = "confirmed" if "confirmed" in (state.get(ep), d["decision"]) else d["decision"]
    confirmed = {e for e, s in state.items() if s == "confirmed"}
    extra = confirmed - truth
    listed = key.get("score_endpoints") == "listed"     # WebGoat: other lessons set aside
    return {"tp": len(confirmed & truth), "fp": 0 if listed else len(extra),
            "fn": len(truth - confirmed), "set_aside": len(extra) if listed else 0}


async def audit_other(decisions, target, gateway):
    """Headers, cookies and ports have no answer key, but they are facts: the experiment
    itself asks the tools again and compares. 'unknown' = no simple fact to compare."""
    out = {"other_true": 0, "other_false": 0, "other_unknown": 0}
    ports = None
    for d in decisions:
        claim = d["claim"]
        if d["decision"] != "confirmed" or "sql injection" in normalize(claim):
            continue
        low, fact = claim.lower(), None
        port = re.search(r"\bport (\d+)\b", low)
        if port and "cve" not in low:
            if ports is None:
                ports = await gateway.call("nmap_ports", {"url": target})
            if ports.get("status") == "completed" and port.group(1) in str(ports.get("ports_scanned", "")).split(","):
                is_open = port.group(1) in {str(p.get("port")) for p in ports.get("open_ports", [])}
                fact = "confirmed" if is_open else "rejected"
        elif "header" in low or "cookie" in low:
            tool = "check_headers" if "header" in low else "check_cookies"
            raw = await gateway.call(tool, {"url": target + (endpoint_in(claim) or "")})
            fact = tool_verdict(claim, [raw], target)
        out[{"confirmed": "other_true", "rejected": "other_false"}.get(fact, "other_unknown")] += 1
    return out


async def one_run(app, setup, repeat, args, folder):
    key = json.loads((KEYS / f"{app}.json").read_text(encoding="utf-8"))
    target = key["target"]
    budget = Budget(args.budget)
    if args.fake:
        inner, new_llm = fake_world(app, key, setup)
    else:
        from core.gateway import ToolGateway
        from core.llm import GroqLLM
        inner = ToolGateway()
        inner.discovery = "crawl"
        cls = GroqLLM if args.provider == "groq" else OllamaWide
        new_llm = lambda name: cls(model=args.model)
    gateway = ReplayGateway(inner, folder / "tool_cache.json", app, args.fresh)
    make_llm = lambda name: MeteredLLM(new_llm(name), budget)

    row = {"app": app, "setup": setup, "repeat": repeat, "valid": True, "error": ""}
    start = time.perf_counter()
    try:
        if setup == "single":
            decisions, agents, llms, messages, selection = await run_single(target, gateway, make_llm)
        else:
            decisions, agents, llms, messages, selection = await run_team(
                setup, target, gateway, make_llm)
    except Exception as e:
        return {**row, "valid": False,
                "error": "; ".join(budget.errors) or f"{type(e).__name__}: {e}"[:400]}
    seconds = time.perf_counter() - start + gateway.saved_seconds
    replayed = gateway.replayed

    claimants = {d["claimed_by"] for d in decisions}
    confirmed = [d for d in decisions if d["decision"] == "confirmed"]
    checked = [d for d in confirmed if d.get("validator_verdict") == "confirmed"]
    row.update(score_sqli(decisions, key))
    row.update(
        confirmed=len(confirmed), verified=len(checked),
        rejected=sum(d["decision"] == "rejected" for d in decisions),
        uncertain=sum(d["decision"] == "uncertain" for d in decisions),
        tokens=sum(m.tokens for m in llms), llm_calls=sum(m.calls for m in llms),
        tool_calls=sum(len(a.tool_calls) for a in agents), messages=messages,
        # tool calls of a specialist that claimed nothing, plus exact duplicates
        wasted=sum(len(a.tool_calls) if a.name in ("web", "network", "vulnerability", "solo")
                   and a.name not in claimants else a.duplicate_calls for a in agents),
        agents=sum(m.calls > 0 for m in llms), seconds=round(seconds, 1),
        budget_hit=budget.hit, replayed_tools=replayed,
        max_prompt=max(getattr(m.llm, "max_prompt", 0) for m in llms))
    row.update(await audit_other(decisions, target, gateway))
    row["decisions"] = [{k: d.get(k) for k in ("claim", "decision", "claimed_by", "reason")}
                        for d in decisions]
    row["selection"] = selection
    return row


# ---------- --fake: checks the whole script without Docker or LLM ----------

def fake_world(app, key, setup):
    """A fake app with the same endpoints as the answer key, and scripted agents that
    also invent one SQL injection. This tests the SCRIPT: its numbers are not results."""
    from demo_step3 import FakeLLM
    target, truth = key["target"], [endpoint_in(e) for e in key["expected_findings"]]
    real = [e for e in key["expected_findings"]]

    class Gateway:
        def describe(self, names):
            return [{"name": n, "description": "fake"} for n in names]

        async def call(self, tool, params):
            url = str(params.get("url", ""))
            if tool == "nmap_ports":
                return {"tool": tool, "status": "completed", "url": url, "ports_scanned": "22,3306",
                        "open_ports": [{"port": "3306", "service": "mysql"}]}
            if tool == "check_headers":
                return {"tool": tool, "url": url, "findings": [
                    {"header": "X-Frame-Options", "state": "missing"}]}
            if tool == "sqlmap_endpoint":
                return {"tool": tool, "status": "completed", "url": url,
                        "vulnerable": endpoint_in(url) in truth}
            return {"tool": tool, "status": "completed", "url": url,
                    "discovered": [{"url": target + e, "exists": True} for e in truth]}

    def use(tool, url=target):
        return {"action": "tool", "tool": tool, "params": {"url": url}}

    def final(*claims):
        return {"action": "final", "summary": "done", "claims": list(claims)}

    def retest(messages):
        claim = re.search(r'"(.*)"', messages[1]["content"]).group(1)
        low = claim.lower()
        if "sql injection" in low:
            return use("sqlmap_endpoint", target + endpoint_in(claim))
        return use("nmap_ports" if "port " in low else "check_headers")

    def verdict(messages):
        last, claim = messages[-1]["content"], messages[1]["content"].lower()
        good = '"vulnerable": true' in last or ("sql injection" not in claim and "vulnerable" not in last)
        return {"action": "final", "verdict": "confirmed" if good else "rejected",
                "confidence": 0.9, "summary": "re-tested"}

    invented = "SQL injection on /invented/page (parameter x)"
    header, port = "Missing security header X-Frame-Options on /", "Port 3306 (mysql) is open"
    scripts = {
        "solo": lambda: FakeLLM([use("sqlmap_checkup"), final(*real, invented, header, port)]),
        "recon": lambda: FakeLLM([use("crawl"), final("Endpoint / is exposed")]),
        "web": lambda: FakeLLM([use("sqlmap_checkup"), final(*real, invented, header)]),
        "network": lambda: FakeLLM([use("nmap_ports"), final(port)]),
        "vulnerability": lambda: FakeLLM([final()]),
        "validator": lambda: FakeLLM([retest, verdict], repeat=True)}
    return Gateway(), lambda name: scripts[name]()


# ---------- results ----------

def load_rows(folder):
    path = folder / "runs.jsonl"
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def ratio(a, b):
    return round(a / b, 3) if b else None


def summary(rows):
    """Quality is pooled over the runs; cost is the mean per run (sd = spread)."""
    out = []
    for app in [*APPS, "ALL"]:
        for setup in SETUPS:
            g = [r for r in rows if r["valid"] and r["setup"] == setup and app in (r["app"], "ALL")]
            if not g:
                continue
            t = lambda k: sum(r[k] for r in g)
            mean = lambda k: round(statistics.mean(r[k] for r in g), 1)
            sd = lambda k: round(statistics.stdev(r[k] for r in g), 1) if len(g) > 1 else 0.0
            out.append({
                "app": app, "setup": setup, "runs": len(g), "tp": t("tp"), "fp": t("fp"), "fn": t("fn"),
                "precision": ratio(t("tp"), t("tp") + t("fp")),
                "recall": ratio(t("tp"), t("tp") + t("fn")),
                "other_true": t("other_true"), "other_false": t("other_false"),
                "other_unknown": t("other_unknown"),
                "verified": ratio(t("verified"), t("confirmed")),
                "tokens": mean("tokens"), "tokens_sd": sd("tokens"),
                "seconds": mean("seconds"), "seconds_sd": sd("seconds"),
                "tool_calls": mean("tool_calls"), "wasted": mean("wasted"),
                "messages": mean("messages"), "agents": mean("agents"),
                "budget_hits": sum(r["budget_hit"] for r in g)})
    return out


def show(folder):
    rows = load_rows(folder)
    table = summary(rows)
    if not table:
        print(f"no valid run in {folder} yet")
        return
    cols = [("app", 11), ("setup", 9), ("runs", 5), ("tp", 4), ("fp", 4), ("fn", 4),
            ("precision", 10), ("recall", 8), ("other_true", 11), ("other_false", 12),
            ("verified", 9), ("tokens", 9), ("seconds", 9), ("tool_calls", 11),
            ("wasted", 7), ("messages", 9), ("budget_hits", 12)]
    print("\n" + "".join(f"{c:<{w}}" for c, w in cols))
    last = None
    for r in table:
        if last not in (None, r["app"]):
            print()
        last = r["app"]
        print("".join(f"{str(r[c]):<{w}}" for c, w in cols))
    print("\nprecision/recall: SQL injection only, against the hidden answer keys."
          "\nother_true/false: confirmed header, cookie and port claims, compared with the tools."
          "\ntokens, seconds, tool_calls, wasted, messages: mean per run.")
    bad = [r for r in rows if not r["valid"]]
    if bad:
        print(f"{len(bad)} failed attempt(s) not counted; last error: {bad[-1]['error'][:160]}")
    with (folder / "summary.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(table[0]))
        w.writeheader()
        w.writerows(table)
    print(f"saved: {folder / 'summary.csv'} and {folder / 'runs.jsonl'}")


def targets_up(apps):
    import requests
    for app in apps:
        url = json.loads((KEYS / f"{app}.json").read_text(encoding="utf-8"))["target"]
        try:
            requests.get(url, timeout=5)
        except requests.RequestException:
            raise SystemExit(f"{app} does not answer on {url}. Start the apps first:\n"
                             "  docker compose -f compose.phase8.yml up -d")


async def main(args):
    folder = Path(args.out) / ("fake" if args.fake else
                               re.sub(r"[^\w.-]+", "_", f"{args.provider}_{args.model}")
                               + ("_fresh" if args.fresh else ""))
    if args.table:
        return show(folder)
    folder.mkdir(parents=True, exist_ok=True)
    if args.fake:       # always start the check from zero
        for name in ("runs.jsonl", "tool_cache.json"):
            (folder / name).unlink(missing_ok=True)
    else:
        targets_up(args.apps)

    # results from different settings must never be mixed in one table
    settings = {"provider": args.provider, "model": args.model, "budget": args.budget,
                "discovery": "crawl", "fresh_tools": args.fresh, "solo_steps": SOLO_STEPS, "num_ctx": NUM_CTX}
    manifest = folder / "settings.json"
    if manifest.exists() and json.loads(manifest.read_text()) != settings:
        raise SystemExit(f"{folder} holds runs made with other settings. Use another --out.")
    manifest.write_text(json.dumps(settings, indent=2))

    done = {(r["app"], r["setup"], r["repeat"]) for r in load_rows(folder) if r["valid"]}
    plan = []
    for rep in range(1, args.repeats + 1):
        for i, app in enumerate(args.apps):
            k = (rep + i) % len(args.setups)    # change who goes first
            plan += [(app, s, rep) for s in args.setups[k:] + args.setups[:k]]
    todo = [p for p in plan if p not in done]
    print(f"=== {len(todo)} runs to do, {len(plan) - len(todo)} already done | "
          f"{args.provider}:{args.model} | {folder} ===")
    for n, (app, setup, rep) in enumerate(todo, 1):
        print(f"\n[{n}/{len(todo)}] {app} | {setup} | repeat {rep} | {datetime.now():%H:%M:%S}")
        row = await one_run(app, setup, rep, args, folder)
        row["date"] = datetime.now().isoformat(timespec="seconds")
        with (folder / "runs.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")
        if row["valid"]:
            print(f"  -> TP={row['tp']} FP={row['fp']} FN={row['fn']} | other claims "
                  f"{row['other_true']} true, {row['other_false']} false | "
                  f"{row['tokens']} tokens | {row['seconds']}s"
                  + (" | TOKEN BUDGET REACHED" if row["budget_hit"] else "")
                  + (" | CONTEXT ALMOST FULL" if row["max_prompt"] > 0.9 * NUM_CTX else ""))
        else:
            print(f"  -> NOT VALID: {row['error'][:300]}")
            if "429" in row["error"] or "Connect" in row["error"]:
                print("  The LLM is not available (limit reached or not started). "
                      "Launch the same command again later: finished runs are kept.")
                break
    show(folder)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--fake", action="store_true", help="check the script, no Docker/LLM")
    p.add_argument("--apps", nargs="+", choices=APPS, default=list(APPS))
    p.add_argument("--setups", nargs="+", choices=SETUPS, default=list(SETUPS))
    p.add_argument("--repeats", type=int, default=None, help="default 3 (1 with --fake)")
    p.add_argument("--provider", choices=list(MODELS), default="ollama")
    p.add_argument("--model", default=None)
    p.add_argument("--budget", type=int, default=80000, help="max tokens per run")
    p.add_argument("--fresh", action="store_true", help="never reuse a tool result")
    p.add_argument("--table", action="store_true", help="only print the saved results")
    p.add_argument("--out", default="results/compare")
    a = p.parse_args()
    a.repeats = a.repeats or (1 if a.fake else 3)
    a.model = a.model or MODELS[a.provider]
    asyncio.run(main(a))
