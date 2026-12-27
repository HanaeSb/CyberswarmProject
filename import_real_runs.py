"""Show the REAL runs in the dashboard (it only reads its own format).

    python import_real_runs.py
    python -m uvicorn dashboard.app:app --port 8000

Reads   results/full_*.json                 (run_full.py: one investigation, all the agents)
        results/compare/*/runs.jsonl        (run_compare.py: single / fixed / dynamic)
Writes  results/dashboard/<id>.json         one file per investigation
        results/phase11_real_<model>/       the comparison, under "Cost & benchmarks"

Nothing is run or scanned, and the original results are not changed. Safe to run again:
the same result always gets the same id, so nothing appears twice.
"""
import argparse
import hashlib
import json
from datetime import datetime
from pathlib import Path

from agents.network import NETWORK_TOOLS
from agents.validator import VALIDATOR_TOOLS
from agents.vulnerability import VULN_TOOLS
from agents.web import WEB_TOOLS
from run_compare import SETUPS, summary

APP_NAMES = {"3000": "Juice Shop", "8080": "WebGoat", "8081": "DVWA"}
APP_KEYS = {"juiceshop": "Juice Shop", "dvwa": "DVWA", "webgoat": "WebGoat", "ALL": "All 3 apps"}
ROLES = {"recon": "Maps the target: pages and open ports",
         "coordinator": "Chooses the agents and takes the decisions (no LLM, no tools)",
         "web": "SQL injection, security headers and cookies",
         "network": "Open ports and services",
         "vulnerability": "Known vulnerabilities (CVE) of the versions found",
         "validator": "Re-tests every claim with its own tool calls",
         "remediation": "Proposes the fixes and tests one on a copy",
         "reporting": "Writes the final report"}
TOOLS = {"web": WEB_TOOLS, "network": NETWORK_TOOLS, "vulnerability": VULN_TOOLS,
         "validator": VALIDATOR_TOOLS}
SHOW_FIRST = "full_20261226_140447"     # complete example: SQL injection found, fixed, re-tested


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")


def investigation(run, name):
    """One results/full_*.json file, in the format of core/telemetry.py."""
    settings, cost, messages = run["settings"], run["cost"], run["messages"]
    per_agent, observations = run.get("per_agent", {}), run.get("observations", [])
    model = settings["brains"].split("/")[-1].removeprefix("ollama:")
    app = APP_NAMES.get(settings["target"].rstrip("/").rsplit(":", 1)[-1], settings["target"])
    created = datetime.strptime(name, "full_%Y%m%d_%H%M%S")
    names = sorted(set(per_agent) | {m[k] for m in messages for k in ("sender", "receiver")})
    decisions = [{**d, "independently_verified":
                  d["decision"] == "confirmed" and d.get("validator_verdict") == "confirmed"}
                 for d in run["decisions"]]
    return {
        "schema_version": 1, "id": hashlib.md5(name.encode()).hexdigest(),
        "title": f"REAL · {app} · {model} · {created:%d %b %H:%M}",
        "mode": "real", "status": "completed", "error": None,
        "created": created.isoformat(), "updated": created.isoformat(),
        "metadata": {**settings, "source": f"results/{name}.json"},
        "agents": [{"name": n, "role": ROLES.get(n, "Message participant"),
                    "allowed_tools": TOOLS.get(n, []),
                    "messages_sent": sum(m["sender"] == n for m in messages),
                    "messages_received": sum(m["receiver"] == n for m in messages),
                    "tool_calls": per_agent.get(n, {}).get("tool_calls"),
                    "blocked_calls": per_agent.get(n, {}).get("blocked_calls")} for n in names],
        "messages": messages, "hypotheses": run["findings"],
        "tool_calls": [{"id": o["id"], "agent": o["agent"], "tool": o["tool"],
                        "params": {"url": o.get("url")}, "started": o["timestamp"],
                        "status": o.get("status") or "returned", "duration_s": None}
                       for o in observations],
        "evidence": [{"id": o["id"], "agent": o["agent"], "tool": o["tool"],
                      "timestamp": o["timestamp"],
                      "raw": {k: v for k, v in o.items() if k not in ("id", "agent", "tool", "timestamp")}}
                     for o in observations],
        "trust": {"scores": run.get("trust", {}), "enabled": True,
                  "history": [{"agent": d["claimed_by"], "verdict": d["decision"],
                               "score": d["trust_after"]} for d in decisions]},
        "decisions": decisions,
        "cost": {"messages": cost["messages"], "gateway_calls": cost["tool_calls"],
                 "llm_calls": cost["llm_calls"], "total_units": cost["tokens"],
                 "budget_limit": None, "duration_s": cost["seconds"], "duplicate_calls": None,
                 "blocked_calls": sum(a.get("blocked_calls", 0) for a in per_agent.values()),
                 "message_chars": sum(len(json.dumps(m["content"], ensure_ascii=False)) for m in messages),
                 "unit_label": "Real LLM tokens"},
        "diagnosis": {"root_causes": None, "recon": None, "selection": run.get("selection", []),
                      "selected_agents": [], "remediation": run.get("remediation", []),
                      "report_file": run.get("report_file"),
                      "notes": f"Real run on {app}. Each observation is a summary: "
                               "the complete tool outputs are in the evidence folder."},
        "metrics": {}}


def web_and_ports(rows):
    """Split the header/cookie claims from the open ports (other_true counts both)."""
    ports = sum(d["decision"] == "confirmed" and d["claim"].lower().startswith("port ")
                and "sql injection" not in d["claim"].lower() and "cve" not in d["claim"].lower()
                for r in rows for d in r["decisions"])
    return sum(r["other_true"] for r in rows) - ports, ports


def comparison(folder):
    """The runs of run_compare.py: (manifest, summary) for the benchmark view."""
    lines = (folder / "runs.jsonl").read_text(encoding="utf-8").splitlines()
    rows = [r for r in map(json.loads, filter(None, map(str.strip, lines))) if r["valid"]]
    settings = json.loads((folder / "settings.json").read_text(encoding="utf-8"))
    out = []
    for s in summary(rows):
        group = [r for r in rows if r["setup"] == s["setup"] and s["app"] in (r["app"], "ALL")]
        web, ports = web_and_ports(group)
        out.append({"app": APP_KEYS[s["app"]], "setup": s["setup"], "runs": s["runs"],
                    "found": s["tp"], "expected": s["tp"] + s["fn"], "false_alarms": s["fp"],
                    "precision": s["precision"], "recall": s["recall"], "web_problems": web,
                    "open_ports": ports, "verified": s["verified"], "tokens": s["tokens"],
                    "seconds": s["seconds"], "tool_calls": s["tool_calls"], "messages": s["messages"]})
    out.sort(key=lambda r: (r["app"] != APP_KEYS["ALL"], list(APP_KEYS.values()).index(r["app"]),
                            SETUPS.index(r["setup"])))
    manifest = {"mode": "real", "budget_unit": "tokens", "model": settings["model"],
                "budget": settings["budget"], "discovery": settings["discovery"]}
    return manifest, out


def main(results="results"):
    results = Path(results)
    files = sorted(results.glob("full_*.json"), key=lambda p: (p.stem == SHOW_FIRST, p.stem))
    shown = 0
    for path in files:      # the dashboard opens the file written last
        run = json.loads(path.read_text(encoding="utf-8"))
        if run["settings"]["brains"] == "scripted" or not run["decisions"]:
            print(f"skipped {path.name}: scripted agents, or no claim in this run")
            continue
        data = investigation(run, path.stem)
        write(results / "dashboard" / f"{data['id']}.json", data)
        print(f"added   {data['title']}")
        shown += 1
    for folder in sorted((results / "compare").glob("*")):
        if folder.name == "fake" or not (folder / "runs.jsonl").is_file():
            continue
        manifest, rows = comparison(folder)
        name = "phase11_real_" + "".join(c if c.isalnum() else "_" for c in folder.name)
        write(results / name / "manifest.json", manifest)
        write(results / name / "summary.json", rows)
        print(f"added   comparison {name}: {sum(r['runs'] for r in rows if r['app'] == APP_KEYS['ALL'])} runs")
    print(f"\n{shown} real investigations. Now: python -m uvicorn dashboard.app:app --port 8000")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--results", default="results")
    main(p.parse_args().results)
