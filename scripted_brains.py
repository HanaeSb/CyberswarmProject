"""Scripted brains for `python run_full.py --scripted`: no Ollama, but they read the
REAL tool results, so the whole pipeline (tools, messages, decisions, fix, report)
can be checked in a few minutes. Real experiments always use the real LLM."""
import json
import re

from demo_step3 import FakeLLM
from demo_network import validator_judges
from demo_remediation import validator_tool, remediation_llm
from demo_report import reporting_writes

TARGET = "http://localhost:3000"
LAB_APP_PORTS = {3000, 3001, 8080, 8081}   # our lab apps themselves are not findings
PORT_RE = re.compile(r'"port": "?(\d+)"?[^}]*?"service": "([^"]*)"(?:[^}]*?"version": "([^"]*)")?')


def observations(messages):
    return " ".join(m["content"] for m in messages if m["content"].startswith("Observation:"))


def open_ports(text):
    return [(int(p), s, v or "") for p, s, v in PORT_RE.findall(text)]


def recon_final(messages):
    text = observations(messages)
    claims = ["Endpoint /rest/products/search is exposed"] if "/rest" in text or "200" in text else []
    claims += [f"Port {p} ({s}) is open" for p, s, _ in open_ports(text) if p not in LAB_APP_PORTS]
    return {"action": "final", "summary": "mapped the target", "claims": claims}


def web_final(messages):
    if '"vulnerable": true' in messages[-1]["content"]:
        return {"action": "final", "summary": "sqlmap found an injection in the search",
                "claims": ["SQL injection on /rest/products/search (parameter q)"]}
    return {"action": "final", "summary": "no injectable parameter found", "claims": []}


def network_final(messages):
    claims = [f"Port {p} ({s}{', ' + v if v else ''}) is open"
              for p, s, v in open_ports(messages[-1]["content"]) if p not in LAB_APP_PORTS]
    return {"action": "final", "summary": "port scan done", "claims": claims}


def scripted_llms():
    return {
        "recon": FakeLLM([{"action": "tool", "tool": "discover", "params": {"url": TARGET}},
                          {"action": "tool", "tool": "nmap_ports", "params": {"url": TARGET}},
                          recon_final]),
        "web": FakeLLM([{"action": "tool", "tool": "sqlmap_checkup", "params": {"url": TARGET}},
                        web_final]),
        "network": FakeLLM([{"action": "tool", "tool": "nmap_ports", "params": {"url": TARGET}},
                            network_final]),
        "vulnerability": FakeLLM([{"action": "final", "summary": "no CVE match", "claims": []}]),
        "validator": FakeLLM([validator_tool, validator_judges], repeat=True),
        "remediation": remediation_llm("parameterize_search"),
        "reporting": FakeLLM([reporting_writes]),
    }
