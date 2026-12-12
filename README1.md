# CyberSwarm: multi-agent cybersecurity investigation

Module project "Multi-Agent Systems", **Projet 7: CyberSwarmBench** (IDSCC5, ENSAO, instructor A. Kerkri).
The full assignment is in `Projet 7 cybersec.pdf`. Read sections 3, 4, 5 and 9 first: they are what the code implements.

**The research question:** does a team of specialised security agents that check each other beat one strong agent that does everything alone?

This README is a handover. It explains what exists, how to run it, what the results are so far, and what is left to do.

---

## 1. Where the project stands (short version)

| Phase | What | Status |
|---|---|---|
| 1 | MCP tool server (nmap, sqlmap, headers, cookies, SSL, discovery, reports) + the original single agent | Done |
| 2 | A2A message bus, EvidenceStore, generic `Agent` (ReAct loop), Recon agent | Done |
| 3 | Web Security agent, Validator agent, Coordinator with an explainable decision rule | Done |
| 4 | Trust scores T_i(t), stricter proof for low-trust agents, dynamic agent selection, pick the most trusted agent, epsilon-greedy exploration | Done |
| 5 | Experiment: single agent vs fixed team vs dynamic team, scored against ground truth | **In progress** (works, results printed, not saved yet) |
| 6+ | More agents, cyber-range, remediation, Docker + dashboard | Not started |

**Important:** every run so far uses **fake (scripted) mode**: the LLMs and the tools are replaced by scripted answers, so the results are reproducible and need no GPU and no target. The real mode (Ollama + Juice Shop) exists for one demo but has not been used for the experiments.

---

## 2. The idea in one picture

```
            Coordinator  (no LLM, no tools: routes messages + applies decision rules)
           /     |      \
      Recon    Web(s)   Validator
         \       |       /
          MCP tool server  ->  nmap, sqlmap, HTTP checks ... on localhost only
```

- **A2A = agents talking** (the message bus). **MCP = agents using tools** (the tool server).
- An agent's finding is only a **claim** (a hypothesis). It is never accepted just because an agent said it.
- The **Validator** re-tests each claim with its *own* tool calls. It only sees the claim and the target, not the other agent's reasoning.
- The **Coordinator** decides `confirmed` / `rejected` / `uncertain` and updates the claimant's **trust score**.

Flow (spec section 4): `Observation -> Hypothesis -> Cross-agent verification -> Confirmed / Rejected / Uncertain`.

---

## 3. Code layout

The up-to-date code is in the `cyberswarm` folder (this repo). Expected layout:

```
cyberswarm/
├── tools.py            Phase 1: SecurityTools (the real scanners; nmap/sqlmap wrappers, report generation)
├── MCPServer.py        Phase 1: MCP-style tool server, maps tool names -> SecurityTools methods
├── agent.py            Phase 1: the ORIGINAL single agent (AgentIA, Ollama qwen2.5:7b, FastAPI websocket)
├── scope.json          allowed targets/ports (tools refuse anything out of scope)
│
├── core/
│   ├── bus.py          A2A MessageBus (send / receive / log / stats)
│   ├── messages.py     Message(sender, receiver, type, content, evidence_refs, confidence)
│   ├── evidence.py     EvidenceStore: findings, their state and verdict history
│   ├── llm.py          OllamaLLM (real mode)
│   ├── gateway.py      ToolGateway: agents -> MCP tools (real mode)
│   ├── trust.py        Phase 4: TrustTracker, T_i(t)
│   └── metrics.py      Phase 5: TP/FP/TN/FN, precision, recall
│
├── agents/
│   ├── base.py         generic Agent: ReAct loop, tool whitelist, duplicate/blocked call counters
│   ├── web.py          WebSecurityAgent (check_headers, check_cookies, sqlmap_checkup)
│   ├── validator.py    ValidatorAgent (re-tests claims, writes verdicts)
│   └── coordinator.py  Coordinator (selection, decision rule, trust updates)
│
├── demo_step2.py       Phase 2 demo
├── demo_step3.py       Phase 3: one full investigation, 5 scenarios, fake or real
├── demo_trust.py       Phase 4: trust evolving over several rounds
├── demo_team.py        Phase 4: two competing web agents, most trusted wins, exploration
└── run_experiment.py   Phase 5: the comparison experiment
```

### Key rules in the code (so you don't have to dig)

**Coordinator decision rule** (`agents/coordinator.py`, `decide()`):
- validator doesn't answer in time -> `uncertain`
- validator says `rejected` -> `rejected`
- validator says `confirmed` **and** has its own evidence **and** confidence >= required -> `confirmed`, otherwise `uncertain`
- validator says `uncertain` -> `uncertain`
- required confidence is **0.6** normally, **0.85** if the claimant's trust is below **0.4** (stronger proof for unreliable agents)

**Trust score** (`core/trust.py`, spec section 5), a Beta reputation:

```
T_i = (confirmed_i + 1) / (confirmed_i + rejected_i + 2)
```

A new agent starts at 0.5. Confirmed claims raise it, rejected claims lower it, `uncertain` changes nothing.

**Dynamic selection** (`Coordinator.select_agents()`):
1. A specialist is only called if the recon results contain one of its keywords (`http`, `/rest`, `login`, `cookie`, ...). If recon only sees SSH, the web agent is skipped.
2. If several agents have the same skill, the one with the highest trust is used (tie -> first in the list).
3. With probability `explore` (epsilon-greedy), another agent is tried instead, so a low-trust agent can win trust back.
4. `dynamic=False` gives the "fixed team" baseline: every specialist is always called.

Every choice is logged with its reason, so the behaviour is explainable.

---

## 4. Setup

Tested on Windows with Python 3.13.

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows
# source .venv/bin/activate     # Linux / macOS
pip install httpx requests fastapi fpdf reportlab
```

**Fake mode needs nothing else.** All demos below run in fake mode by default.

**Real mode also needs:**
- [Ollama](https://ollama.com) running locally, with a model pulled (the original agent uses `qwen2.5:7b`: `ollama pull qwen2.5:7b`)
- OWASP Juice Shop on `http://localhost:3000`: `docker run -d -p 3000:3000 bkimminich/juice-shop`
- `nmap` and `sqlmap` installed (on PATH, or in `tools/nmap/` and `tools/sqlmap/` next to `tools.py`)

> Real mode runs sqlmap and nmap. Only point it at your own local Juice Shop. `scope.json` is there to enforce that.

Run every command from the `cyberswarm` folder.

---

## 5. How to run each demo, and what you should see

### Phase 3: one investigation (`demo_step3.py`)

```bash
python demo_step3.py fake sqli     # real SQLi, validator reproduces it
python demo_step3.py fake fp       # web agent hallucinates a SQLi
python demo_step3.py fake silent   # validator never answers
python demo_step3.py fake weak     # real SQLi, but validator only 70% sure
python demo_step3.py fake noweb    # recon only finds SSH
python demo_step3.py real          # Ollama + real tools on Juice Shop (slow: sqlmap)
```

The output has sections: A2A messages, agent selection, coordinator decisions, findings in the store, trust scores, counters. Expected decisions:

| Scenario | Decision | Why |
|---|---|---|
| sqli | `CONFIRMED` | validator reproduced it, confidence 0.9 |
| fp | `REJECTED` | validator's own sqlmap finds nothing |
| silent | `UNCERTAIN` | no validator answer before the timeout |
| weak | `CONFIRMED` | 0.7 >= 0.6 and the web agent is new (trust 0.5) |
| noweb | no claim | web agent `skipped`: nothing web-related in recon |

### Phase 4: trust over time (`demo_trust.py`)

```bash
python demo_trust.py                    # default rounds: weak fp fp fp weak
python demo_trust.py sqli sqli fp sqli  # your own sequence
```

The **same** TrustTracker is kept across rounds. With the default sequence, round 1 and round 5 have the *same weak evidence*, but different outcomes because the web agent lost trust in between:

```
round 1  weak   trust 0.500 -> confirmed  -> 0.667
round 2  fp     trust 0.667 -> rejected   -> 0.500
round 3  fp     trust 0.500 -> rejected   -> 0.400
round 4  fp     trust 0.400 -> rejected   -> 0.333
round 5  weak   trust 0.333 -> uncertain  -> 0.333   (needs 0.85 now, only got 0.7)
```

### Phase 4: most trusted agent wins (`demo_team.py`)

Two web agents compete: `web_1` always claims a false SQLi on `/rest/user/login`, `web_2` claims the real one on `/rest/products/search`.

```bash
python demo_team.py              # 4 rounds, no exploration
python demo_team.py 10 0.2       # 10 rounds, explore 20% of the time
python demo_team.py 10 0.2 7     # same with random seed 7
```

Without exploration: round 1 is a tie, so `web_1` is picked, gets rejected (0.33). From round 2 on, `web_2` is always picked and confirmed. Final scores about `web_1=0.333, web_2=0.8`.
With `0.2`, some rounds print `EXPLORING: giving web_1 another chance`. The seed makes the "random" choices reproducible.

### Phase 5: the experiment (`run_experiment.py`)

```bash
python run_experiment.py
```

Runs the 5 fake scenarios with 3 setups (spec section 9):
- **single**: one agent with all the tools, no validator, every claim accepted;
- **fixed**: the team, every specialist always called, validator checks claims;
- **dynamic**: the team, coordinator chooses specialists (Phase 4).

Ground truth per scenario is in `SCENARIO_TRUTH` in `run_experiment.py` (sqli, weak, silent = 1 real SQLi; fp, noweb = nothing).

**Results so far (fake mode, totals over 5 scenarios):**

| Setup | Precision | Recall | Messages | Tool calls | Wasted calls |
|---|---|---|---|---|---|
| single | 0.75 | 1.0 | 0 | 5 | 1 |
| fixed | 1.0 | 0.667 | 41 | 13 | 1 |
| dynamic | 1.0 | 0.667 | 39 | 12 | 0 |

How to read it:
- **Verification removes false positives.** The single agent believes its own hallucination in `fp` (1 FP). Both teams reject it.
- **The teams miss one** because of `silent`: the validator never answers, so the real SQLi stays `uncertain` (counted as a miss). The single agent "finds" it because nobody checks it.
- **Dynamic is cheaper than fixed** with the same quality: in `noweb` it doesn't call the web agent at all (fewer messages, no wasted call).
- **The team costs much more** in messages and tool calls than one agent. Tokens are 0 in fake mode, so the real token cost is still unknown.

These numbers are printed only. **Nothing is saved to a file yet.**

---

## 6. Next steps (in suggested order)

1. **Save results** of `run_experiment.py` to CSV/JSON (one row per setup x scenario, plus totals) so they can go in the report and in plots.
2. **Unreliable-agent robustness test** (spec sections 5 and 9): make one agent lie, give stale data or be over-confident with some probability, and measure how precision/recall hold up with and without trust scores. `demo_team.py` is a good starting point.
3. **Real LLM runs**: run the experiment with Ollama on Juice Shop instead of fake mode, to get real token counts and times. `demo_step3.py real` already wires `OllamaLLM` + `ToolGateway`; `run_experiment.py` and `demo_trust.py` don't have a real mode yet.
4. **More agents**: Network agent (nmap is already an MCP tool), Remediation agent, Reporting agent (`generate_report` already exists in `tools.py`). Add them to `Coordinator.specialists` with keywords.
5. **Cyber-range scenarios** (spec section 7): real configurable scenarios on Juice Shop / DVWA / WebGoat with known ground truth, instead of scripted fakes.
6. **Remediation** (spec section 8): fix on a disposable copy, then re-test. Success = vulnerability gone AND app still works.
7. **Docker Compose + dashboard** (spec section 10): agents, bus, tools, targets in containers; dashboard showing agents, messages, trust scores, findings, cost. `agent.py` already has a FastAPI websocket that could feed it.

---

## 7. Tips

- Start by running `python demo_step3.py fake sqli` and reading the printed A2A messages: it is the fastest way to understand the flow.
- Fake mode is defined in `demo_step3.py` (`FakeLLM`, `FakeGateway`, `fake_llms`). To add a scenario, add it to `SCENARIOS`, give the fake gateway/LLMs its behaviour, and add its ground truth in `run_experiment.py`.
- `python core/trust.py` and `python core/metrics.py` each run a tiny self-test.
- Never run real mode against anything other than your local lab.
