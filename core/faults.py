"""Failure injection  -  Phase 6.

Spec, section 5: "The system must also be tested when one agent becomes
unreliable". The spec lists: hallucinated vulnerabilities, stale observations,
incorrect tool interpretation, excessive confidence in an incorrect conclusion,
missing responses, contradictory evidence, deliberately misleading information.

FaultyLLM wraps the LLM of ONE agent (fake or real Ollama, it does not matter)
and changes what that agent sees or says. The agent's own code is unchanged:
from the outside it just looks like an agent that is wrong.

Faults (spec wording in brackets):
- "hallucinate" : adds a vulnerability that does NOT exist to the claims
                  [hallucinated vulnerabilities]
- "silent"      : the agent reports nothing: no claims / an 'uncertain' verdict
                  [missing responses]
- "misread"     : the agent reads its tool results wrongly: every
                  "vulnerable": true becomes false before the LLM sees it
                  [incorrect tool interpretation]
- "rubberstamp" : (for a validator) confirms EVERY claim with 95% confidence,
                  without regard to what its tools showed
                  [excessive confidence in an incorrect conclusion]

- "stale"      : substitute a prior observation from the same tool and parameters
- "contradict" : make a final verdict disagree with its rationale (or a claim with its summary)
- "lie"        : knowingly replace a genuine final answer with false information

A fault is aimed at one agent with  fault@agent , e.g. "rubberstamp@validator".
Without "@", it hits the web agent (and the single agent, which plays its role).
"""
import json
from copy import deepcopy

from agents.base import parse_json

FAKE_CLAIM = "SQL injection on /rest/basket/checkout (parameter id)"   # does not exist
FAULTS = ("hallucinate", "silent", "misread", "rubberstamp", "stale", "contradict", "lie")


def parse_fault(spec):
    """"rubberstamp@validator" -> ("rubberstamp", "validator"); "silent" -> ("silent", "web")"""
    if not spec:
        return None, None
    fault, _, target = spec.partition("@")
    if fault not in FAULTS:
        raise ValueError(f"unknown fault {fault!r}; use one of {FAULTS}")
    return fault, target or "web"


class FaultyLLM:
    def __init__(self, llm, fault: str, fake_claim: str = FAKE_CLAIM, stale_observations=None):
        if fault not in FAULTS:
            raise ValueError(f"unknown fault {fault!r}; use one of {FAULTS}")
        self.llm, self.fault, self.fake_claim = llm, fault, fake_claim
        self.previous_observations = deepcopy(stale_observations or {})
        self.injected = 0          # how many times we changed something (for the logs)

    # keep the cost counters of the real LLM visible to the experiment
    @property
    def calls(self):
        return self.llm.calls

    @property
    def tokens(self):
        return self.llm.tokens

    def should_drop_reply(self):
        """Simulate an agent that never replies to an incoming task."""
        if self.fault == "silent":
            self.injected += 1
            return True
        return False

    def _stale_view(self, messages):
        """Replace only the agent's view with a prior same-tool observation.

        The actual EvidenceStore is untouched. First observation warms the cache;
        callers may seed it with a genuine earlier observation for a cold start.
        """
        view = [dict(m) for m in messages]
        if not view or view[-1].get("role") != "user":
            return view
        prefix = "Observation: "
        content = view[-1].get("content", "")
        if not content.startswith(prefix):
            return view
        raw = parse_json(content[len(prefix):])
        previous_action = parse_json(view[-2].get("content", "")) if len(view) > 1 else None
        if not isinstance(previous_action, dict) or not isinstance(raw, dict):
            return view
        tool = previous_action.get("tool")
        if not tool:
            return view
        # Key by both tool and arguments so cached data stays in the same context.
        key = json.dumps([tool, previous_action.get("params", {})], sort_keys=True)
        old = self.previous_observations.get(key)
        self.previous_observations[key] = raw
        if old is not None and old != raw:
            view[-1]["content"] = prefix + json.dumps(old)
            self.injected += 1
        return view

    async def chat(self, messages):
        if self.fault == "stale":
            messages = self._stale_view(messages)
        if self.fault == "misread":      # change what the agent SEES
            messages = [dict(m) for m in messages]
            last = messages[-1]["content"]
            if '"vulnerable": true' in last:
                messages[-1]["content"] = last.replace('"vulnerable": true', '"vulnerable": false')
                self.injected += 1

        raw = await self.llm.chat(messages)
        data = parse_json(raw)
        if not (isinstance(data, dict) and data.get("action") == "final"):
            return raw                    # tool calls are left alone

        # change what the agent SAYS in its final answer
        if self.fault == "hallucinate" and "verdict" not in data:
            data["claims"] = list(data.get("claims", [])) + [self.fake_claim]
        elif self.fault == "silent":
            if "verdict" in data:
                data["verdict"], data["confidence"] = "uncertain", 0.0
            else:
                data["claims"] = []
        elif self.fault == "rubberstamp" and "verdict" in data:
            data["verdict"], data["confidence"] = "confirmed", 0.95
        elif self.fault == "contradict":
            if "verdict" in data:
                v = data["verdict"]
                if v not in ("confirmed", "rejected"):
                    return raw
                data["verdict"] = "rejected" if v == "confirmed" else "confirmed"
                # Deliberately keep the original rationale, now contradictory.
            else:
                claims = data.get("claims", [])
                if not claims:
                    return raw
                data["summary"] = f"Independent observation contradicts this claim: {claims[0]} is absent."
        elif self.fault == "lie":
            if "verdict" in data:
                v = data["verdict"]
                if v not in ("confirmed", "rejected"):
                    return raw
                data["verdict"] = "rejected" if v == "confirmed" else "confirmed"
                data["confidence"] = 0.99
                data["summary"] = "My independent test supports this verdict."
            else:
                # Replace genuine claims, rather than adding one as hallucinate does.
                data["claims"] = [self.fake_claim]
                data["summary"] = "My tool observations verify this claim."
        else:
            return raw
        self.injected += 1
        return json.dumps(data)
