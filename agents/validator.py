import re

from core.evidence import VERDICTS
from core.messages import Message
from agents.base import Agent, parse_json

VALIDATOR_TOOLS = ["sqlmap_endpoint", "sqlmap_checkup", "check_headers", "check_cookies",
                   "nmap_ports", "cve_lookup"]


def tool_verdict(claim: str, raws: list, target: str):
    """What the validator's OWN tool result says about a "missing header/cookie flag"
    claim: "confirmed", "rejected", or None when the tools do not settle it.

    These are yes/no facts written in the tool result, so no LLM judgment is needed.
    Everything else (SQL injection, ports, CVEs) returns None: the LLM decides.
    """
    low = claim.lower()
    if "missing" not in low:
        return None
    answers = set()
    for raw in raws:
        if (not isinstance(raw, dict) or raw.get("error")
                or not str(raw.get("url", "")).startswith(target.rstrip("/"))):
            continue
        if raw.get("tool") == "check_headers" and "header" in low:
            named = [f for f in raw.get("findings", []) if f["header"].lower() in low]
            if len(named) == 1:      # several headers in one claim: not a yes/no fact
                answers.add("confirmed" if named[0]["state"] == "missing" else "rejected")
        if raw.get("tool") == "check_cookies" and "cookie" in low:
            flags = [x for x in ("secure", "httponly", "samesite")
                     if re.search(rf"\b{x}\b", low)]
            named = [f for f in raw.get("findings", [])
                     if re.search(rf"\b{re.escape(f['cookie_name'].lower())}\b", low)]
            if len(flags) == 1 and len(named) == 1:
                missing = {i["flag"].lower() for i in named[0]["issues"]}
                answers.add("confirmed" if flags[0] in missing else "rejected")
    return answers.pop() if len(answers) == 1 else None


class _LastAnswer:

    def __init__(self, llm):
        self.llm = llm
        self.last = None

    def should_drop_reply(self):
        drop = getattr(self.llm, "should_drop_reply", None)
        return bool(drop and drop())

    async def chat(self, messages):
        self.last = await self.llm.chat(messages)
        return self.last


class ValidatorAgent(Agent):

    def __init__(self, bus, store, gateway, llm, name="validator", max_steps=4):
        role = ("Independently verify a security claim made by another agent. "
                "Re-run your own tests; do not trust the claim.")
        self._recorder = _LastAnswer(llm)
        super().__init__(name, role, VALIDATOR_TOOLS, bus, store, gateway,
                         self._recorder, max_steps)

    def system_prompt(self) -> str:
        tools = self.gateway.describe(self.allowed_tools)
        tool_txt = "\n".join(f"- {t['name']}: {t['description']}" for t in tools)
        return (
            f"You are the {self.name} agent in a cybersecurity team.\n"
            f"Your role: {self.role}\n\n"
            f"You may ONLY use these tools:\n{tool_txt}\n\n"
            "Answer with ONE JSON object per turn, nothing else.\n"
            'To call a tool: {"action": "tool", "tool": "<name>", "params": {"url": "<target>"}}\n'
            "To re-test a claimed SQL injection, test THE EXACT ENDPOINT AND PARAMETER named "
            'in the claim: {"action": "tool", "tool": "sqlmap_endpoint", '
            '"params": {"url": "<target><endpoint>", "param": "<parameter>"}}\n'
            "To re-check a claimed open port, scan ONLY that port: "
            '{"action": "tool", "tool": "nmap_ports", "params": {"url": "<target>", "ports": "<port>"}}\n'
            "To re-check a claimed CVE: first scan the port named in the claim with "
            "nmap_ports to read the REAL version yourself, then cve_lookup that version.\n"
            "Never invent a parameter name. If the claim names no parameter, or your tool "
            'says "inconclusive", your verdict is uncertain, not rejected.\n'
            'To finish: {"action": "final", "verdict": "confirmed|rejected|uncertain", '
            '"confidence": <0..1>, "summary": "<reason based on YOUR tool results>"}\n'
            "Your verdict is about the CLAIM: is the sentence true or false? "
            "confirmed = your own test shows the claim is TRUE. "
            "rejected = your own test shows the claim is FALSE. "
            "Example: the claim says 'Missing header X'. If your tool shows X is missing, "
            "the claim is TRUE: confirmed. If your tool shows X is present, the claim is "
            "FALSE: rejected. "
            "uncertain = tool error, timeout or inconclusive result."
        )

    def _read_verdict(self, result: dict) -> tuple:
        data = parse_json(self._recorder.last or "") or {}
        verdict = data.get("verdict", "uncertain")
        if verdict not in VERDICTS:
            verdict = "uncertain"
        try:
            confidence = min(max(float(data.get("confidence", 0.5)), 0.0), 1.0)
        except (TypeError, ValueError):
            confidence = 0.5
        reason = result.get("summary", "")
        if not result["observations"]:
            verdict, confidence = "uncertain", 0.0
            reason = "No independent evidence collected. " + reason
        return verdict, confidence, reason

    async def handle(self, msg: Message) -> None:
        if msg.type != "verify_request":
            return
        fid = msg.content["finding_id"]
        task = (f"Claim to verify: \"{msg.content['claim']}\"\n"
                f"Target: {msg.content['target']}\n"
                "Run your own tests on the target and give a verdict.")
        result = await self.react(task)
        verdict, confidence, reason = self._read_verdict(result)
        raws = [self.store.observations[r]["raw"] for r in result["observations"]]

        # A re-test that timed out or came back inconclusive is NOT evidence the claim
        # is false. Never let it become a rejection: that both misses a real finding
        # and unfairly drops the author's trust. Make it uncertain instead.
        if verdict == "rejected" and any(
                isinstance(x, dict) and x.get("status") in ("timeout", "inconclusive")
                for x in raws):
            verdict, confidence = "uncertain", 0.3
            reason = ("Re-test did not complete (timeout/inconclusive), so the claim can "
                      "be neither confirmed nor rejected. " + reason)

        # The LLM sometimes reads the tool result correctly and still gives the opposite
        # verdict. For yes/no facts the tool result wins; the LLM's own answer is kept,
        # so its error rate can still be measured.
        llm_verdict = verdict
        fact = tool_verdict(msg.content["claim"], raws, msg.content["target"])
        if fact and fact != verdict:
            verdict, confidence = fact, 0.9
            reason = f"Tool result decides ({fact}); the LLM had said {llm_verdict}. " + reason

        try:
            self.store.add_verdict(fid, self.name, verdict, reason)
        except ValueError as e:  # e.g. asked to validate its own claim
            await self.bus.send(Message(self.name, msg.sender, "info",
                                        {"finding_id": fid, "error": str(e)}))
            return

        await self.bus.send(Message(
            self.name, msg.sender, "verdict",
            {"finding_id": fid, "verdict": verdict, "reason": reason,
             "llm_verdict": llm_verdict},
            result["observations"], confidence=confidence))
