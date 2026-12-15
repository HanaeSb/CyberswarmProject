from core.evidence import VERDICTS
from core.messages import Message
from agents.base import Agent, parse_json

VALIDATOR_TOOLS = ["sqlmap_endpoint", "sqlmap_checkup", "check_headers", "check_cookies",
                   "nmap_ports", "cve_lookup"]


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
            "confirmed = your own test reproduces the issue. "
            "rejected = your own test clearly shows it is absent. "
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

        try:
            self.store.add_verdict(fid, self.name, verdict, reason)
        except ValueError as e:  # e.g. asked to validate its own claim
            await self.bus.send(Message(self.name, msg.sender, "info",
                                        {"finding_id": fid, "error": str(e)}))
            return

        await self.bus.send(Message(
            self.name, msg.sender, "verdict",
            {"finding_id": fid, "verdict": verdict, "reason": reason},
            result["observations"], confidence=confidence))
