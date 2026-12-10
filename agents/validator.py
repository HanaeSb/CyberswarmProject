from core.evidence import VERDICTS
from core.messages import Message
from agents.base import Agent, parse_json

VALIDATOR_TOOLS = ["sqlmap_checkup", "check_headers", "check_cookies"]


class _LastAnswer:
    """Wraps the LLM to remember its last answer (the final verdict JSON).

    Agent.react() only returns summary/claims, so we read the verdict here
    instead of changing agents/base.py. Counters stay on the real LLM.
    """

    def __init__(self, llm):
        self.llm = llm
        self.last = None

    async def chat(self, messages):
        self.last = await self.llm.chat(messages)
        return self.last


class ValidatorAgent(Agent):
    """Re-tests a claim with its OWN tool calls and gives a verdict.

    Rules:
    - it only sees the claim and the target, not the claimant's reasoning;
    - a verdict without at least one own observation is downgraded to 'uncertain';
    - the EvidenceStore refuses a verdict on its own claim.
    """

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
