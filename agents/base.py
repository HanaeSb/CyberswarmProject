import json
import re

from core.messages import Message


def parse_json(text: str):
    """Extract a JSON object from an LLM answer, or None."""
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    m = re.search(r"\{.*\}", text, re.DOTALL)
    if m:
        try:
            return json.loads(m.group())
        except json.JSONDecodeError:
            pass
    return None


class Agent:
    def __init__(self, name, role, allowed_tools, bus, store, gateway, llm, max_steps=4):
        self.name = name
        self.role = role
        self.allowed_tools = list(allowed_tools)
        self.bus = bus
        self.store = store
        self.gateway = gateway
        self.llm = llm
        self.max_steps = max_steps
        self.tool_calls = []     
        self.blocked_calls = 0    

    @property
    def duplicate_calls(self) -> int:
        return len(self.tool_calls) - len(set(self.tool_calls))

    def system_prompt(self) -> str:
        tools = self.gateway.describe(self.allowed_tools)
        tool_txt = "\n".join(f"- {t['name']}: {t['description']}" for t in tools)
        return (
            f"You are the {self.name} agent in a cybersecurity team.\n"
            f"Your role: {self.role}\n\n"
            f"You may ONLY use these tools:\n{tool_txt}\n\n"
            "Answer with ONE JSON object per turn, nothing else.\n"
            'To call a tool: {"action": "tool", "tool": "<name>", "params": {"url": "<target>"}}\n'
            'To finish: {"action": "final", "summary": "<short>", "claims": ["<claim>", ...]}\n'
            "Only claim what the tool results actually show. "
            "If you saw nothing, return an empty claims list."
        )

    async def use_tool(self, tool: str, params: dict):
        if tool not in self.allowed_tools:
            self.blocked_calls += 1
            return None, {"error": f"Tool '{tool}' is not allowed for {self.name}. "
                                   f"Allowed: {self.allowed_tools}"}
        self.tool_calls.append((tool, json.dumps(params, sort_keys=True)))
        result = await self.gateway.call(tool, params)
        obs_id = self.store.add_observation(self.name, tool, result)
        return obs_id, result

    async def react(self, task: str) -> dict:
        messages = [
            {"role": "system", "content": self.system_prompt()},
            {"role": "user", "content": task},
        ]
        obs_ids = []
        for _ in range(self.max_steps):
            raw = await self.llm.chat(messages)
            data = parse_json(raw)
            messages.append({"role": "assistant", "content": raw})

            if not isinstance(data, dict) or "action" not in data:
                messages.append({"role": "user",
                                 "content": "Invalid answer. Reply with one JSON object."})
                continue

            if data["action"] == "final":
                return {"summary": data.get("summary", ""),
                        "claims": data.get("claims", []),
                        "observations": obs_ids}

            if data["action"] == "tool":
                obs_id, result = await self.use_tool(data.get("tool", ""),
                                                     data.get("params", {}))
                if obs_id:
                    obs_ids.append(obs_id)
                messages.append({"role": "user",
                                 "content": "Observation: " + json.dumps(result)[:1500]})
                continue

            messages.append({"role": "user",
                             "content": "Unknown action. Use 'tool' or 'final'."})

        return {"summary": "max steps reached", "claims": [], "observations": obs_ids}

    async def handle(self, msg: Message) -> None:
        if msg.type != "task":
            return
        result = await self.react(msg.content["task"])
        evidence = result["observations"]
        if not result["claims"]:
            await self.bus.send(Message(self.name, msg.sender, "info",
                                        {"summary": result["summary"]}, evidence))
            return
        for claim in result["claims"]:
            finding = self.store.add_hypothesis(claim, self.name, evidence)
            await self.bus.send(Message(
                self.name, msg.sender, "claim",
                {"finding_id": finding.id, "claim": claim, "summary": result["summary"]},
                evidence))

    async def run(self) -> None:
        while True:
            msg = await self.bus.receive(self.name)
            if msg.type == "info" and msg.content.get("command") == "stop":
                break
            await self.handle(msg)
