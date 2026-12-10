import asyncio
import json
from collections import Counter, defaultdict

from .messages import Message


class MessageBus:

    def __init__(self):
        self.inboxes = defaultdict(asyncio.Queue)
        self.log: list[Message] = []

    async def send(self, msg: Message) -> None:
        self.log.append(msg)
        await self.inboxes[msg.receiver].put(msg)

    async def receive(self, agent_name: str, timeout: float | None = None):
        try:
            return await asyncio.wait_for(self.inboxes[agent_name].get(), timeout)
        except asyncio.TimeoutError:
            return None

    def stats(self) -> dict:
        total_chars = sum(len(json.dumps(m.to_dict())) for m in self.log)
        return {
            "messages": len(self.log),
            "by_type": dict(Counter(m.type for m in self.log)),
            "by_sender": dict(Counter(m.sender for m in self.log)),
            "total_chars": total_chars,
        }
