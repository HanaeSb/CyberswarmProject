import asyncio

from core.messages import Message


class Coordinator:

    def __init__(self, bus, store, name="coordinator",
                 recon="recon", web="web", validator="validator",
                 timeout=900, min_confidence=0.6):
        self.name = name
        self.bus = bus
        self.store = store
        self.recon, self.web, self.validator = recon, web, validator
        self.timeout = timeout                
        self.min_confidence = min_confidence  
        self.backlog = []                     
        self.decisions = []

    async def _collect(self, sender, types, expected=None, idle=1.0):
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.timeout
        got, keep = [], []
        for m in self.backlog:
            (got if m.sender == sender and m.type in types else keep).append(m)
        self.backlog = keep

        while expected is None or len(got) < expected:
            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            wait = remaining if (not got or expected is not None) else min(idle, remaining)
            m = await self.bus.receive(self.name, timeout=wait)
            if m is None:
                break
            if m.sender == sender and m.type in types:
                got.append(m)
            else:
                self.backlog.append(m)
        return got

    async def _ask(self, agent, task, types=("claim", "info")):
        await self.bus.send(Message(self.name, agent, "task", {"task": task}))
        return await self._collect(agent, set(types))

    # ---------- decision rule ----------

    def decide(self, verdict_msg) -> tuple:
        if verdict_msg is None:
            return "uncertain", f"Validator did not answer within {self.timeout}s."
        if verdict_msg.type != "verdict":
            return "uncertain", "Validator error: " + verdict_msg.content.get("error", "?")
        v = verdict_msg.content["verdict"]
        reason = verdict_msg.content.get("reason", "")
        if v == "rejected":
            return "rejected", "Validator could not reproduce it: " + reason
        if v == "confirmed":
            if not verdict_msg.evidence_refs:
                return "uncertain", "Confirmation without independent evidence."
            if verdict_msg.confidence < self.min_confidence:
                return "uncertain", (f"Weak confirmation (confidence "
                                     f"{verdict_msg.confidence:.2f} < {self.min_confidence}).")
            return "confirmed", "Independently reproduced: " + reason
        return "uncertain", "Validator inconclusive: " + reason


    async def investigate(self, target: str) -> dict:
        # 1. Recon maps the target
        recon_replies = await self._ask(
            self.recon, f"Map the target {target} and report exposed endpoints.")
        recon_notes = [m.content.get("claim") or m.content.get("summary", "")
                       for m in recon_replies]

        # 2. Web security investigates, with the recon results as shared context
        context = "; ".join(n for n in recon_notes if n) or "nothing reported"
        web_replies = await self._ask(
            self.web,
            f"Target: {target}\nRecon results: {context}\n"
            "Look for web vulnerabilities, especially SQL injection.")
        claims = [m for m in web_replies if m.type == "claim"]

        # 3. Each claim is verified independently by the validator
        for c in claims:
            await self.bus.send(Message(
                self.name, self.validator, "verify_request",
                {"finding_id": c.content["finding_id"], "claim": c.content["claim"],
                 "target": target},
                c.evidence_refs, confidence=c.confidence))
        answers = await self._collect(self.validator, {"verdict", "info"},
                                      expected=len(claims)) if claims else []
        by_finding = {m.content.get("finding_id"): m for m in answers}

        # 4. Decision, recorded in the evidence store by the coordinator
        for c in claims:
            fid = c.content["finding_id"]
            answer = by_finding.get(fid)
            decision, reason = self.decide(answer)
            self.store.add_verdict(fid, self.name, decision, reason)
            self.decisions.append({
                "finding_id": fid,
                "claim": c.content["claim"],
                "claimed_by": c.sender,
                "validator_verdict": answer.content.get("verdict") if answer else None,
                "validator_confidence": answer.confidence if answer else None,
                "decision": decision,
                "reason": reason,
            })

        return {"target": target, "recon": recon_notes, "findings": self.decisions}

    async def stop(self, agents) -> None:
        for a in agents:
            await self.bus.send(Message(self.name, a, "info", {"command": "stop"}))
