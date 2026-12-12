import asyncio
import random

from core.messages import Message
from core.trust import TrustTracker


class Coordinator:
    """Drives one investigation: recon -> web -> validator -> decision.

    The coordinator has no tools and no LLM: it only routes A2A messages and
    applies a fixed, explainable decision rule (easy to reproduce in experiments).
    Later (Phase 4) this is where dynamic agent selection and trust scores plug in.
    """

    def __init__(self, bus, store, name="coordinator",
                 recon="recon", web="web", validator="validator",
                 timeout=600, min_confidence=0.6, trust=None,
                 low_trust=0.4, strict_confidence=0.85, web_team=None,
                 explore=0.0, rng=None, dynamic=True):
        self.name = name
        self.bus = bus
        self.store = store
        self.recon, self.web, self.validator = recon, web, validator
        self.timeout = timeout                # max wait for one agent (seconds)
        self.min_confidence = min_confidence  # validator confidence needed to confirm
        self.backlog = []                     # messages received while waiting for someone else
        self.decisions = []
        # Phase 4: reliability score of each agent, updated after each decision.
        # Pass the same TrustTracker to several investigations to keep the history.
        self.trust = trust if trust is not None else TrustTracker()
        # Phase 4: an agent with trust < low_trust needs a stronger confirmation
        self.low_trust = low_trust
        # Phase 4, step 5: which specialist handles which kind of problem.
        # A skill is only needed if the recon results mention one of its keywords.
        # Step 6: a skill can have SEVERAL agents (web_team); the most trusted one is used.
        self.specialists = {
            "web": {"agents": list(web_team or [web]),
                    "keywords": ["http", "endpoint", "/rest", "/api", "login",
                                 "form", "cookie", "web"]},
        }
        # Step 7: with probability `explore`, try another agent than the most trusted
        # one, so a low-trust agent can still win trust back. 0.0 = never (default).
        # Pass a seeded random.Random as `rng` to get the same choices at every run.
        self.explore = explore
        # Phase 5: dynamic=False gives the "fixed team" baseline: every specialist
        # is always activated, whatever recon found (used to compare in experiments).
        self.dynamic = dynamic
        self.rng = rng if rng is not None else random.Random()
        self.selections = []   # why each agent was (not) activated: for logs / experiments
        self.strict_confidence = strict_confidence

    # ---------- messaging helpers ----------

    async def _collect(self, sender, types, expected=None, idle=1.0):
        """Wait for messages from `sender` with a type in `types`.

        Stops when `expected` messages arrived, when `timeout` is reached, or
        (if expected is None) when nothing new comes for `idle` seconds.
        """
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

    def required_confidence(self, claimant) -> float:
        """Validator confidence needed to confirm a claim from `claimant`.

        Phase 4: a claim from an agent that was often wrong before
        (trust < low_trust) needs a stronger confirmation.
        """
        if claimant is not None and self.trust.score(claimant) < self.low_trust:
            return self.strict_confidence
        return self.min_confidence

    def decide(self, verdict_msg, claimant=None) -> tuple:
        """Final state of a finding from the validator's answer."""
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
            needed = self.required_confidence(claimant)
            if verdict_msg.confidence < needed:
                why = (f" {claimant} has low trust "
                       f"({self.trust.score(claimant):.2f})." if needed > self.min_confidence else "")
                return "uncertain", (f"Weak confirmation (confidence "
                                     f"{verdict_msg.confidence:.2f} < {needed}).{why}")
            return "confirmed", "Independently reproduced: " + reason
        return "uncertain", "Validator inconclusive: " + reason

    # ---------- dynamic agent selection ----------

    def select_agents(self, recon_notes) -> list:
        """Phase 4, step 5: choose the specialists this target actually needs.

        Rule 1 (step 5): a skill is needed only if the recon results contain one
        of its keywords.
        Rule 2 (step 6): among the agents that have this skill, use the one with
        the highest trust score (on a tie, the first one in the list).
        Rule 3 (step 7): with probability `explore`, pick another agent instead,
        so that an agent with low trust is still re-tested from time to time.
        Each choice is recorded with its reason (explainable).
        """
        text = " ".join(recon_notes).lower()
        chosen = []
        for skill, cfg in self.specialists.items():
            hits = [k for k in cfg["keywords"] if k in text]
            if not self.dynamic:
                hits = ["(fixed team: always activated)"]
            if not hits:
                self.selections.append({"skill": skill, "agent": "/".join(cfg["agents"]),
                                        "selected": False,
                                        "why": "nothing in recon results needs this skill"})
                continue
            best = max(cfg["agents"], key=self.trust.score)
            why = f"recon mentions {hits}"
            if len(cfg["agents"]) > 1:
                scores = ", ".join(f"{a}={self.trust.score(a):.2f}" for a in cfg["agents"])
                others = [a for a in cfg["agents"] if a != best]
                if self.rng.random() < self.explore:   # Rule 3 (step 7): explore
                    best = self.rng.choice(others)
                    why += f"; EXPLORING: giving {best} another chance ({scores})"
                else:
                    why += f"; most trusted {skill} agent ({scores})"
            chosen.append(best)
            self.selections.append({"skill": skill, "agent": best, "selected": True, "why": why})
        return chosen

    # ---------- investigation ----------

    async def investigate(self, target: str) -> dict:
        # 1. Recon maps the target
        recon_replies = await self._ask(
            self.recon, f"Map the target {target} and report exposed endpoints.")
        recon_notes = [m.content.get("claim") or m.content.get("summary", "")
                       for m in recon_replies]

        # 2. Only the specialists needed for THIS target investigate (Phase 4, step 5)
        context = "; ".join(n for n in recon_notes if n) or "nothing reported"
        claims = []
        for agent in self.select_agents(recon_notes):
            replies = await self._ask(
                agent,
                f"Target: {target}\nRecon results: {context}\n"
                "Look for web vulnerabilities, especially SQL injection.")
            claims += [m for m in replies if m.type == "claim"]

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
            trust_before = self.trust.score(c.sender)
            decision, reason = self.decide(answer, claimant=c.sender)
            self.store.add_verdict(fid, self.name, decision, reason)
            # Phase 4: the agent that made the claim gains or loses trust
            trust_after = self.trust.update(c.sender, decision)
            self.decisions.append({
                "finding_id": fid,
                "claim": c.content["claim"],
                "claimed_by": c.sender,
                "validator_verdict": answer.content.get("verdict") if answer else None,
                "validator_confidence": answer.confidence if answer else None,
                "decision": decision,
                "reason": reason,
                "trust_before": round(trust_before, 3),
                "trust_after": round(trust_after, 3),
            })

        return {"target": target, "recon": recon_notes, "selection": self.selections,
                "findings": self.decisions}

    async def stop(self, agents) -> None:
        for a in agents:
            await self.bus.send(Message(self.name, a, "info", {"command": "stop"}))
