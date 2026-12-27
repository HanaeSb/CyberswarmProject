import asyncio
import random
import re

from core.messages import Message
from core.trust import TrustTracker


class Coordinator:
    """Drives one investigation: recon -> web -> validator -> decision.

    The coordinator has no tools and no LLM: it only routes A2A messages and
    applies a fixed, explainable decision rule (easy to reproduce in experiments).
    Later (Phase 4) this is where dynamic agent selection and trust scores plug in.
    """

    def __init__(self, bus, store, name="coordinator",
                 recon="recon", web="web", validator="validator", network=None,
                 vulnerability=None, reporting=None, remediation=None,
                 timeout=600, min_confidence=0.6, trust=None,
                 low_trust=0.4, strict_confidence=0.85, web_team=None,
                 explore=0.0, rng=None, dynamic=True, validators=None, use_trust=True):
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
                                 "form", "cookie", "web"],
                    "task": "Look for web vulnerabilities, especially SQL injection."},
        }
        if network:   # Phase 7: only if the team HAS a network agent
            self.specialists["network"] = {
                "agents": [network],
                "keywords": [" port", "ssh", "mysql", "postgres", "redis", "mongodb",
                             "smb", "ftp", "tcp", "database"],
                "task": "Check the host's open ports and services and report risky exposures."}
        # Step 7: with probability `explore`, try another agent than the most trusted
        # one, so a low-trust agent can still win trust back. 0.0 = never (default).
        # Pass a seeded random.Random as `rng` to get the same choices at every run.
        self.explore = explore
        # Phase 5: dynamic=False gives the "fixed team" baseline: every specialist
        # is always activated, whatever recon found (used to compare in experiments).
        self.dynamic = dynamic
        self.use_trust = use_trust
        # Phase 7: the Vulnerability agent works AFTER the others, on their findings
        self.vulnerability = vulnerability
        self.reporting = reporting   # Phase 7: writes the final report at the end
        self.remediation = remediation   # Phase 7: proposes and tests fixes
        self.fixes = []
        # Phase 6, redundancy: several independent validators can check each claim.
        # Default: just the one validator, exactly as before.
        self.validators = list(validators or [validator])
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
        if self.use_trust and claimant is not None and self.trust.score(claimant) < self.low_trust:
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

    def decide_many(self, answers: dict, claimant=None) -> tuple:
        """Phase 6: combine the answers of several validators into one decision.

        answers = {validator name: its answer message, or None if it never answered}
        Rule (explainable, in this order):
        1. one validator confirms AND another rejects -> uncertain (they disagree:
           one of them is wrong, and we cannot tell which yet)
        2. at least one rejects (and nobody confirms)  -> rejected
        3. at least one confirms (and nobody rejects)  -> the usual decide() on the
           most confident confirmation (evidence + confidence + claimant trust)
        4. nobody gives a clear verdict                -> uncertain
        A silent or 'uncertain' validator never blocks the others.
        With ONE validator this gives exactly the same result as decide().
        """
        def verdict(m):
            return m.content.get("verdict") if m is not None and m.type == "verdict" else None

        conf = {v: m for v, m in answers.items() if verdict(m) == "confirmed"}
        rej = {v: m for v, m in answers.items() if verdict(m) == "rejected"}
        if conf and rej:
            return "uncertain", (f"Validators disagree: {', '.join(conf)} confirmed, "
                                 f"{', '.join(rej)} rejected.")
        if rej:
            return self.decide(next(iter(rej.values())), claimant)
        if conf:
            best = max(conf.values(), key=lambda m: m.confidence)
            decision, reason = self.decide(best, claimant)
            if len(answers) > 1:
                reason += f" ({len(conf)}/{len(answers)} validators confirmed)"
            return decision, reason
        return self.decide(next(iter(answers.values()), None), claimant)

    # ---------- dynamic agent selection ----------

    def tool_facts(self, replies, target="") -> list:
        """Short facts read directly from the raw results of recon's tools.
        The target's own port is the web app itself (the web agent's job), not a
        network exposure, so it is left out."""
        from urllib.parse import urlparse
        own_port = urlparse(target).port
        facts = []
        for ref in {r for m in replies for r in m.evidence_refs}:
            raw = self.store.observations.get(ref, {}).get("raw", {})
            if not isinstance(raw, dict):
                continue
            for page in raw.get("discovered", []):
                if isinstance(page, dict) and page.get("exists"):
                    facts.append(f"(tool) endpoint {page.get('url', '')} exists")
            for p in raw.get("open_ports", []):
                if isinstance(p, dict) and str(p.get("port")) != str(own_port):
                    facts.append(f"(tool) port {p.get('port')} ({p.get('service', '?')}) is open")
        return sorted(set(facts))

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
        text = " " + " ".join(recon_notes).lower()   # leading space: " port" matches at the start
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
            best = (max(cfg["agents"], key=self.trust.score) if self.use_trust
                    else cfg["agents"][0])
            why = f"recon mentions {hits}"
            if len(cfg["agents"]) > 1:
                scores = ", ".join(f"{a}={self.trust.score(a):.2f}" for a in cfg["agents"])
                others = [a for a in cfg["agents"] if a != best]
                if self.rng.random() < self.explore:   # Rule 3 (step 7): explore
                    best = self.rng.choice(others)
                    why += f"; EXPLORING: giving {best} another chance ({scores})"
                elif self.use_trust:
                    why += f"; most trusted {skill} agent ({scores})"
                else:
                    why += "; trust disabled: first agent selected"
            chosen.append(best)
            self.selections.append({"skill": skill, "agent": best, "selected": True, "why": why})
        return chosen

    # ---------- investigation ----------

    async def investigate(self, target: str) -> dict:
        # 1. Recon maps the target
        recon_replies = await self._ask(
            self.recon, f"Map the target {target}: report its exposed endpoints AND its open ports.")
        recon_notes = [m.content.get("claim") or m.content.get("summary", "")
                       for m in recon_replies]
        # Step 1 fix: also use what recon's TOOLS saw, not only what its LLM wrote.
        # (In one real run the LLM summary only mentioned ports, so the web agent
        # was skipped and the SQL injection was missed.)
        recon_notes += self.tool_facts(recon_replies, target)

        # 2. Only the specialists needed for THIS target investigate (Phase 4, step 5)
        context = "; ".join(n for n in recon_notes if n) or "nothing reported"
        claims = []
        for agent in self.select_agents(recon_notes):
            task = next(cfg["task"] for cfg in self.specialists.values()
                        if agent in cfg["agents"])
            replies = await self._ask(
                agent, f"Target: {target}\nRecon results: {context}\n{task}")
            claims += [m for m in replies if m.type == "claim"]

        # 2b. Phase 7: if specialists reported software VERSIONS, ask the Vulnerability
        #     agent whether they are known to be vulnerable (it sees only these findings)
        versions = [c.content["claim"] for c in claims
                    if re.search(r"\d+\.\d+", c.content["claim"])]
        if self.vulnerability and versions:
            replies = await self._ask(
                self.vulnerability,
                f"Target: {target}\nFindings from the team:\n- " + "\n- ".join(versions) +
                "\nCheck each product and version against the known vulnerabilities.")
            claims += [m for m in replies if m.type == "claim"]

        # 2c. Safety net: a specialist slower than its collection window (e.g. a big
        #     WebGoat scan that runs past the timeout) has its claims land in the
        #     backlog after we moved on. In one real run this silently dropped the web
        #     agent's SQL-injection claims, so only the ports were ever validated.
        #     Recover any claim still waiting so every finding reaches validation.
        seen_ids = {c.content.get("finding_id") for c in claims}
        pending = [m for m in self.backlog if m.type == "claim"
                   and m.content.get("finding_id") not in seen_ids]
        self.backlog = [m for m in self.backlog if not (m.type == "claim"
                        and m.content.get("finding_id") not in seen_ids)]
        claims += pending

        # 3. Each claim is verified independently by every validator
        for c in claims:
            for v in self.validators:
                await self.bus.send(Message(
                    self.name, v, "verify_request",
                    {"finding_id": c.content["finding_id"], "claim": c.content["claim"],
                     "target": target},
                    c.evidence_refs, confidence=c.confidence))
        by_validator = {}
        for v in self.validators:
            answers = await self._collect(v, {"verdict", "info"},
                                          expected=len(claims)) if claims else []
            by_validator[v] = {m.content.get("finding_id"): m for m in answers}

        # 4. Decision, recorded in the evidence store by the coordinator
        for c in claims:
            fid = c.content["finding_id"]
            votes = {v: by_validator[v].get(fid) for v in self.validators}
            answer = next((m for m in votes.values() if m is not None), None)
            trust_before = self.trust.score(c.sender)
            decision, reason = self.decide_many(votes, claimant=c.sender)
            self.store.add_verdict(fid, self.name, decision, reason)
            # Phase 4: the agent that made the claim gains or loses trust
            trust_after = self.trust.update(c.sender, decision)
            self.decisions.append({
                "finding_id": fid,
                "claim": c.content["claim"],
                "claimed_by": c.sender,
                "validator_verdict": (", ".join(
                    f"{v}:{m.content.get('verdict', 'error') if m else 'no answer'}"
                    for v, m in votes.items()) if len(votes) > 1
                    else (answer.content.get("verdict") if answer else None)),
                "validator_confidence": answer.confidence if answer else None,
                "decision": decision,
                "reason": reason,
                "trust_before": round(trust_before, 3),
                "trust_after": round(trust_after, 3),
            })

        # 4b. Phase 7: the Remediation agent tries to fix what was confirmed
        await self.remediate(target)

        report = {"target": target, "recon": recon_notes, "selection": self.selections,
                  "findings": self.decisions, "remediation": self.fixes,
                  "use_trust": self.use_trust}

        # 5. Phase 7: the Reporting agent writes the final report (confirmed findings only)
        if self.reporting:
            await self.bus.send(Message(self.name, self.reporting, "task",
                                        {"task": "Write the final report.", "target": target,
                                         "trust": self.trust.all_scores(),
                                         "decisions": self.decisions,
                                         "remediation": self.fixes}))
            done = await self._collect(self.reporting, {"info"}, expected=1)
            if done:
                report["report_file"] = done[0].content.get("report_file")
                report["pdf_file"] = done[0].content.get("pdf_file")
        return report

    # ---------- Phase 7: remediation ----------

    @staticmethod
    def fix_status(retest_decision, app_ok) -> str:
        """A fix succeeds only if the vulnerability is gone AND the app still works."""
        if app_ok is None:
            return "unverified: health check inconclusive"
        if not app_ok:
            return "failed: the fix breaks the app"
        if retest_decision == "rejected":      # the validator can no longer reproduce it
            return "fixed"
        if retest_decision == "confirmed":
            return "failed: still vulnerable"
        return "unverified: the re-test was inconclusive"

    def retest_proof(self, message, fix):
        """An absence verdict needs fresh, successful, target-specific independent evidence.
        Do not treat a failed scan, HTTP error, or generic observation as proof of repair.
        """
        if message is None or message.type != "verdict" or message.sender in (self.name, self.remediation):
            return False
        expected_url = fix["sandbox_url"].rstrip("/") + "/rest/products/search"
        for ref in message.evidence_refs:
            obs = self.store.observations.get(ref, {})
            raw = obs.get("raw", {})
            if (obs.get("agent") != message.sender or obs.get("tool") != "sqlmap_endpoint"
                    or raw.get("url", "").split("?", 1)[0] != expected_url
                    or raw.get("param") != "q" or raw.get("status") != "completed"
                    or raw.get("http_status") != 200 or raw.get("error")):
                continue
            verdict = message.content.get("verdict")
            line = raw.get("verdict_line", "").lower()
            if verdict == "rejected" and raw.get("vulnerable") is False and "do not appear to be injectable" in line:
                return True
            if verdict == "confirmed" and raw.get("vulnerable") is True and "identified the following injection point" in line:
                return True
        return False

    async def remediate(self, target) -> list:
        """Send the CONFIRMED findings to the Remediation agent, then ask the
        validator(s) to re-test every fix on the throwaway copy."""
        confirmed = [{"finding_id": d["finding_id"], "claim": d["claim"]}
                     for d in self.decisions if d["decision"] == "confirmed"]
        if not self.remediation or not confirmed:
            return self.fixes
        await self.bus.send(Message(self.name, self.remediation, "task", {
            "task": "Propose and test fixes for the confirmed findings.",
            "target": target, "findings": confirmed}))
        done = await self._collect(self.remediation, {"info"}, expected=1)
        self.fixes = done[0].content.get("fixes", []) if done else []

        # independent re-test, on the COPY of the app (its own URL)
        to_retest = [f for f in self.fixes if f.get("retest_finding_id")]
        for f in to_retest:
            for v in self.validators:
                await self.bus.send(Message(self.name, v, "verify_request", {
                    "finding_id": f["retest_finding_id"], "claim": f["claim"],
                    "target": f["sandbox_url"]}))
        by_validator = {}
        for v in self.validators:
            answers = await self._collect(v, {"verdict", "info"},
                                          expected=len(to_retest)) if to_retest else []
            by_validator[v] = {m.content.get("finding_id"): m for m in answers}
        for f in to_retest:
            rid = f["retest_finding_id"]
            votes = {v: by_validator[v].get(rid) for v in self.validators}
            decision, reason = self.decide_many(votes)
            proof_refs = [r for m in votes.values() if self.retest_proof(m, f)
                          and m.content.get("verdict") == decision for r in m.evidence_refs]
            if decision in ("confirmed", "rejected") and not proof_refs:
                decision, reason = "uncertain", "No conclusive independent re-test evidence for the sandbox endpoint."
            f["retest_evidence_refs"] = proof_refs
            self.store.add_verdict(rid, self.name, decision, reason)
            f.update(retest=decision, retest_reason=reason,
                     status=self.fix_status(decision, f.get("app_ok")))
        # Cleanup is delegated to the owning remediation agent after verification.
        if done:
            await self.bus.send(Message(self.name, self.remediation, "task", {"findings": [], "cleanup": True}))
            cleaned = await self._collect(self.remediation, {"info"}, expected=1)
            cleanup = cleaned[0].content.get("cleanup", {}) if cleaned else {"status":"no response"}
            for f in self.fixes:
                f["cleanup"] = cleanup
        return self.fixes

    async def stop(self, agents) -> None:
        for a in agents:
            await self.bus.send(Message(self.name, a, "info", {"command": "stop"}))
