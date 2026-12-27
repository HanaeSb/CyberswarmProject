import asyncio

from core.messages import Message
from agents.base import Agent, parse_json

# The fixes the agent knows. The LLM may only CHOOSE one of these names: it never
# writes code or commands that would be run. "auto" fixes are tried on a throwaway
# copy of the app; the others are written in the report for a human to apply.
FIX_CATALOG = {
    "parameterize_search": {
        "for": "sql injection", "endpoint": "/rest/products/search", "auto": True,
        "text": "Rewrite the search query as a parameterized query: the user's text is "
                "sent to the database as a value, so it can never change the SQL."},
    "use_parameterized_query": {   # any other SQL injection: advice, not applied by us
        "for": "sql injection", "auto": False,
        "text": "Rewrite this query as a parameterized (prepared) query: the user's input "
                "is sent as a value and can never change the SQL."},
    "disable_search": {
        "for": "sql injection", "endpoint": "/rest/products/search", "auto": True,
        "text": "Turn the search query off (it always returns nothing)."},
    "set_cookie_flags": {
        "for": "cookie", "auto": False,
        "text": "Set the Secure, HttpOnly and SameSite flags on the session cookie "
                "(in PHP, session.cookie_secure / cookie_httponly / cookie_samesite)."},
    "close_port": {
        "for": "port", "auto": False,
        "text": "Stop publishing this port (remove it from the 'ports' of docker-compose, "
                "or block it in the firewall) so that only the app can reach the service."},
    "add_security_header": {
        "for": "header", "auto": False,
        "text": "Make the web server send this header on every response (in Express, "
                "for example with the helmet middleware), with a value suited to the app."},
    "upgrade_package": {
        "for": "cve", "auto": False,
        "text": "Upgrade the software to a version where this CVE is fixed."},
}


def finding_kind(claim: str) -> str:
    low = claim.lower()
    if "sql injection" in low:
        return "sql injection"
    if "cve-" in low:
        return "cve"
    if "header" in low:   # before "port": "Strict-TransPORT-Security" contains "port"
        return "header"
    if "cookie" in low:
        return "cookie"
    if "port" in low:
        return "port"
    return "other"


async def auto_approve(plan: dict) -> bool:
    """Simulated human for demos and experiments: always says yes (and it is logged)."""
    return True


async def ask_in_terminal(plan: dict) -> bool:
    """A real human: the fix is shown in the terminal and must be accepted with 'y'."""
    question = (f"\n[APPROVAL] Apply fix '{plan['fix']}' to a COPY of the app?\n"
                f"  finding: {plan['claim']}\n  fix: {plan['fix_text']}\n  [y/n] > ")
    answer = await asyncio.to_thread(input, question)
    return answer.strip().lower() in ("y", "yes", "o", "oui")


class RemediationAgent(Agent):
    """Proposes a fix for each CONFIRMED finding and tests it safely (spec section 8).

    1. the LLM chooses one fix per finding from FIX_CATALOG (code checks the choice);
    2. a human must approve it (simulated in demos);
    3. the fix is applied to a throwaway copy of the app, never to the lab itself;
    4. a health check tells whether the app still works;
    5. a NEW hypothesis "the vulnerability is still there" is stored, so the
       coordinator can ask the validator to re-test the copy independently.
    """

    def __init__(self, bus, store, gateway, llm, name="remediation", approve=None):
        role = "Propose and safely test fixes for confirmed vulnerabilities."
        super().__init__(name, role, ["sandbox_create", "sandbox_apply", "health_check"],
                         bus, store, gateway, llm, max_steps=1)
        self.approve = approve if approve is not None else (auto_approve if getattr(gateway, "mode", "") == "synthetic" else ask_in_terminal)
        self.approvals = []   # who approved what: kept for the report

    async def handle(self, msg: Message) -> None:
        if msg.type != "task" or "findings" not in msg.content:
            return
        if msg.content.get("cleanup"):
            cleanup = getattr(self.gateway, "cleanup_sandbox", None)
            result = await cleanup() if cleanup else {"status": "unsupported"}
            await self.bus.send(Message(self.name, msg.sender, "info", {"cleanup": result}))
            return
        findings = msg.content["findings"]          # [{"finding_id", "claim"}] confirmed only
        choices = await self._ask_llm(findings)
        sandbox, fixes = None, []
        applied_once = False
        for f in findings:
            fid, claim = f["finding_id"], f["claim"]
            choice = choices.get(fid, {})
            fix = self._checked_fix(choice.get("fix"), claim) or self._default_fix(claim)
            plan = {"finding_id": fid, "claim": claim, "fix": fix,
                    "fix_text": FIX_CATALOG[fix]["text"] if fix else "",
                    "why": choice.get("why", ""), "target": msg.content.get("target", "")}
            fixes.append(plan)
            if fix is None:
                plan["status"] = "no fix proposed"
                continue
            if not FIX_CATALOG[fix]["auto"]:
                plan["status"] = "manual fix proposed"
                continue

            # The existing automatic patch is only for the local Juice Shop fixture.
            if msg.content.get("target", "").rstrip("/") not in ("http://localhost:3000", "http://127.0.0.1:3000"):
                plan["status"] = "manual fix proposed: unsupported target"
                continue
            if applied_once:
                plan["status"] = "not applied: one automatic fix per sandbox"
                continue
            # human in the loop: nothing is applied without approval
            approved = await self.approve(plan)
            self.approvals.append({"finding_id": fid, "fix": fix, "approved": approved,
                                   "by": self.approve.__name__})
            plan["approved_by"] = self.approve.__name__ if approved else None
            if not approved:
                plan["status"] = "not applied: no approval"
                continue

            # apply on the throwaway copy (created once, for the first fix)
            if sandbox is None:
                _, sandbox = await self.use_tool("sandbox_create", {})
            if sandbox.get("status") != "completed":
                plan.update(status="fix could not be applied", error=sandbox.get("error"))
                continue
            applied_once = True
            obs_apply, applied = await self.use_tool("sandbox_apply", {"fix": fix})
            if applied.get("status") != "completed":
                plan.update(status="fix could not be applied", error=applied.get("error"))
                continue
            url = sandbox["sandbox_url"]
            obs_health, health = await self.use_tool("health_check", {"url": url})

            # the re-test is done by the VALIDATOR, not by us: we only store the
            # question "is the vulnerability still there on the copy?"
            retest = self.store.add_hypothesis(claim, self.name, [obs_apply, obs_health])
            plan.update(status="applied, waiting for re-test", sandbox_url=url,
                        app_ok=health.get("app_ok") is True if health.get("status") == "completed" else None,
                        health=health.get("checks", []), retest_finding_id=retest.id)

        await self.bus.send(Message(self.name, msg.sender, "info", {"fixes": fixes}))

    def _checked_fix(self, fix, claim):
        """Code, not the LLM, decides if the chosen fix fits this finding."""
        entry = FIX_CATALOG.get(fix) if isinstance(fix, str) else None
        if entry is None or entry["for"] != finding_kind(claim):
            return None
        if "endpoint" in entry and entry["endpoint"] not in claim:
            # an automatic patch written for ONE endpoint does not fit another one:
            # propose the general fix for a human instead of proposing nothing
            return "use_parameterized_query"
        return fix

    def _default_fix(self, claim):
        """When the LLM proposes no fix for a confirmed finding, fall back to the
        catalogue's manual fix for that kind, so the report never says "no fix".
        Only a fix the LLM explicitly chose can be applied automatically; a default
        is always manual (a human acts on it)."""
        kind = finding_kind(claim)
        for name, e in FIX_CATALOG.items():
            if e["for"] == kind and not e["auto"] and ("endpoint" not in e or e["endpoint"] in claim):
                return name
        return None

    async def _ask_llm(self, findings) -> dict:
        if not findings:
            return {}
        catalog = "\n".join(f"- {name} (for {e['for']}): {e['text']}"
                            for name, e in FIX_CATALOG.items())
        listing = "\n".join(f'- id {f["finding_id"]}: "{f["claim"]}"' for f in findings)
        messages = [
            {"role": "system", "content":
                "You fix security problems. For each finding, choose ONE fix from this "
                f"list, the one that removes the problem AND keeps the app working:\n{catalog}\n"
                'Answer with ONE JSON object: {"action": "final", "fixes": '
                '[{"id": "<id>", "fix": "<fix name>", "why": "<one sentence>"}]}'},
            {"role": "user", "content": f"Confirmed findings:\n{listing}"}]
        data = parse_json(await self.llm.chat(messages)) or {}
        return {x["id"]: x for x in data.get("fixes", [])
                if isinstance(x, dict) and "id" in x}
