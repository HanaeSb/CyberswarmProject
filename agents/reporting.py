import json
from datetime import datetime
from pathlib import Path

from core.messages import Message
from agents.base import Agent, parse_json

REPORT_DIR = Path("reports")


class ReportingAgent(Agent):
    """Writes the final report from VERIFIED findings only (spec section 2).

    The rule "only confirmed findings go in the report" is enforced HERE, in code:
    the LLM never chooses what is included, it only writes a summary and a
    recommended fix for findings the team already confirmed. So a hallucinating
    agent cannot get a fake finding into the report.
    """

    def __init__(self, bus, store, gateway, llm, name="reporting"):
        role = "Write the final security report from verified findings only."
        super().__init__(name, role, ["generate_report"], bus, store, gateway, llm, max_steps=1)

    async def handle(self, msg: Message) -> None:
        if msg.type != "task":   # the coordinator sends a normal "task" message
            return
        target = msg.content.get("target", "")
        # 1. CODE decides what goes in (never the LLM)
        # Phase 7: re-tests of fixes are not findings of the target: keep them out
        fixes = {x["finding_id"]: x for x in msg.content.get("remediation", [])}
        retests = {x.get("retest_finding_id") for x in fixes.values()}
        confirmed = [f for f in self.store.by_state("confirmed") if f.id not in retests]
        not_confirmed = [f for f in self.store.by_state("rejected") + self.store.by_state("uncertain")
                         if f.id not in retests]

        # 2. the LLM only writes: one summary + severity and fix per confirmed finding
        advice = await self._ask_llm(target, confirmed)

        findings = []
        for f in confirmed:
            a = advice.get(f.id, {})
            obs = [self.store.observations[r] for r in f.evidence_refs
                   if r in self.store.observations]
            findings.append({
                "id": f.id, "title": f.claim, "found_by": f.claimed_by,
                "confirmed_by": [v["by"] for v in f.verdicts if v["verdict"] == "confirmed"],
                "evidence_tools": sorted({o["tool"] for o in obs}),
                "evidence_refs": f.evidence_refs,
                "verdicts": f.verdicts,
                "severity": a.get("severity", "unrated"),
                "remediation": a.get("remediation", "(no recommendation written)"),
                "fix_tested": {k: fixes[f.id].get(k) for k in
                               ("fix", "fix_text", "status", "approved_by", "app_ok", "retest")
                               } if f.id in fixes else None,
            })
        report = {
            "title": f"Security report for {target}",
            "generated": datetime.now().isoformat(timespec="seconds"),
            "target": target,
            "summary": advice.get("_summary", ""),
            "confirmed_findings": findings,
            "checked_but_not_confirmed": [
                {"title": f.claim, "found_by": f.claimed_by, "state": f.state,
                 "reason": f.verdicts[-1]["reason"] if f.verdicts else ""}
                for f in not_confirmed],
            "remediation_summary": {
                "fixes_tried": sum(1 for x in fixes.values() if "retest" in x),
                "fixed": sum(1 for x in fixes.values() if x.get("status") == "fixed"),
            },
            "cost": msg.content.get("cost", {}),
            "trust": msg.content.get("trust", {}),
        }

        # 3. save the JSON, and ask the Phase 1 tool for a PDF (real mode)
        REPORT_DIR.mkdir(exist_ok=True)
        path = REPORT_DIR / f"report_{datetime.now():%Y%m%d_%H%M%S}.json"
        path.write_text(json.dumps(report, indent=2))
        pdf = await self.gateway.call("generate_report", {
            "title": report["title"], "target": target,
            "findings": [{"tool": "verified_finding", "title": x["title"],
                          "severity": x["severity"],
                          "description": f"found by {x['found_by']}, confirmed by "
                                         f"{', '.join(x['confirmed_by'])} "
                                         f"(evidence: {', '.join(x['evidence_tools'])})",
                          "remediation": x["remediation"] + (
                              f" [tested fix '{x['fix_tested']['fix']}': "
                              f"{x['fix_tested']['status']}]" if x["fix_tested"] else "")}
                         for x in findings]})
        await self.bus.send(Message(self.name, msg.sender, "info", {
            "report_file": str(path), "pdf_file": pdf.get("pdf_file"),
            "confirmed": len(findings), "not_confirmed": len(not_confirmed)}))

    async def _ask_llm(self, target, confirmed) -> dict:
        if not confirmed:
            return {"_summary": "No vulnerability was confirmed by the team."}
        listing = "\n".join(f'- id {f.id}: "{f.claim}"' for f in confirmed)
        messages = [
            {"role": "system", "content":
                "You write security reports. Answer with ONE JSON object: "
                '{"action": "final", "summary": "<3 sentences for a sysadmin>", '
                '"findings": [{"id": "<id>", "severity": "critical|high|medium|low", '
                '"remediation": "<one concrete fix>"}]}. '
                "Use only the ids given. Do not add findings."},
            {"role": "user", "content":
                f"Target: {target}\nConfirmed findings:\n{listing}"}]
        data = parse_json(await self.llm.chat(messages)) or {}
        ids = {f.id for f in confirmed}
        advice = {x["id"]: x for x in data.get("findings", [])
                  if isinstance(x, dict) and x.get("id") in ids}   # extra ids are ignored
        advice["_summary"] = data.get("summary", "")
        return advice
