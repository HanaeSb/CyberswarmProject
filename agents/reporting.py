import json
import uuid
from datetime import datetime
from pathlib import Path

from core.messages import Message
from agents.base import Agent, parse_json
from agents.remediation import finding_kind

REPORT_DIR = Path("reports")

# Used when the LLM forgets a finding (it often answers for only some of them):
# a fixed, explainable rule instead of "unrated" / "(no recommendation written)".
DEFAULT_SEVERITY = {"sql injection": "critical", "cve": "high", "port": "medium",
                    "header": "low", "other": "medium"}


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

    def _verification(self, finding, coordinator):
        """Link independent confirming messages to observations owned by their sender."""
        proofs = []
        for m in self.bus.log:
            if (m.type != "verdict" or m.receiver != coordinator
                    or m.sender in (finding.claimed_by, coordinator)
                    or m.content.get("finding_id") != finding.id
                    or m.content.get("verdict") != "confirmed"):
                continue
            refs = [r for r in m.evidence_refs
                    if self.store.observations.get(r, {}).get("agent") == m.sender]
            if refs:
                proofs.append({"validator": m.sender, "evidence_refs": refs,
                               "confidence": m.confidence})
        return proofs

    async def handle(self, msg: Message) -> None:
        if msg.type != "task":   # the coordinator sends a normal "task" message
            return
        target = msg.content.get("target", "")
        # 1. CODE decides what goes in (never the LLM)
        # Phase 7: re-tests of fixes are not findings of the target: keep them out
        fixes = {x["finding_id"]: x for x in msg.content.get("remediation", [])}
        retests = {x.get("retest_finding_id") for x in fixes.values()}
        decisions = {d["finding_id"]: d["decision"] for d in msg.content.get("decisions", [])}
        candidates = [f for f in self.store.findings.values() if f.id not in retests
                      and ("decisions" not in msg.content or f.id in decisions)
                      and f.state != "hypothesis"]
        proofs = {f.id: self._verification(f, msg.sender) for f in candidates}
        confirmed = [f for f in candidates if f.state == "confirmed"
                     and decisions.get(f.id, f.state) == "confirmed" and proofs[f.id]]
        confirmed_ids = {f.id for f in confirmed}
        not_confirmed = [f for f in candidates if f.id not in confirmed_ids]

        # 2. the LLM only writes: one summary + severity and fix per confirmed finding
        advice = await self._ask_llm(target, confirmed)

        findings = []
        for f in confirmed:
            a = advice.get(f.id, {})
            obs = [self.store.observations[r] for r in f.evidence_refs
                   if r in self.store.observations]
            # the VALIDATOR's own re-test of THIS claim (the claimant's evidence list
            # holds every tool it ran, even the ones unrelated to this claim)
            checked = [self.store.observations[r] for p in proofs[f.id]
                       for r in p["evidence_refs"] if r in self.store.observations]
            fix_text = fixes.get(f.id, {}).get("fix_text") or ""
            findings.append({
                "id": f.id, "title": f.claim, "found_by": f.claimed_by,
                "confirmed_by": sorted({v["validator"] for v in proofs[f.id]}),
                "verification_evidence": proofs[f.id],
                "evidence_tools": sorted({o["tool"] for o in obs}),
                "verified_with": sorted({o["tool"] for o in checked}),
                "evidence_refs": f.evidence_refs,
                "verdicts": f.verdicts,
                "severity": a.get("severity") or DEFAULT_SEVERITY[finding_kind(f.claim)],
                "remediation": a.get("remediation") or fix_text or "(no recommendation written)",
                "advice_source": "llm" if a.get("severity") else "default rule",
                "fix_tested": {k: fixes[f.id].get(k) for k in
                               ("fix", "fix_text", "status", "approved_by", "app_ok", "retest", "retest_reason", "retest_evidence_refs", "cleanup")
                               } if f.id in fixes else None,
            })
        report = {
            "title": f"Security report for {target}",
            "generated": datetime.now().isoformat(timespec="seconds"),
            "target": target,
            "mode": getattr(self.gateway, "mode", "unspecified"),
            "summary": advice.get("_summary", ""),
            "confirmed_findings": findings,
            "checked_but_not_confirmed": [
                {"title": f.claim, "found_by": f.claimed_by, "state": "uncertain" if f.state == "confirmed" else f.state,
                 "reason": ("No eligible independent confirmation in this report."
                            if f.state == "confirmed" else
                            (f.verdicts[-1]["reason"] if f.verdicts else ""))}
                for f in not_confirmed],
            "remediation_summary": {
                "fixes_tried": sum(1 for x in fixes.values() if "retest" in x),
                "fixed": sum(1 for x in fixes.values() if x.get("status") == "fixed"),
            },
            "cost": msg.content.get("cost", {}),
            "trust": msg.content.get("trust", {}),
        }

        # 3. save the JSON, and ask the Phase 1 tool for a PDF (real mode)
        REPORT_DIR.mkdir(parents=True, exist_ok=True)
        path = REPORT_DIR / f"report_{datetime.now():%Y%m%d_%H%M%S}_{uuid.uuid4().hex[:8]}.json"
        path.write_text(json.dumps(report, indent=2))
        pdf = await self.gateway.call("generate_report", {
            "title": report["title"], "target": target, "run_id": path.stem,
            "findings": [{"tool": "verified_finding", "title": x["title"],
                          "severity": x["severity"],
                          "description": f"found by {x['found_by']}, confirmed by "
                                         f"{', '.join(x['confirmed_by'])} "
                                         f"(re-tested with: {', '.join(x['verified_with']) or '-'})",
                          "remediation": x["remediation"] + (
                              f" [tested fix '{x['fix_tested']['fix']}': "
                              f"{x['fix_tested']['status']}]" if x["fix_tested"] else "")}
                         for x in findings]})
        await self.bus.send(Message(self.name, msg.sender, "info", {
            "report_file": str(path), "pdf_file": pdf.get("pdf_file") or pdf.get("report_file"),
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
