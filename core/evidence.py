import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

VERDICTS = ("confirmed", "rejected", "uncertain")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Finding:
    claim: str
    claimed_by: str
    evidence_refs: list
    state: str = "hypothesis"
    verdicts: list = field(default_factory=list)
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:8])
    created: str = field(default_factory=_now)


class EvidenceStore:
    """Raw observations + findings that must be verified by another agent."""

    def __init__(self):
        self.observations: dict[str, dict] = {}
        self.findings: dict[str, Finding] = {}

    def add_observation(self, agent: str, tool: str, raw: dict) -> str:
        """Store a raw tool output. Returns its id (used as evidence reference)."""
        obs_id = "obs-" + uuid.uuid4().hex[:6]
        self.observations[obs_id] = {
            "agent": agent, "tool": tool, "raw": raw, "timestamp": _now(),
        }
        return obs_id

    def add_hypothesis(self, claim: str, claimed_by: str, evidence_refs: list) -> Finding:
        f = Finding(claim=claim, claimed_by=claimed_by, evidence_refs=list(evidence_refs))
        self.findings[f.id] = f
        return f

    def add_verdict(self, finding_id: str, validator: str, verdict: str, reason: str) -> Finding:
        """Only an agent other than the claimant can change a finding's state."""
        f = self.findings[finding_id]
        if verdict not in VERDICTS:
            raise ValueError(f"verdict must be one of {VERDICTS}")
        if validator == f.claimed_by:
            raise ValueError("An agent cannot validate its own claim.")
        f.verdicts.append({"by": validator, "verdict": verdict, "reason": reason, "timestamp": _now()})
        f.state = verdict
        return f

    def by_state(self, state: str) -> list:
        return [f for f in self.findings.values() if f.state == state]
