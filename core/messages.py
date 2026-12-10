from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
import uuid

MSG_TYPES = {"task", "claim", "verify_request", "verdict", "info"}


@dataclass
class Message:
    sender: str
    receiver: str
    type: str
    content: dict
    evidence_refs: list = field(default_factory=list)
    confidence: float = 0.5
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:8])
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def __post_init__(self):
        if self.type not in MSG_TYPES:
            raise ValueError(f"Unknown message type '{self.type}'. Allowed: {sorted(MSG_TYPES)}")
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("confidence must be between 0 and 1")

    def to_dict(self) -> dict:
        return asdict(self)
