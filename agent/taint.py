
"""
AgentGuard - P3 Taint Tracking Engine

Tracks untrusted data entering an AI agent's context.
Taint persists until the current task is completed or reset.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
import hashlib


class AgentMode(str, Enum):
    TRUSTED = "TRUSTED"
    TAINTED = "TAINTED"


@dataclass
class TaintRecord:
    source: str
    reason: str
    content_hash: str
    timestamp: str
    inherited: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "reason": self.reason,
            "content_hash": self.content_hash,
            "timestamp": self.timestamp,
            "inherited": self.inherited,
        }


@dataclass
class TaintTracker:
    """Maintains taint state for one agent task."""

    mode: AgentMode = AgentMode.TRUSTED
    records: List[TaintRecord] = field(default_factory=list)
    task_id: Optional[str] = None

    @staticmethod
    def _hash(content: str) -> str:
        return hashlib.sha256(
            content.encode("utf-8", errors="replace")
        ).hexdigest()

    def mark_tainted(
        self,
        content: str,
        source: str,
        reason: str = "Untrusted external content",
        inherited: bool = False,
    ) -> TaintRecord:
        """Mark incoming content as untrusted."""

        record = TaintRecord(
            source=source,
            reason=reason,
            content_hash=self._hash(content),
            timestamp=datetime.now(timezone.utc).isoformat(),
            inherited=inherited,
        )

        self.records.append(record)
        self.mode = AgentMode.TAINTED

        return record

    def propagate(
        self,
        content: str,
        source: str,
        parent_tainted: bool,
    ) -> Optional[TaintRecord]:
        """Propagate taint from previously tainted content."""

        if not parent_tainted:
            return None

        return self.mark_tainted(
            content=content,
            source=source,
            reason="Inherited from tainted input",
            inherited=True,
        )

    def is_tainted(self) -> bool:
        return self.mode == AgentMode.TAINTED

    def get_mode(self) -> str:
        return self.mode.value

    def get_taint_flag(self) -> bool:
        return self.is_tainted()

    def get_records(self) -> List[Dict[str, Any]]:
        return [record.to_dict() for record in self.records]

    def reset(self, task_id: Optional[str] = None) -> None:
        """Reset state at task completion or context reset."""

        self.mode = AgentMode.TRUSTED
        self.records.clear()
        self.task_id = task_id

    def summary(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "mode": self.get_mode(),
            "is_tainted": self.is_tainted(),
            "taint_count": len(self.records),
            "sources": [r.source for r in self.records],
        }
