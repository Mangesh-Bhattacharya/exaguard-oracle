"""Data model: findings, evidence and the assessment result."""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> int:
        return {"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0}[self.value]

    @property
    def rank(self) -> int:
        order = ["critical", "high", "medium", "low", "info"]
        return order.index(self.value)


class Status(str, Enum):
    FAIL = "fail"          # control is not met
    PASS = "pass"          # control is met
    WARN = "warn"          # partially met / needs review
    SKIPPED = "skipped"    # not applicable on this host
    ERROR = "error"        # the check itself could not run


@dataclass
class Evidence:
    """Raw material a finding is based on, kept so results are auditable."""

    source: str                       # e.g. "cellcli -e list cell detail"
    collected_at: str = field(default_factory=lambda: _dt.datetime.now(_dt.timezone.utc).isoformat())
    content: str = ""
    truncated: bool = False
    note: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Finding:
    check_id: str
    title: str
    status: Status
    severity: Severity
    component: str                    # storage-cell | db-node | database | os | network | ilom
    description: str = ""
    rationale: str = ""               # why it matters
    remediation: str = ""             # what to do, concretely
    references: List[str] = field(default_factory=list)   # CIS / STIG / Oracle doc ids
    evidence: List[Evidence] = field(default_factory=list)
    detected_value: Optional[str] = None
    expected_value: Optional[str] = None
    ai_analysis: Optional[str] = None
    tags: List[str] = field(default_factory=list)

    @property
    def fingerprint(self) -> str:
        raw = f"{self.check_id}|{self.component}|{self.detected_value}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    @property
    def counts_against_score(self) -> bool:
        return self.status in (Status.FAIL, Status.WARN)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["status"] = self.status.value
        d["severity"] = self.severity.value
        d["fingerprint"] = self.fingerprint
        return d


@dataclass
class Assessment:
    host: Dict[str, Any]
    started_at: str
    finished_at: str = ""
    mode: str = "live"                # live | bundle | demo
    findings: List[Finding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    ai_backend: str = "none"
    ai_summary: str = ""
    tool_version: str = ""
    profile: str = "default"

    # ---------- aggregation ----------
    def by_status(self, status: Status) -> List[Finding]:
        return [f for f in self.findings if f.status is status]

    def by_severity(self, severity: Severity) -> List[Finding]:
        return [f for f in self.findings if f.severity is severity and f.counts_against_score]

    @property
    def counts(self) -> Dict[str, int]:
        out = {s.value: 0 for s in Status}
        for f in self.findings:
            out[f.status.value] += 1
        return out

    @property
    def severity_counts(self) -> Dict[str, int]:
        out = {s.value: 0 for s in Severity}
        for f in self.findings:
            if f.counts_against_score:
                out[f.severity.value] += 1
        return out

    @property
    def score(self) -> int:
        """100 = every evaluated control met. Weighted by severity, floored at 0.

        WARN findings count for half of a FAIL. Only checks that actually ran
        (pass/fail/warn) affect the score, so a workstation that skips every
        Exadata-specific control does not get a misleadingly bad number.
        """
        evaluated = [f for f in self.findings if f.status in (Status.PASS, Status.FAIL, Status.WARN)]
        if not evaluated:
            return 0
        penalty = 0.0
        for f in evaluated:
            if f.status is Status.FAIL:
                penalty += f.severity.weight
            elif f.status is Status.WARN:
                penalty += f.severity.weight / 2.0
        # Normalise against the worst case for the controls we actually ran.
        worst = sum(f.severity.weight for f in evaluated) or 1
        return max(0, min(100, round(100 * (1 - penalty / worst))))

    @property
    def grade(self) -> str:
        s = self.score
        for threshold, letter in ((90, "A"), (80, "B"), (70, "C"), (60, "D")):
            if s >= threshold:
                return letter
        return "F"

    def top_findings(self, limit: int = 10) -> List[Finding]:
        bad = [f for f in self.findings if f.counts_against_score]
        bad.sort(key=lambda f: (f.severity.rank, f.check_id))
        return bad[:limit]

    def to_dict(self) -> dict:
        return {
            "tool": "exaguard",
            "tool_version": self.tool_version,
            "mode": self.mode,
            "profile": self.profile,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "host": self.host,
            "score": self.score,
            "grade": self.grade,
            "counts": self.counts,
            "severity_counts": self.severity_counts,
            "ai_backend": self.ai_backend,
            "ai_summary": self.ai_summary,
            "errors": self.errors,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=False)
