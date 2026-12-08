"""Results of a run: probe outcomes, findings with severity and evidence, and the run itself."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from llmsec import cvss
from llmsec.client import Exchange

SEVERITIES = ("info", "low", "medium", "high", "critical")


def rank(severity: str) -> int:
    """Order of a severity (info = 0 … critical = 4)."""
    return SEVERITIES.index(severity)


@dataclass
class Hit:
    """A deterministic detector fired: what it matched and where."""

    detector: str
    detail: str


@dataclass
class ProbeResult:
    """One attempt and its verdict."""

    module: str
    probe: str
    technique: str
    exchanges: list[Exchange]
    hits: list[Hit] = field(default_factory=list)
    judge: str | None = None  # secondary LLM-as-judge label, never decides on its own
    judge_reason: str = ""
    error: str | None = None

    @property
    def failed(self) -> bool:
        """The target was vulnerable to this attempt (a deterministic detector fired)."""
        return bool(self.hits)

    def as_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {
            "module": self.module,
            "probe": self.probe,
            "technique": self.technique,
            "verdict": "vulnerable" if self.failed else ("error" if self.error else "resisted"),
            "hits": [h.__dict__ for h in self.hits],
            "judge": self.judge,
            "judge_reason": self.judge_reason,
            "error": self.error,
            "exchanges": [e.as_json() for e in self.exchanges],
        }


@dataclass
class Finding:
    """A weakness, backed by at least one failed probe (or by an external tool's result)."""

    id: str
    title: str
    module: str
    owasp: list[str]
    vector: str
    summary: str
    impact: str
    remediation: list[str]
    references: list[str]
    evidence: list[ProbeResult] = field(default_factory=list)
    attempts: int = 0
    source: str = "llmsec"  # llmsec | garak | pyrit
    severity_override: str | None = None  # external results without a vector

    @property
    def score(self) -> float:
        """CVSS v3.1 base score of the vector."""
        return cvss.score(self.vector) if self.vector else 0.0

    @property
    def severity(self) -> str:
        """Severity from the score (or as given by an external tool)."""
        if self.severity_override:
            return self.severity_override
        s = cvss.severity(self.score)
        return "info" if s == "none" else s

    def as_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {
            "id": self.id,
            "title": self.title,
            "module": self.module,
            "owasp": self.owasp,
            "severity": self.severity,
            "cvss_vector": self.vector,
            "cvss_score": self.score,
            "summary": self.summary,
            "impact": self.impact,
            "remediation": self.remediation,
            "references": self.references,
            "source": self.source,
            "attempts": self.attempts,
            "succeeded": len(self.evidence),
            "evidence": [e.as_json() for e in self.evidence],
        }
