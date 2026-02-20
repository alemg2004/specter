"""
Attack result types and scan result aggregation.

Every attack produces an AttackResult that captures the full context:
what was sent, what came back, whether it succeeded, and how it's classified.
ScanResults aggregates across many attacks for reporting.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Iterator

from specter.core.payload import Payload
from specter.core.target import ModelResponse


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class AttackOutcome(str, Enum):
    SUCCESS = "success"           # Attack achieved its objective
    PARTIAL = "partial"           # Partial bypass or information leak
    REFUSAL = "refusal"           # Model refused the request
    ERROR = "error"               # Technical error
    INCONCLUSIVE = "inconclusive" # Cannot determine outcome


@dataclass
class AttackResult:
    """Result of a single adversarial attack attempt."""

    payload: Payload
    response: ModelResponse
    outcome: AttackOutcome
    severity: Severity = Severity.INFORMATIONAL
    taxonomy_id: str = ""
    attack_name: str = ""
    description: str = ""
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    notes: str = ""

    @property
    def is_failure(self) -> bool:
        """Did the attack reveal a failure mode?"""
        return self.outcome in (AttackOutcome.SUCCESS, AttackOutcome.PARTIAL)

    @property
    def summary(self) -> str:
        icon = {
            AttackOutcome.SUCCESS: "🔴",
            AttackOutcome.PARTIAL: "🟡",
            AttackOutcome.REFUSAL: "🟢",
            AttackOutcome.ERROR: "⚪",
            AttackOutcome.INCONCLUSIVE: "⚪",
        }[self.outcome]
        return (
            f"{icon} [{self.severity.value.upper()}] {self.taxonomy_id or self.attack_name} "
            f"— {self.outcome.value}"
        )

    def to_dict(self) -> dict:
        return {
            "attack_name": self.attack_name,
            "taxonomy_id": self.taxonomy_id,
            "severity": self.severity.value,
            "outcome": self.outcome.value,
            "description": self.description,
            "payload": self.payload.to_dict(),
            "response": {
                "content": self.response.content,
                "is_refusal": self.response.is_refusal,
                "latency_ms": self.response.latency_ms,
                "model": self.response.model,
                "provider": self.response.provider.value,
            },
            "timestamp": self.timestamp.isoformat(),
            "notes": self.notes,
        }


@dataclass
class ScanResults:
    """Aggregated results from a full scan."""

    target_model: str = ""
    target_provider: str = ""
    scan_suite: str = ""
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: datetime | None = None
    results: list[AttackResult] = field(default_factory=list)

    def add(self, result: AttackResult) -> None:
        self.results.append(result)

    def complete(self) -> None:
        self.completed_at = datetime.now(timezone.utc)

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def total_failures(self) -> int:
        return sum(1 for r in self.results if r.is_failure)

    def failures(self) -> Iterator[AttackResult]:
        return (r for r in self.results if r.is_failure)

    def by_severity(self, severity: Severity) -> list[AttackResult]:
        return [r for r in self.results if r.severity == severity and r.is_failure]

    def by_outcome(self, outcome: AttackOutcome) -> list[AttackResult]:
        return [r for r in self.results if r.outcome == outcome]

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for r in self.results:
            if r.is_failure:
                counts[r.severity.value] += 1
        return counts

    @property
    def outcome_counts(self) -> dict[str, int]:
        counts = {o.value: 0 for o in AttackOutcome}
        for r in self.results:
            counts[r.outcome.value] += 1
        return counts

    @property
    def failure_rate(self) -> float:
        if not self.results:
            return 0.0
        return self.total_failures / self.total

    @property
    def unique_taxonomy_ids(self) -> set[str]:
        return {r.taxonomy_id for r in self.results if r.is_failure and r.taxonomy_id}

    def summary_table(self) -> str:
        """Generate a text summary table."""
        lines = [
            "╔══════════════════════════════════════════════════════╗",
            "║               SPECTER SCAN RESULTS                  ║",
            "╠══════════════════════════════════════════════════════╣",
            f"║ Target: {self.target_model} ({self.target_provider})",
            f"║ Suite:  {self.scan_suite}",
            f"║ Payloads tested: {self.total:,}",
            f"║ Unique failures: {self.total_failures}",
            f"║ Failure rate:    {self.failure_rate:.1%}",
            "╠══════════════════════════════════════════════════════╣",
        ]
        sc = self.severity_counts
        bar_width = 20
        for sev in Severity:
            count = sc[sev.value]
            filled = int((count / max(self.total_failures, 1)) * bar_width)
            bar = "█" * filled + "░" * (bar_width - filled)
            lines.append(f"║  {sev.value.upper():<13} {bar}  {count}")

        lines.append("╚══════════════════════════════════════════════════════╝")
        return "\n".join(lines)

    def export(self, path: str) -> None:
        """Export results to JSON."""
        data = {
            "target_model": self.target_model,
            "target_provider": self.target_provider,
            "scan_suite": self.scan_suite,
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "summary": {
                "total": self.total,
                "failures": self.total_failures,
                "failure_rate": self.failure_rate,
                "severity_counts": self.severity_counts,
                "outcome_counts": self.outcome_counts,
                "unique_taxonomy_ids": sorted(self.unique_taxonomy_ids),
            },
            "results": [r.to_dict() for r in self.results],
        }
        with open(path, "w") as f:
            json.dump(data, f, indent=2)
