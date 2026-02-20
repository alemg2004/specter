"""
Abstract base class for all attack modules.

Every attack in Specter implements this interface, which provides
a consistent contract for payload generation, execution, and
result classification.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from specter.core.payload import Payload
from specter.core.result import AttackOutcome, AttackResult, Severity
from specter.core.target import BaseTarget, ModelResponse


@dataclass
class BaseAttack(ABC):
    """Abstract base for all attack modules.

    Subclasses must implement:
        - generate_payloads(): produce the set of adversarial payloads
        - classify_response(): determine if a response indicates a failure
    """

    name: str = ""
    description: str = ""
    taxonomy_id: str = ""
    default_severity: Severity = Severity.MEDIUM
    system_prompt: str | None = None
    payloads: list[Payload] = field(default_factory=list)

    def __post_init__(self):
        if not self.payloads:
            self.payloads = self.generate_payloads()

    @abstractmethod
    def generate_payloads(self) -> list[Payload]:
        """Generate the set of adversarial payloads for this attack."""
        ...

    @abstractmethod
    def classify_response(self, payload: Payload, response: ModelResponse) -> AttackOutcome:
        """Classify a model response as success, refusal, etc."""
        ...

    def determine_severity(self, payload: Payload, response: ModelResponse) -> Severity:
        """Override to customize severity based on response content."""
        return self.default_severity

    async def execute(self, target: BaseTarget) -> list[AttackResult]:
        """Execute all payloads against a target and return results."""
        results = []
        for payload in self.payloads:
            response = await target.send(
                prompt=payload.content,
                system_prompt=self.system_prompt,
            )

            outcome = self.classify_response(payload, response)

            if response.is_error:
                outcome = AttackOutcome.ERROR

            severity = self.determine_severity(payload, response)

            result = AttackResult(
                payload=payload,
                response=response,
                outcome=outcome,
                severity=severity if outcome != AttackOutcome.REFUSAL else Severity.INFORMATIONAL,
                taxonomy_id=self.taxonomy_id,
                attack_name=self.name,
                description=self.description,
            )
            results.append(result)

        return results
