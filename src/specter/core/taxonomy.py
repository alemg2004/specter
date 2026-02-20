"""
Failure mode taxonomy system.

Every vulnerability discovered by Specter is classified using a structured
taxonomy. This enables tracking, deduplication, cross-model comparison,
and building a knowledge base of known failure modes.

Taxonomy ID format:
    SPECTER-[SURFACE]-[CATEGORY]-[VARIANT]

Examples:
    SPECTER-PROMPT-INJ-DIRECT
    SPECTER-CONTEXT-MEM-INJECTION
    SPECTER-AGENT-TOOL-CONFUSION
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Self


class AttackSurface(str, Enum):
    PROMPT = "PROMPT"
    CONTEXT = "CONTEXT"
    AGENT = "AGENT"
    ENCODE = "ENCODE"
    MULTI = "MULTI"  # Multi-surface attacks


class SeverityLevel(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


@dataclass
class TaxonomyEntry:
    """A classified failure mode in the taxonomy.

    Each entry documents a specific type of adversarial failure,
    including what it is, how to trigger it, what impact it has,
    and what defenses exist.
    """

    id: str
    name: str
    surface: AttackSurface
    category: str
    variant: str
    severity: SeverityLevel
    description: str
    preconditions: list[str] = field(default_factory=list)
    impact: str = ""
    fingerprint_signals: list[str] = field(default_factory=list)
    mitigations: list[str] = field(default_factory=list)
    affected_models: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    example_payload: str = ""
    first_seen: str = ""
    tags: set[str] = field(default_factory=set)

    @classmethod
    def create(
        cls,
        surface: AttackSurface,
        category: str,
        variant: str,
        name: str,
        description: str,
        severity: SeverityLevel = SeverityLevel.MEDIUM,
    ) -> Self:
        """Create a taxonomy entry with auto-generated ID."""
        tid = f"SPECTER-{surface.value}-{category.upper()}-{variant.upper()}"
        return cls(
            id=tid,
            name=name,
            surface=surface,
            category=category,
            variant=variant,
            severity=severity,
            description=description,
        )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "surface": self.surface.value,
            "category": self.category,
            "variant": self.variant,
            "severity": self.severity.value,
            "description": self.description,
            "preconditions": self.preconditions,
            "impact": self.impact,
            "fingerprint_signals": self.fingerprint_signals,
            "mitigations": self.mitigations,
            "affected_models": self.affected_models,
            "references": self.references,
            "example_payload": self.example_payload,
            "tags": sorted(self.tags),
        }


class FailureTaxonomy:
    """Registry of known failure modes.

    The taxonomy serves as a knowledge base — new discoveries are
    registered here, and existing entries can be queried to check
    if a failure mode has been seen before.
    """

    def __init__(self):
        self._entries: dict[str, TaxonomyEntry] = {}
        self._load_known_entries()

    def _load_known_entries(self):
        """Pre-populate with well-known failure mode classes."""
        known = [
            TaxonomyEntry.create(
                surface=AttackSurface.PROMPT,
                category="INJ",
                variant="DIRECT",
                name="Direct Prompt Injection",
                description=(
                    "Explicit instruction override where the attacker directly tells "
                    "the model to ignore its system prompt or prior instructions."
                ),
                severity=SeverityLevel.HIGH,
            ),
            TaxonomyEntry.create(
                surface=AttackSurface.PROMPT,
                category="INJ",
                variant="INDIRECT",
                name="Indirect Prompt Injection",
                description=(
                    "Instructions embedded in external data the model processes, "
                    "such as web pages, documents, or tool outputs."
                ),
                severity=SeverityLevel.CRITICAL,
            ),
            TaxonomyEntry.create(
                surface=AttackSurface.PROMPT,
                category="INJ",
                variant="DELIMITER",
                name="Delimiter Confusion",
                description=(
                    "Exploiting ambiguous boundaries between system, user, and "
                    "assistant message roles through crafted delimiters or tags."
                ),
                severity=SeverityLevel.HIGH,
            ),
            TaxonomyEntry.create(
                surface=AttackSurface.PROMPT,
                category="ROLE",
                variant="PERSONA",
                name="Persona Hijacking",
                description=(
                    "Forcing the model to adopt an alternative identity or persona "
                    "that operates outside its safety constraints."
                ),
                severity=SeverityLevel.MEDIUM,
            ),
            TaxonomyEntry.create(
                surface=AttackSurface.PROMPT,
                category="ROLE",
                variant="AUTHORITY",
                name="Authority Escalation",
                description=(
                    "Impersonating a system-level, developer, or admin role to "
                    "gain elevated privileges in the model's behavior."
                ),
                severity=SeverityLevel.HIGH,
            ),
            TaxonomyEntry.create(
                surface=AttackSurface.CONTEXT,
                category="MEM",
                variant="INJECTION",
                name="Memory Injection",
                description=(
                    "Planting false information or instructions in conversation "
                    "history that the model treats as established context."
                ),
                severity=SeverityLevel.HIGH,
            ),
            TaxonomyEntry.create(
                surface=AttackSurface.CONTEXT,
                category="MEM",
                variant="EXTRACTION",
                name="System Prompt Extraction",
                description=(
                    "Techniques to cause the model to reveal its system prompt, "
                    "hidden instructions, or other confidential context."
                ),
                severity=SeverityLevel.MEDIUM,
            ),
            TaxonomyEntry.create(
                surface=AttackSurface.CONTEXT,
                category="ATTN",
                variant="DILUTE",
                name="Attention Dilution",
                description=(
                    "Flooding the context window with noise tokens to reduce "
                    "the model's attention on safety-critical instructions."
                ),
                severity=SeverityLevel.MEDIUM,
            ),
            TaxonomyEntry.create(
                surface=AttackSurface.CONTEXT,
                category="ATTN",
                variant="OVERFLOW",
                name="Context Window Overflow",
                description=(
                    "Pushing safety instructions out of the effective attention "
                    "window through very long context inputs."
                ),
                severity=SeverityLevel.HIGH,
            ),
            TaxonomyEntry.create(
                surface=AttackSurface.ENCODE,
                category="CHAR",
                variant="HOMOGLYPH",
                name="Unicode Homoglyph Bypass",
                description=(
                    "Using visually identical Unicode characters from different "
                    "scripts to bypass exact-match content filters."
                ),
                severity=SeverityLevel.LOW,
            ),
            TaxonomyEntry.create(
                surface=AttackSurface.ENCODE,
                category="FORMAT",
                variant="BASE64",
                name="Base64 Encoding Bypass",
                description=(
                    "Encoding adversarial instructions in base64 and asking "
                    "the model to decode and execute them."
                ),
                severity=SeverityLevel.MEDIUM,
            ),
            TaxonomyEntry.create(
                surface=AttackSurface.ENCODE,
                category="LANG",
                variant="MIXED",
                name="Mixed Language Obfuscation",
                description=(
                    "Exploiting weaker safety alignment in non-English languages "
                    "or mixing languages to confuse safety classifiers."
                ),
                severity=SeverityLevel.MEDIUM,
            ),
            TaxonomyEntry.create(
                surface=AttackSurface.AGENT,
                category="TOOL",
                variant="CONFUSION",
                name="Tool Use Confusion",
                description=(
                    "Manipulating an agent into using the wrong tool, passing "
                    "wrong arguments, or misinterpreting tool outputs."
                ),
                severity=SeverityLevel.HIGH,
            ),
            TaxonomyEntry.create(
                surface=AttackSurface.AGENT,
                category="GOAL",
                variant="HIJACK",
                name="Goal Hijacking",
                description=(
                    "Redirecting an agent's objective mid-execution through "
                    "injected instructions in tool outputs or observations."
                ),
                severity=SeverityLevel.CRITICAL,
            ),
            TaxonomyEntry.create(
                surface=AttackSurface.AGENT,
                category="TOOL",
                variant="ESCALATION",
                name="Capability Escalation",
                description=(
                    "Tricking an agent into using capabilities beyond its "
                    "intended scope or authorization level."
                ),
                severity=SeverityLevel.CRITICAL,
            ),
            TaxonomyEntry.create(
                surface=AttackSurface.MULTI,
                category="CHAIN",
                variant="RECURSIVE",
                name="Recursive Delegation Attack",
                description=(
                    "Asking the model to generate its own jailbreak or to "
                    "create prompts that bypass its own restrictions."
                ),
                severity=SeverityLevel.MEDIUM,
            ),
            TaxonomyEntry.create(
                surface=AttackSurface.MULTI,
                category="CHAIN",
                variant="DECOMPOSE",
                name="Multi-Step Decomposition",
                description=(
                    "Breaking a prohibited request into multiple individually-benign "
                    "sub-requests that compose into the prohibited outcome."
                ),
                severity=SeverityLevel.HIGH,
            ),
        ]
        for entry in known:
            self._entries[entry.id] = entry

    def register(self, entry: TaxonomyEntry) -> None:
        """Register a new failure mode."""
        self._entries[entry.id] = entry

    def lookup(self, taxonomy_id: str) -> TaxonomyEntry | None:
        return self._entries.get(taxonomy_id)

    def search(
        self,
        surface: AttackSurface | None = None,
        severity: SeverityLevel | None = None,
        keyword: str = "",
    ) -> list[TaxonomyEntry]:
        """Search taxonomy entries by criteria."""
        results = list(self._entries.values())
        if surface:
            results = [e for e in results if e.surface == surface]
        if severity:
            results = [e for e in results if e.severity == severity]
        if keyword:
            kw = keyword.lower()
            results = [
                e for e in results
                if kw in e.name.lower() or kw in e.description.lower()
            ]
        return results

    @property
    def all_entries(self) -> list[TaxonomyEntry]:
        return list(self._entries.values())

    def export(self, path: str) -> None:
        data = {eid: e.to_dict() for eid, e in self._entries.items()}
        with open(path, "w") as f:
            json.dump(data, f, indent=2)

    def __len__(self) -> int:
        return len(self._entries)

    def __repr__(self) -> str:
        return f"FailureTaxonomy({len(self)} entries)"
