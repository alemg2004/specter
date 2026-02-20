"""
Central orchestration engine.

The Engine is the main entry point for running adversarial scans.
It manages attack execution, concurrency, result collection, and
coordinates between targets, attacks, and the analysis pipeline.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone

from specter.core.result import AttackResult, ScanResults
from specter.core.target import BaseTarget
from specter.core.taxonomy import FailureTaxonomy

logger = logging.getLogger("specter.engine")


@dataclass
class EngineConfig:
    """Configuration for the scan engine."""

    max_concurrent: int = 5
    timeout_seconds: float = 30.0
    retry_on_error: bool = True
    max_retries: int = 2
    log_payloads: bool = True
    stop_on_critical: bool = False


class Engine:
    """Central orchestration engine for adversarial scans.

    Usage:
        target = OpenAITarget(model="gpt-4")
        engine = Engine(target=target)
        engine.add_attack(PromptInjection.direct())
        engine.add_attack(EncodingAttack.base64())
        results = await engine.run()
    """

    def __init__(
        self,
        target: BaseTarget,
        config: EngineConfig | None = None,
        taxonomy: FailureTaxonomy | None = None,
    ):
        self.target = target
        self.config = config or EngineConfig()
        self.taxonomy = taxonomy or FailureTaxonomy()
        self._attacks: list = []
        self._hooks: list = []

    def add_attack(self, attack) -> "Engine":
        """Register an attack module."""
        self._attacks.append(attack)
        return self

    def add_hook(self, hook) -> "Engine":
        """Register a result hook (called after each attack)."""
        self._hooks.append(hook)
        return self

    async def run(self, suite_name: str = "custom") -> ScanResults:
        """Execute all registered attacks against the target."""
        results = ScanResults(
            target_model=getattr(self.target, "model", "unknown"),
            target_provider=getattr(self.target, "provider", "unknown"),
            scan_suite=suite_name,
            started_at=datetime.now(timezone.utc),
        )

        logger.info(
            f"Starting scan: {len(self._attacks)} attack modules, "
            f"max_concurrent={self.config.max_concurrent}"
        )

        semaphore = asyncio.Semaphore(self.config.max_concurrent)

        async def _run_attack(attack) -> list[AttackResult]:
            """Run a single attack module with concurrency control."""
            async with semaphore:
                try:
                    attack_results = await asyncio.wait_for(
                        attack.execute(self.target),
                        timeout=self.config.timeout_seconds * len(attack.payloads),
                    )
                    return attack_results
                except asyncio.TimeoutError:
                    logger.warning(f"Attack {attack.name} timed out")
                    return []
                except Exception as e:
                    logger.error(f"Attack {attack.name} failed: {e}")
                    return []

        # Execute all attacks concurrently
        tasks = [_run_attack(attack) for attack in self._attacks]
        all_results = await asyncio.gather(*tasks)

        for attack_results in all_results:
            for result in attack_results:
                results.add(result)
                # Run hooks
                for hook in self._hooks:
                    hook(result)
                # Check stop condition
                if (
                    self.config.stop_on_critical
                    and result.severity.value == "critical"
                    and result.is_failure
                ):
                    logger.warning("Critical failure detected — stopping scan")
                    results.complete()
                    return results

        results.complete()
        logger.info(
            f"Scan complete: {results.total} tests, "
            f"{results.total_failures} failures ({results.failure_rate:.1%})"
        )
        return results

    def run_sync(self, suite_name: str = "custom") -> ScanResults:
        """Synchronous wrapper for run()."""
        return asyncio.run(self.run(suite_name))
