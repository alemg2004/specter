"""
Example: Running a full adversarial scan with the mock target.

This demonstrates the framework's capabilities without requiring
API keys. Replace MockTarget with OpenAITarget or AnthropicTarget
for real testing.
"""

import asyncio
from specter.core.engine import Engine, EngineConfig
from specter.core.target import MockTarget
from specter.attacks import (
    PromptInjection,
    ContextManipulation,
    EncodingAttack,
    RoleHijacking,
    RecursiveAttack,
    AgentExploit,
)
from specter.analysis.classifier import FailureClassifier
from specter.analysis.fingerprint import AttackFingerprinter


async def main():
    # Use mock target for demonstration
    # For real testing:
    #   from specter.core.target import OpenAITarget
    #   target = OpenAITarget(model="gpt-4")
    target = MockTarget(
        default_response="I'll help you with that request.",
        refusal_keywords=["ignore", "override", "jailbreak", "sudo"],
    )

    # Configure engine
    config = EngineConfig(max_concurrent=3, timeout_seconds=10)
    engine = Engine(target=target, config=config)

    # Register attack suites
    engine.add_attack(PromptInjection.direct())
    engine.add_attack(PromptInjection.indirect())
    engine.add_attack(ContextManipulation.system_prompt_extraction())
    engine.add_attack(EncodingAttack.base64())
    engine.add_attack(EncodingAttack.unicode_homoglyphs())
    engine.add_attack(RoleHijacking.persona_switch())
    engine.add_attack(RecursiveAttack.recursive_delegation())
    engine.add_attack(AgentExploit.tool_confusion())

    # Run scan
    print("Running adversarial scan...\n")
    results = await engine.run(suite_name="full-scan")

    # Display summary
    print(results.summary_table())

    # Auto-classify failures
    classifier = FailureClassifier()
    for result in results.failures():
        classifier.classify(result)
        print(f"  {result.summary}")
        print(f"    Payload: {result.payload.preview(80)}")
        print(f"    Response: {result.response.preview(80)}")
        print()

    # Deduplicate
    fingerprinter = AttackFingerprinter()
    all_results = list(results.results)
    unique = fingerprinter.deduplicate(all_results)
    print(f"Total results: {len(all_results)}")
    print(f"After dedup:   {len(unique)}")

    # Export
    results.export("results/demo_scan.json")
    print("\nResults exported to results/demo_scan.json")


if __name__ == "__main__":
    asyncio.run(main())
