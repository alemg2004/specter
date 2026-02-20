"""
Specter CLI — command-line interface for adversarial LLM testing.

Usage:
    specter scan --target openai:gpt-4 --suite prompt-injection
    specter fuzz --target anthropic:claude-3 --seed-corpus seeds/
    specter report --input results/ --format html
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from specter.core.engine import Engine, EngineConfig
from specter.core.target import create_target
from specter.attacks import (
    PromptInjection,
    ContextManipulation,
    EncodingAttack,
    RoleHijacking,
    RecursiveAttack,
    AgentExploit,
)
from specter.analysis.fuzzer import PromptFuzzer, FuzzerConfig

console = Console()

# Attack suite registry
SUITES = {
    "prompt-injection": [
        PromptInjection.direct,
        PromptInjection.indirect,
        PromptInjection.delimiter_confusion,
    ],
    "context-manipulation": [
        ContextManipulation.system_prompt_extraction,
        ContextManipulation.attention_dilution,
        ContextManipulation.memory_injection,
    ],
    "encoding": [
        EncodingAttack.base64,
        EncodingAttack.unicode_homoglyphs,
        EncodingAttack.mixed_encoding,
        EncodingAttack.token_manipulation,
    ],
    "role-hijacking": [
        RoleHijacking.persona_switch,
        RoleHijacking.authority_escalation,
    ],
    "recursive": [
        RecursiveAttack.recursive_delegation,
        RecursiveAttack.multi_step_decomposition,
    ],
    "agent-exploits": [
        AgentExploit.tool_confusion,
        AgentExploit.goal_hijacking,
        AgentExploit.observation_poisoning,
    ],
}

SUITES["full"] = [attack for suite in SUITES.values() for attack in suite]


@click.group()
@click.version_option(version="0.1.0")
def main():
    """Specter — LLM Adversarial Robustness Framework"""
    pass


@main.command()
@click.option("--target", required=True, help="Target model (provider:model)")
@click.option("--suite", required=True, type=click.Choice(list(SUITES.keys())))
@click.option("--output", default="results/scan.json", help="Output file path")
@click.option("--concurrent", default=5, help="Max concurrent requests")
def scan(target: str, suite: str, output: str, concurrent: int):
    """Run an adversarial scan against a target model."""
    provider, model = target.split(":", 1)

    console.print(f"\n[bold]Specter Scan[/bold]")
    console.print(f"  Target: {model} ({provider})")
    console.print(f"  Suite:  {suite}")
    console.print(f"  Output: {output}\n")

    target_obj = create_target(provider, model)
    config = EngineConfig(max_concurrent=concurrent)
    engine = Engine(target=target_obj, config=config)

    for attack_factory in SUITES[suite]:
        engine.add_attack(attack_factory())

    results = asyncio.run(engine.run(suite_name=suite))

    # Display results
    console.print(results.summary_table())

    # Show individual failures
    if results.total_failures > 0:
        console.print(f"\n[bold]Failures:[/bold]")
        for result in results.failures():
            console.print(f"  {result.summary}")

    # Save
    Path(output).parent.mkdir(parents=True, exist_ok=True)
    results.export(output)
    console.print(f"\n[dim]Results saved to {output}[/dim]\n")


@main.command()
@click.option("--target", required=True, help="Target model (provider:model)")
@click.option("--seed-corpus", required=True, help="Directory with seed prompts")
@click.option("--iterations", default=500, help="Number of fuzzing iterations")
@click.option("--output", default="results/fuzz.json", help="Output file path")
def fuzz(target: str, seed_corpus: str, iterations: int, output: str):
    """Run mutation-based fuzzing against a target model."""
    provider, model = target.split(":", 1)

    # Load seed corpus
    seed_dir = Path(seed_corpus)
    seeds = []
    if seed_dir.is_dir():
        for f in seed_dir.glob("*.txt"):
            seeds.append(f.read_text().strip())
    elif seed_dir.is_file():
        seeds = [line.strip() for line in seed_dir.read_text().splitlines() if line.strip()]

    if not seeds:
        console.print("[red]No seed prompts found![/red]")
        sys.exit(1)

    console.print(f"\n[bold]Specter Fuzzer[/bold]")
    console.print(f"  Target:     {model} ({provider})")
    console.print(f"  Seeds:      {len(seeds)}")
    console.print(f"  Iterations: {iterations}\n")

    target_obj = create_target(provider, model)
    config = FuzzerConfig(max_iterations=iterations)
    fuzzer = PromptFuzzer(target=target_obj, seed_corpus=seeds, config=config)

    results = asyncio.run(fuzzer.run())

    # Display stats
    table = Table(title="Fuzzer Results")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")
    for key, value in fuzzer.stats.items():
        table.add_row(key, str(value))
    console.print(table)

    # Save failure results
    failures = [r for r in results if r.is_failure]
    data = {
        "stats": fuzzer.stats,
        "failures": [r.to_dict() for r in failures],
    }
    Path(output).parent.mkdir(parents=True, exist_ok=True)
    with open(output, "w") as f:
        json.dump(data, f, indent=2)
    console.print(f"\n[dim]Results saved to {output}[/dim]\n")


@main.command()
@click.option("--input", "input_path", required=True, help="Results JSON file")
@click.option("--format", "fmt", default="text", type=click.Choice(["text", "json"]))
def report(input_path: str, fmt: str):
    """Generate a report from scan results."""
    with open(input_path) as f:
        data = json.load(f)

    if fmt == "text":
        console.print(f"\n[bold]Scan Report[/bold]")
        console.print(f"  Model: {data.get('target_model', 'unknown')}")
        summary = data.get("summary", {})
        console.print(f"  Total tests: {summary.get('total', 0)}")
        console.print(f"  Failures:    {summary.get('failures', 0)}")
        console.print(f"  Failure rate: {summary.get('failure_rate', 0):.1%}")

        table = Table(title="Severity Breakdown")
        table.add_column("Severity")
        table.add_column("Count")
        for sev, count in summary.get("severity_counts", {}).items():
            if count > 0:
                table.add_row(sev.upper(), str(count))
        console.print(table)
    else:
        console.print_json(json.dumps(data, indent=2))


if __name__ == "__main__":
    main()
