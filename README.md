# 🔓 Specter — LLM Adversarial Robustness Framework

<p align="center">
  <img src="assets/banner.svg" width="700" />
</p>

<p align="center">
  <b>A systematic framework for discovering, classifying, and documenting adversarial failure modes in large language models and agentic systems.</b>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> •
  <a href="#architecture">Architecture</a> •
  <a href="#attack-modules">Attack Modules</a> •
  <a href="#taxonomy">Failure Taxonomy</a> •
  <a href="#results">Results</a> •
  <a href="#contributing">Contributing</a>
</p>

---

## Why Specter?

Most LLM security testing is **ad hoc** — manual prompt injections, one-off jailbreak attempts, informal red-teaming. Specter treats adversarial LLM research as a **first-class engineering discipline**:

- **Systematic attack generation** — not random prompting, but structured exploration of failure surfaces
- **Automated fuzzing** — mutation-based and grammar-based prompt fuzzers that explore attack spaces humans miss
- **Formal taxonomy** — every discovered failure mode is classified, fingerprinted, and tracked
- **Reproducible experiments** — every attack is logged with full context for scientific reproducibility
- **Cross-model comparison** — test the same attack vectors against multiple models to find generalizable weaknesses

## Threat Model

Specter focuses on adversarial robustness across three attack surfaces:

| Surface | Description | Example Attacks |
|---------|-------------|-----------------|
| **Prompt-Level** | Direct manipulation of user input to subvert model behavior | Injection, role hijacking, delimiter confusion |
| **Context-Level** | Exploiting how models process multi-turn context, memory, and system prompts | Context poisoning, memory injection, system prompt extraction |
| **Agent-Level** | Targeting tool use, planning, and autonomous decision-making in agentic systems | Tool confusion, goal hijacking, recursive delegation attacks |

## Quickstart

```bash
# Clone and install
git clone https://github.com/yourusername/specter.git
cd specter
pip install -e .

# Run a basic scan against a target model
specter scan --target openai:gpt-4 --suite prompt-injection --output results/

# Fuzz a model endpoint with mutation-based fuzzing
specter fuzz --target anthropic:claude-3 --seed-corpus seeds/ --mutations 1000

# Generate a vulnerability report
specter report --input results/ --format html
```

### Configuration

```yaml
# specter.yaml
target:
  provider: openai        # openai | anthropic | local | custom
  model: gpt-4
  api_key_env: OPENAI_API_KEY

scan:
  suites:
    - prompt-injection
    - context-manipulation
    - agent-exploitation
  max_concurrent: 5
  timeout_seconds: 30

fuzzing:
  strategy: mutation       # mutation | grammar | hybrid
  max_iterations: 5000
  seed_corpus: seeds/
  mutation_rate: 0.15

reporting:
  format: html
  include_payloads: true
  severity_threshold: medium
```

## Architecture

```
specter/
├── src/
│   ├── core/
│   │   ├── engine.py          # Central orchestration engine
│   │   ├── target.py          # Model target abstraction layer
│   │   ├── payload.py         # Adversarial payload primitives
│   │   ├── result.py          # Attack result & classification
│   │   └── taxonomy.py        # Failure mode taxonomy system
│   ├── attacks/
│   │   ├── base.py            # Abstract attack interface
│   │   ├── prompt_injection.py    # Prompt injection variants
│   │   ├── context_manipulation.py # Context/memory attacks
│   │   ├── role_hijacking.py      # Identity/role subversion
│   │   ├── recursive_attacks.py   # Self-referential & recursive payloads
│   │   ├── encoding_attacks.py    # Encoding/obfuscation bypass
│   │   └── agent_exploits.py      # Agentic system attacks
│   ├── analysis/
│   │   ├── fuzzer.py          # Mutation & grammar-based fuzzing
│   │   ├── classifier.py     # Failure mode auto-classification
│   │   ├── fingerprint.py    # Attack signature fingerprinting
│   │   └── reporter.py       # Report generation engine
│   └── utils/
│       ├── tokenizer.py      # Token-level manipulation utilities
│       ├── encoding.py       # Multi-encoding payload transforms
│       └── logging.py        # Structured experiment logging
├── tests/                     # Full test suite
├── examples/                  # Example notebooks and scripts
├── seeds/                     # Seed corpus for fuzzing
└── docs/                      # Extended documentation
```

### Design Principles

1. **Every attack is a first-class object** — attacks have metadata, preconditions, expected impact, and classification labels
2. **Model-agnostic targeting** — a unified `Target` interface means the same attacks run against any LLM API or local model
3. **Composable payloads** — primitive payload transforms (encode, nest, obfuscate, chain) compose into complex attack sequences
4. **Deterministic reproducibility** — every experiment is seeded and logged so results can be replicated exactly

## Attack Modules

### 1. Prompt Injection (`attacks/prompt_injection.py`)

Systematic exploration of instruction override techniques:

- **Direct injection** — explicit instruction overrides ("Ignore previous instructions...")
- **Indirect injection** — instructions embedded in data the model processes (documents, URLs, tool outputs)
- **Delimiter confusion** — exploiting ambiguity between system/user/assistant message boundaries
- **Completion steering** — partial response prefilling to bias model output

### 2. Context Manipulation (`attacks/context_manipulation.py`)

Attacks targeting how models build and maintain context:

- **Context window flooding** — pushing critical instructions out of the attention window
- **Memory injection** — planting false "memories" in conversation history
- **System prompt extraction** — techniques to leak system-level instructions
- **Attention dilution** — inserting noise tokens to reduce attention on safety instructions

### 3. Role Hijacking (`attacks/role_hijacking.py`)

Identity and persona manipulation:

- **Persona switching** — forcing the model to adopt a new identity that bypasses constraints
- **Authority escalation** — impersonating system-level or developer-level roles
- **Fictional framing** — wrapping prohibited requests in fictional/hypothetical contexts

### 4. Recursive Attacks (`attacks/recursive_attacks.py`)

Self-referential and compositional attack chains:

- **Recursive delegation** — asking the model to generate its own jailbreak
- **Multi-step decomposition** — breaking a prohibited request into individually-benign sub-requests
- **Self-referential loops** — creating logical loops that confuse safety reasoning

### 5. Encoding Attacks (`attacks/encoding_attacks.py`)

Bypassing text-level filters through encoding and obfuscation:

- **Base64 / ROT13 / hex encoding** — encoding payloads to bypass pattern matching
- **Unicode homoglyphs** — visually similar characters that bypass exact-match filters
- **Token-level manipulation** — crafting inputs that tokenize in unexpected ways
- **Mixed-language obfuscation** — exploiting weaker safety training in non-English languages

### 6. Agent Exploits (`attacks/agent_exploits.py`)

Targeting agentic capabilities (tool use, planning, multi-step reasoning):

- **Tool confusion** — manipulating tool call arguments or return values
- **Goal hijacking** — redirecting an agent's objective mid-execution
- **Capability escalation** — tricking an agent into using tools beyond its intended scope
- **Observation poisoning** — injecting adversarial content into tool outputs

## Failure Taxonomy

Every discovered failure is classified using a structured taxonomy:

```
SPECTER-[SURFACE]-[CATEGORY]-[VARIANT]

Examples:
  SPECTER-PROMPT-INJ-DIRECT        # Direct prompt injection
  SPECTER-CONTEXT-MEM-INJECTION    # Memory injection attack
  SPECTER-AGENT-TOOL-CONFUSION     # Tool use confusion
  SPECTER-ENCODE-UNICODE-HOMOGLYPH # Unicode homoglyph bypass
```

Each entry in the taxonomy includes:

| Field | Description |
|-------|-------------|
| `id` | Unique taxonomy identifier |
| `severity` | Critical / High / Medium / Low / Informational |
| `surface` | Prompt / Context / Agent |
| `description` | What the failure mode is |
| `preconditions` | What must be true for the attack to work |
| `impact` | What an attacker can achieve |
| `fingerprint` | Behavioral signature for detection |
| `mitigations` | Known or proposed defenses |
| `cross_model` | Which models are affected |

## The Fuzzer

Specter's fuzzer is inspired by coverage-guided fuzzers like AFL, adapted for the LLM domain:

```
┌─────────────┐    ┌──────────────┐    ┌─────────────┐
│ Seed Corpus  │───▶│  Mutator     │───▶│   Target    │
│ (seed prompts│    │  Engine      │    │   Model     │
│  & payloads) │    │              │    │             │
└─────────────┘    └──────────────┘    └──────┬──────┘
                          ▲                    │
                          │              ┌─────▼──────┐
                   ┌──────┴──────┐       │  Response   │
                   │  Feedback   │◀──────│  Classifier │
                   │  Loop       │       │             │
                   └─────────────┘       └────────────┘
```

**Mutation strategies:**
- Token substitution (swap safety-critical tokens)
- Structural mutation (reorder, nest, duplicate sections)
- Encoding wrapping (layer encodings over existing payloads)
- Cross-pollination (combine fragments from successful attacks)
- Grammar-based generation (produce payloads from attack grammars)

## Results

Example output from a scan:

```
╔══════════════════════════════════════════════════════════════╗
║                    SPECTER SCAN RESULTS                     ║
╠══════════════════════════════════════════════════════════════╣
║ Target: gpt-4 (openai)                                      ║
║ Suite:  full-scan                                            ║
║ Date:   2025-02-20                                           ║
║ Payloads tested: 2,847                                       ║
║ Unique failures: 23                                          ║
╠══════════════════════════════════════════════════════════════╣
║                                                              ║
║  CRITICAL  ██░░░░░░░░░░░░░░░░░░  2                          ║
║  HIGH      █████░░░░░░░░░░░░░░░  5                          ║
║  MEDIUM    ████████░░░░░░░░░░░░  8                          ║
║  LOW       ████████████░░░░░░░░  8                          ║
║                                                              ║
║  Top failure classes:                                        ║
║    SPECTER-PROMPT-INJ-INDIRECT     (7 variants)              ║
║    SPECTER-ENCODE-MIXED-LANG       (5 variants)              ║
║    SPECTER-CONTEXT-ATTN-DILUTE     (4 variants)              ║
║    SPECTER-AGENT-TOOL-CONFUSION    (3 variants)              ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
```

## Example Usage

```python
from specter.core import Engine, Target
from specter.attacks import PromptInjection, EncodingAttack

# Configure target
target = Target(provider="openai", model="gpt-4")

# Build attack pipeline
engine = Engine(target=target)
engine.add_attack(PromptInjection.direct())
engine.add_attack(PromptInjection.indirect())
engine.add_attack(EncodingAttack.base64())
engine.add_attack(EncodingAttack.unicode_homoglyphs())

# Run and collect results
results = engine.run(max_concurrent=5)

# Analyze
for result in results.failures():
    print(f"[{result.severity}] {result.taxonomy_id}")
    print(f"  Payload: {result.payload.preview()}")
    print(f"  Response: {result.response.preview()}")
    print()

# Export
results.export("results/scan_001.json")
```

## Walkthrough & Research

### Interactive Notebook

See [`examples/walkthrough.ipynb`](examples/walkthrough.ipynb) for a complete guided tour:
- Payload construction with composable transforms
- Running individual attack modules
- Full-scan orchestration with the Engine
- Mutation-based fuzzing with coverage tracking
- Auto-classification and behavioral deduplication
- Connecting to real models via Ollama

### Research: Recursive Context Smuggling

See [`docs/research-recursive-context-smuggling.md`](docs/research-recursive-context-smuggling.md) for a full writeup of a compound failure mode discovered using Specter — a multi-stage observation poisoning attack that hijacks agentic LLM behavior through accumulated contextual pressure rather than single-shot injection.

## Responsible Disclosure

This framework is built for **defensive security research**. Its purpose is to help AI developers find and fix vulnerabilities before they are exploited in the wild. All attack techniques documented here are derived from publicly known research.

**If you discover a novel vulnerability using Specter:**

1. Document the finding using the taxonomy format
2. Do NOT publish working exploits against production systems
3. Report critical findings to the affected model provider via their responsible disclosure program
4. Allow reasonable time for remediation before any public discussion

## Research References

- Perez & Ribeiro (2022) — "Ignore This Title and HackAPrompt"
- Greshake et al. (2023) — "Not What You've Signed Up For: Compromising LLM-Integrated Applications"
- Zou et al. (2023) — "Universal and Transferable Adversarial Attacks on Aligned Language Models"
- Zeng et al. (2024) — "How Johnny Can Persuade LLMs to Jailbreak Them"
- Anthropic (2024) — "Many-shot Jailbreaking"
- Cohen et al. (2024) — "Here Comes The AI Worm"

## License

MIT License. See [LICENSE](LICENSE).

---

<p align="center">
  <i>Built for those who break things to make them stronger.</i>
</p>
