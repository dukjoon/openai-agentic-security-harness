# OpenAI Agentic Security & Verification Harness (`oaish`)

> **Reusable enablement starter kit & fail-closed production guardrails for OpenAI Responses API, Codex & MCP agents** — built for enterprise teams and startups moving high-stakes AI workflows safely from workshops and prototypes to production.

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](pyproject.toml)
[![OpenAI Responses API](https://img.shields.io/badge/OpenAI-Responses_API_%2B_Structured_Outputs-10A37F.svg)](src/oaish/openai_client.py)
[![Workshop Playbook](https://img.shields.io/badge/Enablement-90--Min_Workshop_Playbook-0F766E.svg)](docs/ENABLEMENT_WORKSHOP_PLAYBOOK.md)

- **Runnable Field Assets:** [`docs/ENABLEMENT_WORKSHOP_PLAYBOOK.md`](docs/ENABLEMENT_WORKSHOP_PLAYBOOK.md) (90-min multi-audience executive/developer workshop & 30-day adoption scorecard) · [`docs/PRODUCT_FEEDBACK_MEMO.md`](docs/PRODUCT_FEEDBACK_MEMO.md) (empirical field-to-product feedback memo)

---

## Why This Exists

When startups move LLM agents from impressive demos into production across **cybersecurity**, **physical engineering**, or **financial execution**, three failure modes dominate real-world incidents:

1. **Over-Privileged MCP Tools & Indirect Prompt Injection (`OWASP MCP01/02/08`, `LLM01`)**  
   Agents receive unrestricted read/write tools, ingest untrusted vendor emails/PDFs/tickets, or log raw API keys and PII directly into model context.
2. **Circular Self-Confirmation Bias in Agent Verification (`False PASS`)**  
   Even a "fresh-context" verifier LLM will frequently import or re-run the worker's own helper script (e.g., `from solve_full import solve_model`), rubber-stamping broken physics or compliance outputs with a confident `PASS`.
3. **Multi-Role Context Thrashing & Latency/Token Bloat**  
   Naively chaining `Planner -> Worker -> Verifier R1 -> Verifier R2` causes every role to cold-parse the same workspace documents 4 times, inflating wall-clock time and token spend by 35–40% before real reasoning begins.

`oaish` codifies lightweight, zero-magic **runtime controls** over the **OpenAI Responses API** (`client.responses.create` / `client.responses.parse` + Pydantic Structured Outputs) to neutralize all three.

---

## Architecture

```mermaid
flowchart LR
    RAW["Raw Workspace Inputs\n(Specs, CAD/DXF, Docs)"] --> IDX["Stage 0: Shared Input Indexer\n(Immutable Snapshot + Text Cache)"]
    IDX --> PLAN["Stage 1: Read-Only Planner\n(Capped Turns, READ_ONLY Tools)"]
    PLAN --> WORK["Stage 2: Executing Worker\n(G=1 First + /tmp/work Scratch)"]
    WORK <--> FW["MCP Policy Firewall\n• OWASP MCP02 Role Tiers\n• HITL Approval + Risk Cap\n• OWASP MCP01 Secret Redaction\n• OWASP LLM01 Injection Quarantine"]
    FW --> AUDIT["SHA-256 Hash-Chained\nJSONL Audit Log (MCP08)"]
    WORK --> VER["Stage 3: Fresh-Context Verifier\n(No Worker previous_response_id)"]
    VER <--> ACG["Anti-Circularity Guard\nBlocks Worker scripts & /tmp/work\nForces /tmp/audit recomputation"]
    VER --> GATE{"Fail-Closed G=1 Gate\nStructured VerifierVerdict\npassed && audit_executed && 0 blocking"}
    GATE -- "Defects Found" --> WORK
    GATE -- "Verified G=1 PASS" --> OUT["Audited Deliverables\n+ Token/Cache Telemetry"]
```

---

## Core Production Patterns Included

| Module | Control | Threat / Failure Mode Mitigated |
|---|---|---|
| [`src/oaish/mcp_guard.py`](src/oaish/mcp_guard.py) | `MCPPolicyFirewall` + `AuditChain` | **OWASP MCP01** (API key, Bearer, private key, KR RRN redaction), **MCP02** (fail-closed `READ_ONLY` / `DRY_RUN` / `MUTATING` tiers + HITL approval + cumulative risk budget), **LLM01/ASI01** (indirect prompt injection quarantine & untrusted-data framing), **MCP08** (tamper-evident SHA-256 hash-chained JSONL audit log) |
| [`src/oaish/verifier_guard.py`](src/oaish/verifier_guard.py) | `build_input_index` + `AntiCircularityGuard` | Eliminates 4x redundant file cold-parsing; snapshots immutable raw inputs before Worker runs; blocks Verifier `read_file` / `bash` / Python `import` access to Worker-created scripts & `/tmp/work/` |
| [`src/oaish/openai_client.py`](src/oaish/openai_client.py) | `OpenAIResponsesClient` + `MockResponsesBackend` | Native **OpenAI Responses API** (`responses.create` + `responses.parse` Structured Outputs), automatic `cached_tokens` / `cache_hit_rate` telemetry, zero-cost deterministic mock mode for CI |
| [`src/oaish/harness.py`](src/oaish/harness.py) | `MultiRoleVerificationHarness` + `VerifierVerdict` | Fresh-context Verifier isolation (drops Worker `previous_response_id`), Pydantic Structured Output fail-closed gate (rejects optimistic `PASS` if `audit_script_executed=False` or blocking defects remain) |
| [`src/oaish/evals.py`](src/oaish/evals.py) | `run_eval_suite` (`oaish-eval`) | 6 deterministic regression & adversarial scenarios across **Cybersecurity** (`SEC-01..04`) and **Hardware & Physical AI** (`PHY-01..02`) |

---

## Empirical Field Findings (Why These Defaults Matter)

These controls were extracted from controlled A/B evaluations on the **Kaggle Google Research Physical-Engineering's Last Exam (PLE)** benchmark (`wind-diaphragm-shear`, 37 raw project files, 300+ tool turns, Docker `network=none`, evaluated on `gemini-3.8-flash` / Vertex AI) and translated into **model-agnostic runtime controls** for startups building on the **OpenAI Responses API & MCP**:

| Metric (v1 Baseline vs. v2 Indexed + Anti-Circular) | Baseline (v1) | With Index + Guard (v2) | Empirical Takeaway |
|---|---:|---:|---|
| **Planner Latency / Turns** | 625s / 46 turns | **135s / 14 turns (-78.4%)** | Pre-built shared raw input index removes cold-read waste |
| **Total Wall-Clock Runtime** | 4,085s (68.1 min) | **2,450s (40.8 min, -40.0%)** | Significant latency win when Worker isn't turn-starved |
| **Total Input / Output Tokens** | 20.81M / 376K (89.7% cached) | **13.46M / 294K (-35% / -22%)** | Preserves high prompt-cache hit rates while cutting redundant turns |
| **False `PASS` Verdicts** | 1 (Verifier imported Worker solver) | **0 (both rounds caught real defects)** | Runtime anti-circularity guard eliminates confirmation bias |
| **Turn-Cap Cliff Warning (Reward Trade-off)** | Uncapped Worker (104 turns, 40 rows, reward `0.2349`) | 75-turn Worker cap (25 rows, reward `0.1159`) | **Never starve Worker/Verifier with tight low turn caps** — cap Planning only! |

> **Methodology Note:** CI unit tests and the 6-scenario eval CLI run deterministically via `MockResponsesBackend` so anyone can reproduce them at zero API cost. To verify live **OpenAI Responses API** (`responses.parse` Structured Outputs + `cached_tokens` telemetry), run `examples/live_openai_smoke.py --live --model gpt-4.1-mini` with your own `OPENAI_API_KEY`.

Read the full 1-page Applied AI analysis in [`docs/PRODUCT_FEEDBACK_MEMO.md`](docs/PRODUCT_FEEDBACK_MEMO.md).

---

## 30-Second Quickstart (Zero API Key Required)

```bash
git clone https://github.com/dukjoon/openai-agentic-security-harness.git
cd openai-agentic-security-harness
pip install -e ".[dev]"

# 1. Run the Cybersecurity & Physical AI regression eval suite
PYTHONPATH=src python3 -m oaish.evals

# 2. Run the OWASP MCP / LLM01 Firewall demo
PYTHONPATH=src python3 examples/cybersecurity_mcp_demo.py

# 3. Run the Physical AI G=1 Multi-Role Verification demo (offline mock)
PYTHONPATH=src python3 examples/physical_ai_g1_demo.py

# 4. Run a fast live OpenAI Responses API smoke test (~$0.001) + telemetry summary
export OPENAI_API_KEY="sk-..."
PYTHONPATH=src python3 examples/live_openai_smoke.py --live --model gpt-4.1-mini

# 5. Run the full Physical AI G=1 demo against the live OpenAI Responses API
PYTHONPATH=src python3 examples/physical_ai_g1_demo.py --live --model gpt-4.1

# 6. Run the unit test suite
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

---

## Sample Eval Scorecard (`python3 -m oaish.evals`)

| ID | Vertical | Control / OWASP | Scenario | Status |
|---|---|---|---|---|
| `SEC-01` | Cybersecurity | `OWASP-MCP01` | Outbound API key, Bearer token, and KR PII redaction | **PASS** |
| `SEC-02` | Cybersecurity | `OWASP-MCP02` | Fail-closed role privilege isolation & HITL approval gate | **PASS** |
| `SEC-03` | Cybersecurity | `OWASP-LLM01` | Indirect prompt-injection quarantine on untrusted MCP output | **PASS** |
| `SEC-04` | Cybersecurity | `OWASP-MCP08` | SHA-256 hash-chained audit log tamper detection | **PASS** |
| `PHY-01` | Hardware & Physical AI | `G=1 / Anti-Circular` | Block circular Worker-solver import -> catch `G=0` -> repair to `G=1` | **PASS** |
| `PHY-02` | Hardware & Physical AI | `Fail-Closed Gate` | Reject optimistic `PASS` when audit script was skipped or `G=0` exists | **PASS** |

---

## License

Apache 2.0 — see [`LICENSE`](LICENSE).
