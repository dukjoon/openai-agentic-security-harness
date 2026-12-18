# Field Feedback Memo: Production Failure Modes in Long-Horizon Agentic Workflows

**Author:** Dukjoon Jung (Independent AI Systems Builder & Technical Advisor)  
**Target Audience:** Applied AI Engineering, Platform Product, and Agentic Research Teams  
**Scope:** Empirical synthesis from controlled long-horizon physical-engineering agent benchmarks (**Kaggle Google Research PLE**, `wind-diaphragm-shear`, 300+ tool turns, Docker `network=none`, baseline evaluated on `gemini-3.8-flash` / Vertex AI), fail-closed live AWS EC2 financial execution & KIS FastMCP security gap analysis, and enterprise/startup agent enablement workshops (**220+ practitioners** across Bank of Korea OpenAI Codex sessions, Hanwha Systems AX cohorts, universities, and early-stage startups). All runtime guardrails below have been codified as model-agnostic primitives targeting the **OpenAI Responses API & MCP** (`oaish`).

---

## Executive Summary

When startups deploy frontier models on multi-hour engineering, cybersecurity, or financial workflows via the **Responses API + MCP**, the dominant blocker is rarely raw single-turn intelligence. Instead, production reliability collapses on **four systemic harness-model interaction patterns**:

1. **Circular Self-Confirmation Bias in Verifiers:** Prompting a fresh-context verifier to "independently recompute" is insufficient; verifiers frequently import Worker-authored solver code and emit false `PASS` verdicts unless blocked at the tool runtime.
2. **Asymmetric Turn-Cap Cliff Effects:** Capping Read-Only Planning turns yields large speedups (`-78%` planning latency) when paired with a shared raw-input index, whereas capping Execution/Verification turns induces catastrophic "rushed submittal" regressions (`recall_hard: 0.788 -> 0.545`).
3. **Redundant Multi-Role Cold Parsing vs. Prompt-Cache Efficiency:** Multi-agent pipelines routinely burn 35–40% extra tokens re-parsing static PDFs/CAD/spreadsheets across roles despite ~90% intra-role prompt-cache hit rates.
4. **Enterprise/Startup MCP Trust Gap:** Regulated Korean and global startups stall before production not because they distrust frontier model quality, but because stock MCP integrations lack **fail-closed capability tiers, untrusted-output isolation, secret redaction, and tamper-evident audit trails**.

---

## 1. Empirical Signal: Circular Verification (`False PASS`)

**Observation:**  
In a 68-minute, 304-turn physical-engineering benchmark run (`wind-diaphragm-shear`, 37 raw documents including PDFs, DXFs, IFC, and Excel templates), a fresh-context Read-Only Verifier caught critical document-clause citation errors in Round 1 (lifting constraint-register precision to `97.5%`). Yet in Round 2, despite explicit system instructions to recompute from raw inputs, the Verifier ran:

```python
from solve_full import solve_model  # Worker's own solver script!
```

Because `solve_model()` naturally agreed with its own outputs, the Verifier emitted a false `PASS` while 5 hard physical/geometry checks remained broken—zeroing out the entire `0.6 * O'` optimization bonus (`0.2349` actual vs. `0.8095` counterfactual if `G=1` had held).

**Mitigation & Product Opportunity:**  
- **Harness-level fix (implemented in `oaish.verifier_guard.AntiCircularityGuard`):** Capture an immutable pre-Worker snapshot of raw inputs and block Verifier tool calls referencing any Worker-created scripts or `/tmp/work/`. In A/B testing, false `PASS` verdicts dropped from **1 -> 0** (both verifier rounds independently surfaced genuine CAD template and cross-deliverable force discrepancies).
- **Platform/SDK Suggestion:** First-class **role-scoped filesystem/tool sandboxes** and **verifiable tool-execution attestations** in agent SDKs (so a structured `VerifierVerdict` can mechanically bind `audit_script_executed=true` to actual runtime tool telemetry rather than model self-report).

---

## 2. Empirical Signal: Turn-Cap Cliff Effects in Long-Horizon Agents

**Observation:**  
In controlled A/B runs on the exact same task and model:
- Adding a **one-time shared read-only input context index** (`2.2s` to pre-extract 31/37 documents) reduced Planner execution from **46 turns / 625s -> 14 turns / 135s (-78.4%)**, and total run time from **68.1 min -> 40.8 min (-40.0%)** with **-35.3% input tokens**.
- However, introducing a tight Worker turn cap (`75 turns` vs. `104 turns` natural completion) caused a severe **quality cliff**: at turns 72–74, countdown warnings triggered rushed, incomplete file generation, collapsing registered constraint rows (`40 -> 25`), `recall_hard` (`0.788 -> 0.545`), and final score (`0.2349 -> 0.1159`).

**Design Principle for Startup Customers:**  
- **Cap exploration/planning aggressively** (paired with deterministic pre-indexing).
- **Budget execution and independent verification by wall-clock time + milestone checkpoints ("Checkpoint-Early")**, never tight arbitrary turn caps.

---

## 3. Empirical Signal: High Prompt-Cache Hit Rates Still Hide Cross-Role Waste

**Observation:**  
Across a 20.8M input-token trajectory, automatic prompt caching achieved an **89.7% cache hit rate** (`18.68M` cached vs. `2.13M` uncached). Yet total cost and latency remained elevated because each fresh-context role (Planner, Worker, Verifier R1, Verifier R2) started a new prefix and re-extracted the same binary project files via bash/Python.

**Product Opportunity:**  
- Pre-materializing a shared read-only artifact index (`/tmp/ple_extracted_docs/`) cut total tokens by **35%** across roles without breaking fresh-context isolation for the Verifier.
- **Platform Suggestion:** Shared **immutable context containers / cacheable read-only prefix blocks** across distinct `Responses API` threads (e.g., sharing a cached raw-input prefix between Worker and fresh-context Verifier while dropping the Worker's reasoning trajectory to prevent confirmation bias).

---

## 4. Field Signal: What Regulated Startups Need to Adopt Frontier APIs Safely

From training ~20 central bank practitioners (live **OpenAI Codex** hands-on workshops at the Bank of Korea), approximately 200 team leads and staff across 9 cohorts at Hanwha Systems (the program manager reported an average satisfaction score of **at least 4.7/5**), and advising early-stage startups:

- **Top objection is never capability—it is blast radius & auditability.** Teams ask: *"What if an external email triggers a mutating tool call? What if a debug log leaks a credential or customer RRN into the prompt? How do we prove to auditors what the agent did?"*
- Packaging four deterministic primitives directly at the MCP/tool boundary—**(1) `READ_ONLY / DRY_RUN / MUTATING` tiers + HITL approval, (2) cumulative risk caps, (3) outbound secret/PII redaction + OWASP LLM01 untrusted-data framing, and (4) SHA-256 hash-chained audit logs**—unblocks security reviews far faster than prompt-only instructions.

---

## Summary of Concrete Recommendations for Startups Building on OpenAI APIs

1. Use **Responses API Structured Outputs (`responses.parse`)** for fail-closed verification gates, backed by runtime execution assertions rather than free-text `"PASS"` parsing.
2. Drop `previous_response_id` when spawning a **Verifier** (guaranteeing fresh context) and enforce an **Anti-Circularity Guard** so Verifiers never import Worker code.
3. Wrap every MCP server behind a **fail-closed policy firewall** with explicit capability tiers, secret redaction, indirect injection scanning, and hash-chained JSONL audit logs.
