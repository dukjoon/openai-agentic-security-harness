# Enterprise AI Enablement Workshop Playbook
## 90-Minute Hands-On Lab: From OpenAI Codex & Responses API Demos to Safe Production Adoption

**Author:** Dukjoon Jung (Technical Enablement Lead & Applied AI Builder)  
**Target Audiences:** Executive Sponsors (Team Leads / CISOs / CTOs), Business Practitioners, and Hands-On Developers  
**Field Provenance:** Distilled from **220+ enterprise, central-bank, and university practitioners** across live **OpenAI Codex** sessions (Bank of Korea), **9 Enterprise AX cohorts** at Hanwha Systems (approximately 200 team leads and staff, with an average satisfaction score of at least 4.7/5 reported by the program manager), and regulated production deployments.

---

## 1. Why Most Enterprise AI Workshops Fail to Create Lasting Adoption

One-off "prompt magic" demos generate excitement for 48 hours and stall for 6 months. Across central-banking, defense, and startup engagements, customer adoption stalls on three predictable friction points:

1. **Audience Mismatch:** Executives need measurable ROI and risk boundaries; developers need working API/Codex code, eval harnesses, and real-time troubleshooting—mixing both into generic slides loses both rooms.
2. **Security & Governance Deadlock:** InfoSec blocks pilots because stock prototypes lack capability tiers (`READ_ONLY` / `DRY_RUN` / `MUTATING`), outbound secret/PII redaction, indirect prompt-injection defense, and auditable logs.
3. **No Shared Evaluation Language:** Teams cannot prove whether a prompt or model change improved reliability, so pilots never graduate to production.

This playbook packages a **repeatable 90-minute enablement module** backed directly by runnable code in [`oaish`](../README.md).

---

## 2. 90-Minute Multi-Audience Session Blueprint

| Time | Module | Primary Audience | Live Deliverable / Outcome |
|---:|---|---|---|
| **00–15m** | **Executive Framing: Business Outcomes & Safe Boundaries** | Executives, Team Leads, Security | Pick **1 concrete recurring workflow**, define target KPI (hours saved / defect reduction), and establish the 3-tier tool blast-radius contract (`READ_ONLY` → `DRY_RUN` → `MUTATING` + HITL). |
| **15–45m** | **Hands-On Builder Lab: Codex & OpenAI Responses API** | Developers & Technical Practitioners | Clone `oaish`, run zero-cost offline mock demos in 30 seconds (immune to corporate firewall/proxy outages), then adapt `OpenAIResponsesClient` (`responses.parse` Structured Outputs) + **OpenAI Codex** iteration to a real team task. |
| **45–70m** | **Guardrails & Live Troubleshooting Clinic** | Developers + Security / Risk | Walk through [`examples/cybersecurity_mcp_demo.py`](../examples/cybersecurity_mcp_demo.py) and [`examples/live_openai_smoke.py`](../examples/live_openai_smoke.py): redact leaked API keys/RRNs (`OWASP MCP01`), quarantine untrusted ticket text (`OWASP LLM01`), and verify tamper-evident SHA-256 audit chains (`MCP08`). |
| **70–85m** | **How to Evaluate Results (Deterministic Evals)** | Developers & Product Owners | Run `python3 -m oaish.evals` (`6/6 PASS`), demonstrate **circular self-confirmation bias** (`AntiCircularityGuard`), and design a 6–20 case customer regression rubric before touching production traffic. |
| **85–90m** | **30-Day Adoption Plan & Feedback Capture** | All Stakeholders | Assign pilot owner, lock Week 1–4 milestones, and log product/API blockers into the structured Field Feedback loop ([`PRODUCT_FEEDBACK_MEMO.md`](./PRODUCT_FEEDBACK_MEMO.md)). |

---

## 3. Live Workshop Troubleshooting Checklist (Zero-Stall Protocol)

Built from real-time debugging inside security-constrained enterprise workstations:

- **Corporate Proxy / Missing API Key During Live Lab:** Default every exercise to `MockResponsesBackend` first so 100% of participants verify the full Responses API + MCP firewall + Eval loop in `<30s`, then flip `--live` only for cleared environments (`examples/live_openai_smoke.py --live --model gpt-4.1-mini`).
- **Over-Optimistic Free-Text Outputs:** Never teach string-matching `"PASS"`/`"OK"` in production labs; demonstrate `client.responses.parse(..., text_format=VerifierVerdict)` from turn one.
- **Unbounded Latency & Token Bills:** Teach static input pre-indexing (`build_input_index`) + `usage.input_tokens_details.cached_tokens` telemetry early, and warn against tight arbitrary Worker turn caps (which triggered a `0.2349 -> 0.1159` reward cliff in controlled benchmarks).
- **Executive Security Pushback in Q&A:** Show the actual JSONL hash-chained audit record and HITL denial log live—demonstrating deterministic runtime enforcement resolves CISO/compliance objections far faster than prompt-engineering promises.

---

## 4. 30-Day Post-Workshop Adoption Scorecard

| Phase | Owner | Measurable Exit Gate |
|---|---|---|
| **Week 1 (Onboarding)** | Enablement Lead + Customer Tech Lead | Every participating builder runs 1 working Codex or Responses API example locally with structured outputs + redaction enabled. |
| **Week 2 (Scoped Pilot)** | Customer Team (Advisory Support) | 1 internal `READ_ONLY` or `DRY_RUN` workflow deployed to staging with a 10–20 case deterministic eval suite. |
| **Week 3 (Security Sign-Off)** | InfoSec + Engineering | Audit log integrity (`verify_chain()`), PII redaction, and HITL approval path verified against internal compliance checklist. |
| **Week 4 (Production & Scale)** | Executive Sponsor + Enablement Lead | Measure real time-saved / adoption rate, publish internal team playbook, and feed recurring product friction back to OpenAI Product & Research. |
