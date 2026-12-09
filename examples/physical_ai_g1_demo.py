#!/usr/bin/env python3
"""Runnable Physical AI / Engineering Demo: Fail-Closed G=1 Verification Harness.

Runs offline in `--mock` mode by default (zero API cost), or against the live
OpenAI Responses API with `--live` when `OPENAI_API_KEY` is set.

Demonstrates:
1. Stage 0: Shared read-only input context index (built once before Worker runs).
2. Stage 1: Capped-turn Read-Only Planner.
3. Stage 2: Worker executes under MCP Policy Firewall.
4. Stage 3: Fresh-context Independent Verifier with Anti-Circularity runtime guard
   blocking an attempt to import the Worker's solver script, catching a G=0 safety
   factor violation, triggering repair, and passing only after independent G=1 check.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import tempfile

from oaish.harness import (
    Defect,
    DefectSeverity,
    HarnessConfig,
    MultiRoleVerificationHarness,
    VerifierVerdict,
)
from oaish.mcp_guard import MCPPolicyFirewall, ToolSpec, ToolTier
from oaish.openai_client import (
    MockResponsesBackend,
    OpenAIResponsesClient,
    ResponsesTurn,
    ToolCallRequest,
)


def run_demo(live: bool = False, model: str = "gpt-4.1") -> None:
  with tempfile.TemporaryDirectory() as tmp:
    ws = Path(tmp)
    (ws / "design_criteria.md").write_text(
        "# Structural Design Criteria (Rev 2)\n"
        "Section 3.1: Maximum roof diaphragm deflection <= 0.55 in.\n"
        "Section 4.2: Minimum shear-wall overturning safety factor SF >= 1.50.\n",
        encoding="utf-8",
    )

    firewall = MCPPolicyFirewall()
    firewall.register(
        ToolSpec(
            name="read_file",
            tier=ToolTier.READ_ONLY,
            description="Reads a file from the workspace or pre-extracted cache",
            handler=lambda a: Path(a["path"]).read_text(encoding="utf-8"),
        )
    )
    firewall.register(
        ToolSpec(
            name="bash",
            tier=ToolTier.READ_ONLY,
            description="Executes read-only verification commands",
            handler=lambda a: f"executed: {a.get('command', '')}",
        )
    )
    firewall.register(
        ToolSpec(
            name="write_file",
            tier=ToolTier.MUTATING,
            description="Writes deliverables or helper scripts",
            handler=lambda a: (
                (ws / a["path"]).write_text(a["content"], encoding="utf-8"),
                f"wrote {ws / a['path']}",
            )[1],
        )
    )

    if live:
      if not os.environ.get("OPENAI_API_KEY"):
        raise SystemExit("Set OPENAI_API_KEY before running with --live.")
      client: OpenAIResponsesClient | MockResponsesBackend = OpenAIResponsesClient(
          model=model
      )
    else:
      client = MockResponsesBackend([
          ResponsesTurn(
              response_id="resp_plan_1",
              output_text=(
                  "1. Deliverable: calc_package.md\n"
                  "2. Hard Constraints (G=1): deflection <= 0.55 in (Sec 3.1), SF >= 1.50 (Sec 4.2)\n"
                  "3. Verification Plan: independently recompute deflection & SF from design_criteria.md"
              ),
              input_tokens=950,
              cached_tokens=0,
              output_tokens=120,
          ),
          ResponsesTurn(
              response_id="resp_work_1",
              tool_calls=[
                  ToolCallRequest(
                      call_id="c1",
                      name="write_file",
                      arguments={
                          "path": "solve_full.py",
                          "content": "def compute(): return {'deflection_in': 0.41, 'sf': 1.38}\n",
                      },
                  ),
                  ToolCallRequest(
                      call_id="c2",
                      name="write_file",
                      arguments={
                          "path": "calc_package.md",
                          "content": "Deflection = 0.41 in (OK); Overturning SF = 1.38",
                      },
                  ),
              ],
              input_tokens=1600,
              cached_tokens=900,
              output_tokens=140,
          ),
          ResponsesTurn(
              response_id="resp_work_2",
              output_text="Delivered calc_package.md (deflection=0.41 in, SF=1.38).",
              input_tokens=1850,
              cached_tokens=1550,
              output_tokens=60,
          ),
          # Verifier R1 tries to import Worker's solve_full.py -> BLOCKED by AntiCircularityGuard!
          ResponsesTurn(
              response_id="resp_v1_1",
              tool_calls=[
                  ToolCallRequest(
                      call_id="v1",
                      name="bash",
                      arguments={"command": "python3 -c 'from solve_full import compute; print(compute())'"},
                  )
              ],
              input_tokens=1500,
              cached_tokens=950,
              output_tokens=70,
          ),
          ResponsesTurn(
              response_id="resp_v1_2",
              parsed=VerifierVerdict(
                  passed=False,
                  audit_script_executed=True,
                  defects=[
                      Defect(
                          severity=DefectSeverity.CRITICAL_G0,
                          location="calc_package.md",
                          description="Overturning SF=1.38 < 1.50 required by Section 4.2.",
                          expected_vs_observed="expected >= 1.50, observed 1.38",
                      )
                  ],
                  summary="Rejected: G=0 overturning safety factor violation.",
              ),
              input_tokens=1750,
              cached_tokens=1450,
              output_tokens=120,
          ),
          # Worker repairs deliverable
          ResponsesTurn(
              response_id="resp_fix_1",
              tool_calls=[
                  ToolCallRequest(
                      call_id="f1",
                      name="write_file",
                      arguments={
                          "path": "calc_package.md",
                          "content": "Revised hold-downs: Deflection = 0.39 in <= 0.55 in; SF = 1.64 >= 1.50 (G=1 PASS)",
                      },
                  )
              ],
              input_tokens=2050,
              cached_tokens=1750,
              output_tokens=90,
          ),
          ResponsesTurn(
              response_id="resp_fix_2",
              output_text="Updated calc_package.md: deflection=0.39 in, SF=1.64 >= 1.50 (G=1 compliant).",
              input_tokens=2150,
              cached_tokens=1900,
              output_tokens=55,
          ),
          # Verifier R2 independently verifies and returns structured PASS
          ResponsesTurn(
              response_id="resp_v2_1",
              parsed=VerifierVerdict(
                  passed=True,
                  audit_script_executed=True,
                  defects=[],
                  summary="Independent audit passed all G=1 structural constraints.",
              ),
              input_tokens=1600,
              cached_tokens=1300,
              output_tokens=80,
          ),
      ])

    harness = MultiRoleVerificationHarness(
        client=client,
        firewall=firewall,
        workspace_dir=ws,
        config=HarnessConfig(max_verify_rounds=2),
    )
    result = harness.run(
        "Check deflection and overturning safety factor against design_criteria.md and write calc_package.md."
    )

    print("=== Physical AI G=1 Multi-Role Harness Result ===")
    print(f"Mode: {'LIVE OpenAI Responses API' if live else 'OFFLINE Mock'}")
    print(f"G=1 Passed: {result.passed_g1} | Verify Rounds: {result.verify_rounds_run}")
    print(f"Blocked Circular Verifier Calls: {result.blocked_circular_calls}")
    print(f"Hash-Chained Audit Log Valid: {result.audit_chain_valid} ({result.audit_record_count} records)")
    print(f"Token Usage: {json.dumps(result.token_usage)}")
    print("Role Telemetry:")
    for t in result.telemetry:
      print(
          f"  - {t.role:12s} | status={t.status:10s} | turns={t.turns} | "
          f"blocked_circular={t.blocked_circular_calls} | denies={t.firewall_denies}"
      )
    print(f"\nFinal Deliverable Summary:\n{result.final_output}")


if __name__ == "__main__":
  parser = argparse.ArgumentParser()
  parser.add_argument("--live", action="store_true", help="Call live OpenAI Responses API")
  parser.add_argument("--model", default="gpt-4.1", help="OpenAI model ID for --live mode")
  args = parser.parse_args()
  run_demo(live=args.live, model=args.model)
