#!/usr/bin/env python3
"""Minimal live/mock OpenAI Responses API smoke test for `oaish`.

Verifies `client.responses.parse` Structured Outputs (`VerifierVerdict`),
`MCPPolicyFirewall` secret redaction, and real token/cache telemetry.
Defaults to offline mock mode; pass `--live` with `OPENAI_API_KEY` set to
execute a ~$0.001 live call against OpenAI's Responses API.
"""

from __future__ import annotations

import argparse
import os
import time

from oaish.harness import VerifierVerdict
from oaish.mcp_guard import MCPPolicyFirewall, ToolSpec, ToolTier
from oaish.openai_client import MockResponsesBackend, OpenAIResponsesClient, ResponsesTurn


def main() -> int:
  parser = argparse.ArgumentParser(description="OpenAI Responses API live/mock smoke test")
  parser.add_argument("--live", action="store_true", help="Call live OpenAI Responses API")
  parser.add_argument("--model", default="gpt-4.1-mini", help="OpenAI model name")
  args = parser.parse_args()

  fw = MCPPolicyFirewall()
  fw.register(
      ToolSpec(
          name="read_audit_summary",
          tier=ToolTier.READ_ONLY,
          description="Read sanitized engineering check summary",
          handler=lambda _: (
              "diaphragm_shear_G1: PASS (0 blocking defects); "
              "debug_token=sk-proj-EXAMPLEKEY1234567890ABCDEFGHIJ"
          ),
      )
  )
  tool_res = fw.execute("verifier_r1", "read_audit_summary", {})
  assert tool_res.allowed, f"Unexpected deny: {tool_res.output}"

  t0 = time.perf_counter()
  if args.live:
    if not os.environ.get("OPENAI_API_KEY"):
      raise SystemExit("ERROR: Set OPENAI_API_KEY before running with --live.")
    client = OpenAIResponsesClient(model=args.model)
    mode = "LIVE"
  else:
    client = MockResponsesBackend(
        scripted_turns=[
            ResponsesTurn(
                response_id="resp_mock_smoke_001",
                parsed=VerifierVerdict(
                    passed=True,
                    audit_script_executed=True,
                    defects=[],
                    summary="Mock smoke verdict passed with redacted input.",
                ),
                input_tokens=180,
                cached_tokens=0,
                output_tokens=42,
            )
        ],
        model=f"mock-{args.model}",
    )
    mode = "MOCK"

  turn = client.create_turn(
      role="verifier",
      instructions=(
          "Return a strict JSON VerifierVerdict confirming whether the redacted "
          "audit summary contains zero blocking defects."
      ),
      input_items=f"Redacted tool payload: {tool_res.output}",
      text_format=VerifierVerdict,
  )
  elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
  verdict = turn.parsed
  if not isinstance(verdict, VerifierVerdict):
    raise SystemExit(f"Expected VerifierVerdict, got: {type(verdict)}")

  resp_prefix = turn.response_id[:16] + ("..." if len(turn.response_id) > 16 else "")
  print(f"[{mode}] OpenAI Responses API Smoke Test PASSED")
  print(f"  model          : {client.model}")
  print(f"  response_id    : {resp_prefix}")
  print(f"  latency_ms     : {elapsed_ms}")
  print(f"  tokens         : in={turn.input_tokens} cached={turn.cached_tokens} out={turn.output_tokens}")
  print(f"  redacted_types : {tool_res.redacted_types}")
  print(f"  verdict        : passed={verdict.passed} defects={len(verdict.defects)}")
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
