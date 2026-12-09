# Copyright 2026 Dukjoon Jung
# Licensed under the Apache License, Version 2.0

"""Fail-closed G=1 Multi-Role Verification Harness built on OpenAI Responses API."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import json
from pathlib import Path
import time
from typing import Any

from pydantic import BaseModel, Field

from oaish.mcp_guard import MCPPolicyFirewall, ToolSpec
from oaish.openai_client import MockResponsesBackend, OpenAIResponsesClient, ResponsesTurn
from oaish.verifier_guard import (
    AntiCircularityGuard,
    InputContextIndex,
    build_input_index,
)


class DefectSeverity(str, Enum):
  """Prioritized severity tags for independent QA audit findings."""

  CRITICAL_G0 = "CRITICAL_G0"
  SECURITY = "SECURITY"
  FORMAT = "FORMAT"
  CALCULATION_UNIT = "CALCULATION_UNIT"
  OPTIMIZATION = "OPTIMIZATION"


class Defect(BaseModel):
  """Structured defect emitted by the fresh-context Verifier."""

  severity: DefectSeverity
  location: str = Field(..., description="File path, sheet, or tool identifier")
  description: str = Field(..., description="Concrete actionable failure details")
  expected_vs_observed: str = Field(
      default="", description="Independent recomputation vs deliverable value"
  )


class VerifierVerdict(BaseModel):
  """Pydantic Structured Output for fail-closed G=1 verification gating."""

  passed: bool = Field(
      ...,
      description="True ONLY if independent audit executed cleanly with zero blocking defects.",
  )
  audit_script_executed: bool = Field(
      ...,
      description="True only if independent verification checks ran from raw inputs.",
  )
  defects: list[Defect] = Field(default_factory=list)
  summary: str = Field(default="")

  def is_valid_pass(self) -> bool:
    """Enforces fail-closed PASS semantics regardless of LLM optimism."""
    if not self.passed or not self.audit_script_executed:
      return False
    blocking = {
        DefectSeverity.CRITICAL_G0,
        DefectSeverity.SECURITY,
        DefectSeverity.FORMAT,
        DefectSeverity.CALCULATION_UNIT,
    }
    return not any(d.severity in blocking for d in self.defects)


@dataclass(frozen=True)
class HarnessConfig:
  """Ablation toggles reflecting empirical v1 -> v2.1 benchmark findings.

  Key design rule from empirical A/B runs:
  - Keep `max_planner_turns` tightly capped (shared input index makes planning fast).
  - Never choke Worker or Verifier with overly low turn caps on long tasks;
    set `max_worker_turns` / `max_verifier_turns` generously or None for time-bounded runs.
  """

  enable_input_index: bool = True
  enable_planner: bool = True
  enable_verifier: bool = True
  enable_anti_circular_verifier: bool = True
  max_verify_rounds: int = 2
  max_planner_turns: int = 16
  max_worker_turns: int = 120
  max_verifier_turns: int = 60


@dataclass
class RoleTelemetry:
  """Structured JSON telemetry emitted after each role execution."""

  role: str
  status: str
  turns: int
  elapsed_sec: float
  blocked_circular_calls: int = 0
  firewall_denies: int = 0


@dataclass
class HarnessRunResult:
  """Complete auditable output of a multi-role harness run."""

  final_output: str
  passed_g1: bool
  verify_rounds_run: int
  verdicts: list[VerifierVerdict] = field(default_factory=list)
  telemetry: list[RoleTelemetry] = field(default_factory=list)
  token_usage: dict[str, Any] = field(default_factory=dict)
  audit_chain_valid: bool = True
  audit_record_count: int = 0
  blocked_circular_calls: int = 0


def _to_openai_tool_schemas(specs: list[ToolSpec]) -> list[dict[str, Any]]:
  """Converts registered `ToolSpec`s into OpenAI Responses API function tool schemas."""
  return [
      {
          "type": "function",
          "name": s.name,
          "description": f"[{s.tier.value.upper()}] {s.description}",
          "parameters": {"type": "object", "additionalProperties": True},
      }
      for s in specs
  ]


PLANNER_INSTRUCTIONS = (
    "You are a Read-Only Engineering Planner. Read the Pre-Built Raw Input Context "
    "Index first instead of re-parsing files from scratch. Output: "
    "(1) Deliverable Contract, (2) Exhaustive Document-by-Document Hard Constraints (G=1) "
    "with exact filenames & clauses, (3) Optimization Objective (O'), and "
    "(4) Independent Verification Plan."
)

WORKER_INSTRUCTIONS = (
    "You are an Executing Engineer operating under a fail-closed G=1 First protocol. "
    "Place temporary helper scripts in `/tmp/work/` only. Assert every hard constraint "
    "(G=1), equilibrium, and unit check in Python before writing final deliverables. "
    "Verify exhaustive 1:1 traceability between calculated parameters and deliverables."
)

VERIFIER_INSTRUCTIONS = (
    "You are a Fresh-Context Independent QA Auditor (Read-Only). "
    "ANTI-CIRCULARITY RULE: NEVER read, import, or execute Worker helper scripts. "
    "Independently recompute governing checks from raw inputs against final deliverables "
    "only. Return a structured VerifierVerdict with `passed=true` ONLY when your "
    "independent audit executed cleanly with zero blocking defects."
)


class MultiRoleVerificationHarness:
  """Orchestrates Index -> Planner -> Worker -> Fresh Independent Verifier on Responses API."""

  def __init__(
      self,
      *,
      client: OpenAIResponsesClient | MockResponsesBackend,
      firewall: MCPPolicyFirewall,
      workspace_dir: Path | str,
      config: HarnessConfig | None = None,
  ):
    self.client = client
    self.firewall = firewall
    self.workspace_dir = Path(workspace_dir).resolve()
    self.config = config or HarnessConfig()

  def _snapshot_workspace(self) -> set[str]:
    return {
        str(p.resolve())
        for p in self.workspace_dir.rglob("*")
        if p.is_file() and ".oaish_cache" not in p.parts and ".git" not in p.parts
    }

  def _run_role_loop(
      self,
      *,
      role: str,
      instructions: str,
      prompt: str,
      max_turns: int,
      anti_circular: AntiCircularityGuard | None = None,
      text_format: Any | None = None,
  ) -> tuple[ResponsesTurn, RoleTelemetry]:
    t0 = time.monotonic()
    allowed_specs = self.firewall.allowed_tools_for_role(role)
    tool_schemas = _to_openai_tool_schemas(allowed_specs)
    prev_id: str | None = None
    next_input: str | list[dict[str, Any]] = prompt
    turns = 0
    denies = 0
    last_turn = ResponsesTurn(response_id="")

    while turns < max_turns:
      turns += 1
      # Structured output requested on final non-tool pass or every verifier pass
      last_turn = self.client.create_turn(
          role=role,
          instructions=instructions,
          input_items=next_input,
          tools=tool_schemas,
          previous_response_id=prev_id,
          text_format=text_format,
      )
      prev_id = last_turn.response_id or prev_id

      if not last_turn.tool_calls:
        status = "completed"
        break

      tool_outputs: list[dict[str, Any]] = []
      for tc in last_turn.tool_calls:
        if anti_circular is not None:
          violation = anti_circular.check(tc.name, tc.arguments)
          if violation:
            denies += 1
            tool_outputs.append({
                "type": "function_call_output",
                "call_id": tc.call_id,
                "output": violation,
            })
            continue

        exec_res = self.firewall.execute(role, tc.name, tc.arguments)
        if not exec_res.allowed:
          denies += 1
        tool_outputs.append({
            "type": "function_call_output",
            "call_id": tc.call_id,
            "output": exec_res.output,
        })

      next_input = tool_outputs
    else:
      status = "turn_cap_reached"

    telemetry = RoleTelemetry(
        role=role,
        status=status,
        turns=turns,
        elapsed_sec=round(time.monotonic() - t0, 4),
        blocked_circular_calls=(
            anti_circular.blocked_calls if anti_circular is not None else 0
        ),
        firewall_denies=denies,
    )
    return last_turn, telemetry

  def run(self, task_instruction: str) -> HarnessRunResult:
    """Executes the full fail-closed multi-role pipeline and returns auditable results."""
    telemetry: list[RoleTelemetry] = []
    verdicts: list[VerifierVerdict] = []

    # Stage 0: Immutable Raw Input Snapshot & Shared Context Index
    index: InputContextIndex | None = None
    index_brief = ""
    if self.config.enable_input_index:
      index = build_input_index(self.workspace_dir)
      index_brief = index.format_brief()
      initial_files = index.initial_files
    else:
      initial_files = frozenset(self._snapshot_workspace())

    # Stage 1: Read-Only Planner (capped turns)
    plan_text = ""
    if self.config.enable_planner:
      planner_prompt = (
          f"{task_instruction}\n\n{index_brief}" if index_brief else task_instruction
      )
      plan_turn, plan_tel = self._run_role_loop(
          role="planner",
          instructions=PLANNER_INSTRUCTIONS,
          prompt=planner_prompt,
          max_turns=self.config.max_planner_turns,
      )
      plan_text = plan_turn.output_text
      telemetry.append(plan_tel)

    # Stage 2: Worker (Full Firewall-Governed Tools)
    worker_parts = [task_instruction]
    if index_brief:
      worker_parts.append(index_brief)
    if plan_text:
      worker_parts.append(f"## Specification & Hard-Constraint Register\n{plan_text}")
    worker_turn, worker_tel = self._run_role_loop(
        role="worker",
        instructions=WORKER_INSTRUCTIONS,
        prompt="\n\n".join(worker_parts),
        max_turns=self.config.max_worker_turns,
    )
    summary = worker_turn.output_text
    telemetry.append(worker_tel)

    # Stage 3: Fresh-Context Independent Verifier + Bounded Repair Loop
    passed_g1 = not self.config.enable_verifier
    total_blocked_circular = 0
    rounds_run = 0

    if self.config.enable_verifier:
      for r_idx in range(1, self.config.max_verify_rounds + 1):
        rounds_run = r_idx
        guard: AntiCircularityGuard | None = None
        worker_scripts: list[str] = []
        if self.config.enable_anti_circular_verifier:
          guard = AntiCircularityGuard(initial_files=initial_files)
          worker_scripts = guard.refresh_worker_scripts(
              self._snapshot_workspace(), instruction=task_instruction
          )

        verify_parts = [f"## Task\n{task_instruction}"]
        if index_brief:
          verify_parts.append(index_brief)
        if worker_scripts:
          verify_parts.append(
              "## Forbidden Worker Helper Scripts\n"
              + "\n".join(f"- `{s}`" for s in worker_scripts)
          )
        if plan_text:
          verify_parts.append(f"## Specification Register\n{plan_text}")
        verify_parts.append(f"## Engineer Summary (Round {r_idx})\n{summary}")

        # Notice: Fresh context (no previous_response_id from Worker!)
        ver_turn, ver_tel = self._run_role_loop(
            role=f"verifier_r{r_idx}",
            instructions=VERIFIER_INSTRUCTIONS,
            prompt="\n\n".join(verify_parts),
            max_turns=self.config.max_verifier_turns,
            anti_circular=guard,
            text_format=VerifierVerdict,
        )
        telemetry.append(ver_tel)
        total_blocked_circular += ver_tel.blocked_circular_calls

        verdict = self._parse_verdict(ver_turn)
        verdicts.append(verdict)
        if verdict.is_valid_pass():
          passed_g1 = True
          break

        if r_idx < self.config.max_verify_rounds:
          fix_prompt = (
              f"Independent QA Audit (Round {r_idx}) rejected the deliverables:\n"
              f"{verdict.model_dump_json(indent=2)}\n\n"
              "Fix all blocking defects, re-run verification assertions, and provide "
              "an updated executive summary."
          )
          fix_turn, fix_tel = self._run_role_loop(
              role="worker",
              instructions=WORKER_INSTRUCTIONS,
              prompt=fix_prompt,
              max_turns=self.config.max_worker_turns,
          )
          summary = fix_turn.output_text or summary
          telemetry.append(fix_tel)

    chain_ok, _ = self.firewall.audit.verify_chain()
    return HarnessRunResult(
        final_output=summary,
        passed_g1=passed_g1,
        verify_rounds_run=rounds_run,
        verdicts=verdicts,
        telemetry=telemetry,
        token_usage=self.client.usage.to_dict(),
        audit_chain_valid=chain_ok,
        audit_record_count=len(self.firewall.audit.entries),
        blocked_circular_calls=total_blocked_circular,
    )

  @staticmethod
  def _parse_verdict(turn: ResponsesTurn) -> VerifierVerdict:
    if isinstance(turn.parsed, VerifierVerdict):
      return turn.parsed
    try:
      data = json.loads(turn.output_text)
      return VerifierVerdict.model_validate(data)
    except Exception:
      # Fail-closed: malformed verifier output is NEVER treated as PASS!
      return VerifierVerdict(
          passed=False,
          audit_script_executed=False,
          defects=[
              Defect(
                  severity=DefectSeverity.CRITICAL_G0,
                  location="verifier_output",
                  description="Verifier did not return a valid structured VerifierVerdict JSON.",
              )
          ],
          summary=turn.output_text[:300],
      )
