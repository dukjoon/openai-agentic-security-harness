# Copyright 2026 Dukjoon Jung
# Licensed under the Apache License, Version 2.0

"""OpenAI Responses API client with Structured Outputs, prompt-cache telemetry, and mock mode.

Uses OpenAI's Responses API (`client.responses.create` / `client.responses.parse`)
so multi-role agent pipelines cleanly separate:
- Shared-context stateful turns (Worker) vs fresh-context zero-bias audits (Verifier)
- Pydantic Structured Outputs (`VerifierVerdict`) for fail-closed gating
- Real token & prompt-cache accounting (`input_tokens`, `cached_tokens`, `output_tokens`)
- Deterministic `MockResponsesBackend` for zero-cost offline CI & demos
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from typing import Any, Callable, Sequence, TypeVar

from pydantic import BaseModel

T = TypeVar("T", bound=BaseModel)


@dataclass
class TokenUsage:
  """Accumulated token & prompt-cache telemetry across API calls."""

  input_tokens: int = 0
  cached_tokens: int = 0
  output_tokens: int = 0
  requests: int = 0

  def add(self, inp: int = 0, cached: int = 0, out: int = 0) -> None:
    self.input_tokens += inp
    self.cached_tokens += cached
    self.output_tokens += out
    self.requests += 1

  @property
  def cache_hit_rate(self) -> float:
    return (self.cached_tokens / self.input_tokens) if self.input_tokens > 0 else 0.0

  def to_dict(self) -> dict[str, Any]:
    return {
        "input_tokens": self.input_tokens,
        "cached_tokens": self.cached_tokens,
        "output_tokens": self.output_tokens,
        "requests": self.requests,
        "cache_hit_rate": round(self.cache_hit_rate, 4),
    }


@dataclass
class ToolCallRequest:
  """Normalized function/MCP tool call emitted by the Responses API."""

  call_id: str
  name: str
  arguments: dict[str, Any]


@dataclass
class ResponsesTurn:
  """Normalized turn output returned by either live OpenAI Responses API or Mock backend."""

  response_id: str
  output_text: str = ""
  tool_calls: list[ToolCallRequest] = field(default_factory=list)
  parsed: Any = None
  input_tokens: int = 0
  cached_tokens: int = 0
  output_tokens: int = 0


class OpenAIResponsesClient:
  """Thin, production-ready wrapper over `openai.OpenAI().responses`."""

  def __init__(
      self,
      *,
      model: str | None = None,
      api_key: str | None = None,
      base_url: str | None = None,
      reasoning_effort: str | None = None,
      client: Any | None = None,
  ):
    self.model = model or os.environ.get("OPENAI_MODEL", "gpt-4.1")
    self.reasoning_effort = reasoning_effort
    self.usage = TokenUsage()
    if client is not None:
      self._client = client
    else:
      import openai

      kwargs: dict[str, Any] = {}
      if api_key or os.environ.get("OPENAI_API_KEY"):
        kwargs["api_key"] = api_key or os.environ.get("OPENAI_API_KEY")
      if base_url or os.environ.get("OPENAI_BASE_URL"):
        kwargs["base_url"] = base_url or os.environ.get("OPENAI_BASE_URL")
      self._client = openai.OpenAI(**kwargs)

  def _record_usage(self, response: Any) -> tuple[int, int, int]:
    usage = getattr(response, "usage", None)
    if usage is None:
      return 0, 0, 0
    inp = int(getattr(usage, "input_tokens", 0) or 0)
    out = int(getattr(usage, "output_tokens", 0) or 0)
    details = getattr(usage, "input_tokens_details", None)
    cached = int(getattr(details, "cached_tokens", 0) or 0) if details else 0
    self.usage.add(inp=inp, cached=cached, out=out)
    return inp, cached, out

  def create_turn(
      self,
      *,
      role: str,
      instructions: str,
      input_items: str | list[dict[str, Any]],
      tools: list[dict[str, Any]] | None = None,
      previous_response_id: str | None = None,
      text_format: type[T] | None = None,
  ) -> ResponsesTurn:
    """Calls OpenAI Responses API (`responses.parse` if `text_format`, else `responses.create`)."""
    del role  # Used by mock/telemetry subclasses
    req: dict[str, Any] = {
        "model": self.model,
        "instructions": instructions,
        "input": input_items,
    }
    if tools:
      req["tools"] = tools
    if previous_response_id:
      req["previous_response_id"] = previous_response_id
    if self.reasoning_effort:
      req["reasoning"] = {"effort": self.reasoning_effort}

    if text_format is not None:
      req["text_format"] = text_format
      resp = self._client.responses.parse(**req)
      parsed = getattr(resp, "output_parsed", None)
    else:
      resp = self._client.responses.create(**req)
      parsed = None

    inp, cached, out = self._record_usage(resp)
    tool_calls: list[ToolCallRequest] = []
    for item in getattr(resp, "output", None) or []:
      if getattr(item, "type", None) == "function_call":
        raw_args = getattr(item, "arguments", "{}") or "{}"
        try:
          args_dict = json.loads(raw_args)
          if not isinstance(args_dict, dict):
            args_dict = {}
        except ValueError:
          args_dict = {}
        tool_calls.append(
            ToolCallRequest(
                call_id=str(getattr(item, "call_id", "")),
                name=str(getattr(item, "name", "")),
                arguments=args_dict,
            )
        )

    return ResponsesTurn(
        response_id=str(getattr(resp, "id", "")),
        output_text=str(getattr(resp, "output_text", "") or ""),
        tool_calls=tool_calls,
        parsed=parsed,
        input_tokens=inp,
        cached_tokens=cached,
        output_tokens=out,
    )


class MockResponsesBackend:
  """Deterministic scripted Responses API backend for offline testing & CI demos."""

  def __init__(
      self,
      scripted_turns: Sequence[ResponsesTurn | Callable[[str, Any], ResponsesTurn]],
      model: str = "mock-responses-gpt-4.1",
  ):
    self.model = model
    self._queue = list(scripted_turns)
    self.usage = TokenUsage()
    self.calls_seen: list[dict[str, Any]] = []

  def create_turn(
      self,
      *,
      role: str,
      instructions: str,
      input_items: str | list[dict[str, Any]],
      tools: list[dict[str, Any]] | None = None,
      previous_response_id: str | None = None,
      text_format: type[T] | None = None,
  ) -> ResponsesTurn:
    self.calls_seen.append({
        "role": role,
        "instructions": instructions,
        "input_items": input_items,
        "tool_names": [t.get("name") for t in (tools or [])],
        "previous_response_id": previous_response_id,
        "text_format": text_format.__name__ if text_format else None,
    })
    if not self._queue:
      raise RuntimeError(f"MockResponsesBackend exhausted on role={role}")
    nxt = self._queue.pop(0)
    turn = nxt(role, input_items) if callable(nxt) else nxt
    self.usage.add(
        inp=turn.input_tokens,
        cached=turn.cached_tokens,
        out=turn.output_tokens,
    )
    return turn
