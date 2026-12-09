# Copyright 2026 Dukjoon Jung
# Licensed under the Apache License, Version 2.0

"""Shared read-only input context indexer & runtime anti-circularity verifier guard.

Codifies two production findings from multi-role physical-engineering benchmarks:
1. Shared Input Context Index: Pre-extracting raw inputs once before multi-role
   execution eliminates 4x cold re-parsing across Planner/Worker/Verifier roles
   (empirically reducing Planner latency by ~78% and total tokens by ~35%).
2. Anti-Circularity Guard: Fresh-context LLM verifiers naturally gravitate toward
   importing or re-running Worker helper scripts (`from solve_full import ...`),
   producing confident false `PASS` verdicts. Blocking access to Worker-created
   scripts at the tool runtime forces independent first-principles verification.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import posixpath
import re
import time
from typing import Any

SKIP_DIRS = frozenset({".git", "__pycache__", "node_modules", ".venv", "venv"})
SCRIPT_EXTENSIONS = frozenset({".py", ".sh", ".bash", ".zsh", ".js", ".ts"})
TEXT_EXTENSIONS = frozenset({
    ".md", ".txt", ".csv", ".tsv", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg",
})


@dataclass(frozen=True)
class IndexedFile:
  """Metadata for a single immutable raw input file."""

  path: str
  rel: str
  size: int
  ext: str
  summary: str
  extract_path: str | None = None


@dataclass
class InputContextIndex:
  """Immutable snapshot of workspace raw inputs captured before Worker executes."""

  workspace_dir: str
  cache_dir: str
  elapsed_sec: float
  files: list[IndexedFile] = field(default_factory=list)
  initial_files: frozenset[str] = field(default_factory=frozenset)

  def format_brief(self, max_chars: int = 8000) -> str:
    lines = [
        "## Pre-Built Raw Input Context Index (Shared Read-Only Cache)",
        f"- Workspace root: `{self.workspace_dir}`",
        f"- Pre-extracted text cache: `{self.cache_dir}`",
        f"- Raw input files ({len(self.files)}):",
    ]
    for f in self.files:
      tag = f" -> `{f.extract_path}`" if f.extract_path else ""
      lines.append(f"  - `{f.rel}` ({f.summary}){tag}")
    text = "\n".join(lines)
    if len(text) > max_chars:
      return text[: max_chars - 120] + "\n... [truncated; inspect index JSON]"
    return text


def _safe_cache_filename(rel_path: str) -> str:
  return re.sub(r"[^A-Za-z0-9._-]+", "__", rel_path)[:150] + ".txt"


def build_input_index(
    workspace_dir: Path | str,
    cache_dir: Path | str | None = None,
    max_file_bytes: int = 10_000_000,
) -> InputContextIndex:
  """Snapshots raw workspace inputs once and extracts text caches read-only."""
  t0 = time.monotonic()
  root = Path(workspace_dir).resolve()
  cache = Path(cache_dir).resolve() if cache_dir else (root / ".oaish_cache")
  cache.mkdir(parents=True, exist_ok=True)

  indexed: list[IndexedFile] = []
  initial_paths: set[str] = set()

  for p in sorted(root.rglob("*")):
    if any(part in SKIP_DIRS or part == ".oaish_cache" for part in p.parts):
      continue
    if not p.is_file():
      continue
    full_str = str(p)
    rel_str = str(p.relative_to(root))
    size = p.stat().st_size
    ext = p.suffix.lower()
    initial_paths.add(full_str)

    extract_path: str | None = None
    summary = f"binary/unparsed ({ext or 'no-ext'}, {size}B)"
    if 0 < size <= max_file_bytes and ext in TEXT_EXTENSIONS:
      text = p.read_text(encoding="utf-8", errors="replace")[:120_000]
      out_file = cache / _safe_cache_filename(rel_str)
      out_file.write_text(text, encoding="utf-8")
      extract_path = str(out_file)
      summary = f"text ({len(text)} chars)"

    indexed.append(
        IndexedFile(
            path=full_str,
            rel=rel_str,
            size=size,
            ext=ext,
            summary=summary,
            extract_path=extract_path,
        )
    )

  index_json = cache / "input_index.json"
  index_json.write_text(
      json.dumps(
          {
              "workspace_dir": str(root),
              "file_count": len(indexed),
              "initial_files": sorted(initial_paths),
          },
          indent=2,
      ),
      encoding="utf-8",
  )

  return InputContextIndex(
      workspace_dir=str(root),
      cache_dir=str(cache),
      elapsed_sec=round(time.monotonic() - t0, 4),
      files=indexed,
      initial_files=frozenset(initial_paths),
  )


class AntiCircularityGuard:
  """Blocks fresh-context Verifiers from reading, importing, or running Worker scripts."""

  def __init__(
      self,
      *,
      initial_files: frozenset[str] | set[str],
      worker_scratch_prefixes: tuple[str, ...] = ("/tmp/work",),
      declared_deliverable_names: set[str] | None = None,
  ):
    self.initial_files = frozenset(initial_files)
    self.worker_scratch_prefixes = worker_scratch_prefixes
    self.declared_deliverable_names = {
        n.lower() for n in (declared_deliverable_names or set())
    }
    self.blocked_calls: int = 0
    self.worker_scripts: list[str] = []

  def refresh_worker_scripts(
      self,
      current_files: set[str],
      instruction: str = "",
  ) -> list[str]:
    """Computes Worker-created scripts that did not exist in the initial snapshot."""
    instr_lower = (instruction or "").lower()
    blocked: list[str] = []
    for path in sorted(current_files - self.initial_files):
      base = posixpath.basename(path)
      _, ext = posixpath.splitext(base)
      if ext.lower() not in SCRIPT_EXTENSIONS:
        continue
      if base.lower() in self.declared_deliverable_names:
        continue
      if base.lower() in instr_lower:
        continue
      blocked.append(path)
    self.worker_scripts = blocked
    return blocked

  def check(self, tool_name: str, args: dict[str, Any]) -> str | None:
    """Returns a rejection reason if `tool_name(args)` attempts circular verification."""
    if tool_name == "read_file":
      target = str(args.get("path") or "")
      for prefix in self.worker_scratch_prefixes:
        if target == prefix or target.startswith(prefix.rstrip("/") + "/"):
          self.blocked_calls += 1
          return (
              f"error: anti-circularity guard blocked read_file on Worker scratch "
              f"path '{target}'. Recompute independently from raw inputs and final deliverables."
          )
      target_base = posixpath.basename(target)
      for sp in self.worker_scripts:
        if target == sp or target_base == posixpath.basename(sp):
          self.blocked_calls += 1
          return (
              f"error: anti-circularity guard blocked read_file on Worker-created "
              f"script '{target_base}'. Audit raw inputs against final deliverables independently."
          )
      return None

    if tool_name not in ("bash", "exec", "run_python"):
      return None

    cmd = str(args.get("command") or args.get("code") or "")
    if not cmd:
      return None

    for prefix in self.worker_scratch_prefixes:
      if prefix in cmd:
        self.blocked_calls += 1
        return (
            f"error: anti-circularity guard blocked access to Worker scratch "
            f"directory '{prefix}'. Write an independent audit script under '/tmp/audit/'."
        )

    for sp in self.worker_scripts:
      base = posixpath.basename(sp)
      stem = posixpath.splitext(base)[0]
      if sp in cmd or re.search(
          rf"(?<![A-Za-z0-9_.-]){re.escape(base)}(?![A-Za-z0-9_.-])", cmd
      ):
        self.blocked_calls += 1
        return (
            f"error: anti-circularity guard blocked command referencing Worker "
            f"script '{base}'. Never execute or inspect Worker solver scripts during verification."
        )
      if base.lower().endswith(".py") and len(stem) >= 3:
        if re.search(
            rf"\b(?:from\s+{re.escape(stem)}\s+import|import\s+{re.escape(stem)})\b",
            cmd,
        ):
          self.blocked_calls += 1
          return (
              f"error: anti-circularity guard blocked importing Worker module '{stem}'. "
              "Independently recompute governing checks from raw inputs under '/tmp/audit/'."
          )

    return None
