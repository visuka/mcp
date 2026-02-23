# tools/patch_ops.py
"""Unified diff patch application with git fallback and validation."""
from __future__ import annotations
import dataclasses
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Tuple

from mcp.server.fastmcp import FastMCP, Context

from ._helpers import (
    _safe_path, _read_bytes_limited, _write_bytes_limited,
    _text_safe_decode, ToolError, PermissionDeniedError, REPO_ROOT
)
from ._validators import validate_input, PatchInput
from security.rbac import check_permission, TOOL_PERMISSION_MAP
from security.auth import get_default_role


def _enforce_rbac(ctx: Context, tool_name: str) -> str:
    meta = getattr(ctx, "request_context", None)
    role = meta.meta.get("agent_role") if meta and hasattr(meta, "meta") else None
    role = role or get_default_role()
    if not check_permission(role, tool_name):
        required = TOOL_PERMISSION_MAP.get(tool_name, "unknown")
        raise PermissionDeniedError(
            f"Role '{role}' lacks permission for tool '{tool_name}'. Required: {required}"
        )
    return role


@dataclasses.dataclass
class _Hunk:
    orig_start: int
    orig_count: int
    new_start: int
    new_count: int
    lines: List[Tuple[str, str]]


def _parse_unified_diff(diff: str) -> List[_Hunk]:
    lines = diff.splitlines(keepends=True)
    hunks: List[_Hunk] = []
    i = 0
    hunk_header = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
    while i < len(lines):
        m = hunk_header.match(lines[i])
        if not m:
            i += 1
            continue
        orig_start = int(m.group(1))
        orig_count = int(m.group(2) or "1")
        new_start = int(m.group(3))
        new_count = int(m.group(4) or "1")
        i += 1
        hunk_lines: List[Tuple[str, str]] = []
        while i < len(lines) and not lines[i].startswith("@@ "):
            if lines[i].startswith(("---", "+++", "\\ No newline")) or not lines[i].strip():
                i += 1
                continue
            op = lines[i][0]
            if op not in {" ", "-", "+"}:
                break
            hunk_lines.append((op, lines[i][1:]))
            i += 1
        hunks.append(_Hunk(orig_start, orig_count, new_start, new_count, hunk_lines))
    return hunks


def _apply_patch_git(target: Path, diff: str) -> Dict[str, Any]:
    cmd = ["git", "apply", "--whitespace=nowarn", "--unsafe-paths", "-"]
    proc = subprocess.run(
        cmd, cwd=str(REPO_ROOT), input=diff, text=True,
        capture_output=True, timeout=30,
    )
    if proc.returncode != 0:
        raise ToolError(f"git apply failed: {proc.stderr.strip() or proc.stdout.strip()}")
    return {"ok": True, "path": target.relative_to(REPO_ROOT).as_posix(), "applied_with": "git"}


def _apply_patch_internal(target: Path, diff: str) -> Dict[str, Any]:
    original = _text_safe_decode(_read_bytes_limited(target))
    orig_lines = original.splitlines(keepends=True)
    hunks = _parse_unified_diff(diff)
    if not hunks:
        raise ToolError("No hunks found in diff.")
    new_lines: List[str] = []
    orig_idx = 0
    for h in hunks:
        start0 = max(0, h.orig_start - 1)
        if start0 < orig_idx:
            raise ToolError("Overlapping/invalid hunks.")
        new_lines.extend(orig_lines[orig_idx:start0])
        orig_idx = start0
        for op, line in h.lines:
            if op == " ":
                if orig_idx >= len(orig_lines) or orig_lines[orig_idx] != line:
                    raise ToolError("Patch context does not match target file.")
                new_lines.append(line)
                orig_idx += 1
            elif op == "-":
                if orig_idx >= len(orig_lines) or orig_lines[orig_idx] != line:
                    raise ToolError("Patch removal does not match target file.")
                orig_idx += 1
            elif op == "+":
                new_lines.append(line)
            else:
                raise ToolError(f"Unknown hunk op: {op}")
    new_lines.extend(orig_lines[orig_idx:])
    updated = "".join(new_lines)
    _write_bytes_limited(target, updated.encode("utf-8"))
    return {"ok": True, "path": target.relative_to(REPO_ROOT).as_posix(), "applied_with": "internal"}


def apply_patch(ctx: Context, path: str, unified_diff: str) -> Dict[str, Any]:
    _enforce_rbac(ctx, "apply_patch")
    validated = validate_input(PatchInput, path=path, unified_diff=unified_diff)
    target = _safe_path(validated["path"])
    if shutil.which("git"):
        try:
            return _apply_patch_git(target, validated["unified_diff"])
        except Exception:
            pass
    return _apply_patch_internal(target, validated["unified_diff"])


def register_patch_tools(mcp: FastMCP) -> None:
    mcp.tool()(apply_patch)