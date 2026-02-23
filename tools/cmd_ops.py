# tools/cmd_ops.py
"""Command execution with Pydantic validation and allowlist enforcement."""
from __future__ import annotations
import os
import subprocess
from pathlib import Path
from typing import Any, Dict, Optional, List

from mcp.server.fastmcp import FastMCP, Context

from ._helpers import (
    _safe_path, _now_ms, ToolError, PermissionDeniedError, REPO_ROOT
)
from ._validators import validate_input, CommandInput
from security.rbac import check_permission, is_command_allowed, TOOL_PERMISSION_MAP
from security.auth import get_default_role


def _enforce_rbac(ctx: Context, tool_name: str) -> str:
    """Extract agent role from context and enforce RBAC check."""
    meta = getattr(ctx, "request_context", None)
    role = meta.meta.get("agent_role") if meta and hasattr(meta, "meta") else None
    role = role or get_default_role()
    
    if not check_permission(role, tool_name):
        required = TOOL_PERMISSION_MAP.get(tool_name, "unknown")
        raise PermissionDeniedError(
            f"Role '{role}' lacks permission for tool '{tool_name}'. "
            f"Required: {required}"
        )
    return role


def run_cmd(
    ctx: Context,
    cmd: List[str],
    cwd: str = ".",
    timeout: int = 60,
    env: Optional[Dict[str, str]] = None
) -> Dict[str, Any]:
    """
    Execute an allowed command with full validation and sandboxing.
    
    Args:
        cmd: Command and arguments as list (e.g., ["git", "status"])
        cwd: Working directory relative to repo root (default: ".")
        timeout: Execution timeout in seconds (default: 60, max: 600)
        env: Optional environment variable overrides (blocked vars filtered)
    
    Returns:
        Dict with execution result: ok, returncode, stdout, stderr, elapsed_ms
    """
    _enforce_rbac(ctx, "run_cmd")
    
    # Validate all inputs with Pydantic schema
    validated = validate_input(
        CommandInput,
        cmd=cmd,
        cwd=cwd,
        timeout=timeout,
        env=env
    )
    
    # Role-aware command validation (double-check beyond allowlist)
    meta = getattr(ctx, "request_context", None)
    role = meta.meta.get("agent_role") if meta and hasattr(meta, "meta") else None
    role = role or get_default_role()
    
    if not is_command_allowed(validated["cmd"], role):
        exe = Path(validated["cmd"][0]).name.lower()
        raise PermissionDeniedError(
            f"Command '{exe}' not allowed for role '{role}'"
        )

    # Resolve working directory within sandbox
    workdir = _safe_path(validated["cwd"])
    
    # Prepare environment (merge with system env, filtered by validator)
    merged_env = os.environ.copy()
    if validated.get("env"):
        merged_env.update(validated["env"])

    start = _now_ms()
    
    try:
        proc = subprocess.run(
            validated["cmd"],
            cwd=str(workdir),
            env=merged_env,
            text=True,
            capture_output=True,
            timeout=validated["timeout"],
            # Security: do not use shell=True; validated cmd is a list
        )
    except subprocess.TimeoutExpired as e:
        return {
            "ok": False,
            "returncode": -1,
            "stdout": e.stdout[-10000:] if e.stdout else "",
            "stderr": f"Command timed out after {validated['timeout']} seconds",
            "elapsed_ms": _now_ms() - start,
            "cwd": workdir.relative_to(REPO_ROOT).as_posix(),
            "cmd": validated["cmd"],
            "error": "timeout"
        }
    except FileNotFoundError as e:
        raise ToolError(f"Command executable not found: {validated['cmd'][0]}")
    except PermissionError as e:
        raise ToolError(f"Permission denied executing command: {validated['cmd'][0]}")
    except Exception as e:
        raise ToolError(f"Command execution failed: {str(e)}")
    
    end = _now_ms()

    return {
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "stdout": proc.stdout[-10000:],  # Cap output to avoid huge responses
        "stderr": proc.stderr[-10000:],
        "elapsed_ms": end - start,
        "cwd": workdir.relative_to(REPO_ROOT).as_posix(),
        "cmd": validated["cmd"],
    }


def register_cmd_tools(mcp: FastMCP) -> None:
    """Register command execution tools with the MCP server."""
    mcp.tool()(run_cmd)