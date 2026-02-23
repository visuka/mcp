# tools/ollama_ops.py
"""Ollama API helpers with complete input validation and RBAC."""
from __future__ import annotations
from typing import Any, Dict, Optional

from mcp.server.fastmcp import FastMCP, Context

from ._helpers import ToolError, PermissionDeniedError, REPO_ROOT
from ._validators import validate_input, OllamaGenerateInput, OllamaModelInput
from security.rbac import check_permission, TOOL_PERMISSION_MAP
from security.auth import get_default_role

# Lazy import requests to avoid hard dependency if unused
_requests = None
try:
    import requests  # type: ignore
    _requests = requests
except Exception:
    pass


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


OLLAMA_HOST = __import__("os").environ.get("OLLAMA_HOST", "http://localhost:11434")


def ollama_list(ctx: Context) -> Dict[str, Any]:
    """List installed Ollama models."""
    _enforce_rbac(ctx, "ollama_list")
    # Import here to avoid circular dependency
    from .cmd_ops import run_cmd
    return run_cmd(ctx, cmd=["ollama", "list"], timeout=30)


def ollama_ps(ctx: Context) -> Dict[str, Any]:
    """List currently running Ollama models."""
    _enforce_rbac(ctx, "ollama_ps")
    from .cmd_ops import run_cmd
    return run_cmd(ctx, cmd=["ollama", "ps"], timeout=30)


def ollama_stop(ctx: Context, model: str) -> Dict[str, Any]:
    """Stop/unload an Ollama model."""
    _enforce_rbac(ctx, "ollama_stop")
    validated = validate_input(OllamaModelInput, model=model)
    from .cmd_ops import run_cmd
    return run_cmd(ctx, cmd=["ollama", "stop", validated["model"]], timeout=30)


def ollama_generate(
    ctx: Context,
    model: str,
    prompt: str,
    options: Optional[Dict[str, Any]] = None,
    timeout: int = 600
) -> Dict[str, Any]:
    """
    Generate text via Ollama HTTP API.
    
    Args:
        model: Ollama model name (e.g., "llama3", "mistral")
        prompt: Text prompt for generation
        options: Optional generation parameters (temperature, top_p, etc.)
        timeout: Request timeout in seconds (default: 600)
    """
    _enforce_rbac(ctx, "ollama_generate")
    
    # Validate all inputs with Pydantic schema
    validated = validate_input(
        OllamaGenerateInput,
        model=model,
        prompt=prompt,
        options=options,
        timeout=timeout
    )
    
    if _requests is None:
        raise ToolError("requests is not installed. Install with: pip install requests")
    
    payload: Dict[str, Any] = {
        "model": validated["model"],
        "prompt": validated["prompt"],
        "stream": False,
    }
    if validated.get("options"):
        payload["options"] = validated["options"]
    
    try:
        r = _requests.post(
            f"{OLLAMA_HOST}/api/generate",
            json=payload,
            timeout=validated["timeout"]
        )
        r.raise_for_status()
        data = r.json()
    except requests.exceptions.RequestException as e:
        raise ToolError(f"Ollama API request failed: {str(e)}")
    except ValueError as e:
        raise ToolError(f"Invalid JSON response from Ollama: {str(e)}")
    
    return {
        "ok": True,
        "model": validated["model"],
        "response": data.get("response", ""),
        "raw": data
    }


def ollama_warm(ctx: Context, model: str) -> Dict[str, Any]:
    """
    Warm-load an Ollama model into RAM with a minimal generation request.
    Useful for reducing cold-start latency.
    """
    _enforce_rbac(ctx, "ollama_warm")
    validated = validate_input(OllamaModelInput, model=model)
    
    return ollama_generate(
        ctx,
        model=validated["model"],
        prompt="ping",
        options={"num_predict": 1},
        timeout=120
    )


def register_ollama_tools(mcp: FastMCP) -> None:
    """Register all Ollama tools with the MCP server."""
    mcp.tool()(ollama_list)
    mcp.tool()(ollama_ps)
    mcp.tool()(ollama_stop)
    mcp.tool()(ollama_generate)
    mcp.tool()(ollama_warm)