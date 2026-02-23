# mcp_server.py
from __future__ import annotations

from typing import Any, Dict, Optional, Sequence

from mcp.server.fastmcp import FastMCP
# import your implementations
import tools as t

import sys
print("MCP server started (stdio mode). Waiting for client...", file=sys.stderr)


mcp = FastMCP("repo-tools")  # server name shown to clients


# ---------- READ TOOLS ----------
@mcp.tool()
def list_dir(path: str = ".", recursive: bool = False, glob: Optional[str] = None) -> Dict[str, Any]:
    """List files/folders in the repo (optionally recursive with glob)."""
    return t.list_dir(path=path, recursive=recursive, glob=glob)

@mcp.tool()
def read_file(path: str, start_line: Optional[int] = None, end_line: Optional[int] = None) -> Dict[str, Any]:
    """Read a file (full or line range) to inspect code before edits."""
    return t.read_file(path=path, start_line=start_line, end_line=end_line)

@mcp.tool()
def search_text(query: str, path: str = ".", glob: str = "**/*", case_sensitive: bool = False, max_hits: int = 50) -> Dict[str, Any]:
    """Search text across repo to find symbols/strings/usages."""
    return t.search_text(query=query, path=path, glob=glob, case_sensitive=case_sensitive, max_hits=max_hits)


# ---------- WRITE TOOLS (NO DELETE) ----------
@mcp.tool()
def ensure_dir(path: str) -> Dict[str, Any]:
    """Create a directory path if missing."""
    return t.ensure_dir(path)

@mcp.tool()
def create_file(path: str, content: str = "", overwrite: bool = False) -> Dict[str, Any]:
    """Create a new file; fails if exists unless overwrite=True."""
    return t.create_file(path=path, content=content, overwrite=overwrite)

@mcp.tool()
def apply_patch(path: str, unified_diff: str) -> Dict[str, Any]:
    """Apply a unified diff patch to a single file for precise edits."""
    return t.apply_patch(path=path, unified_diff=unified_diff)

@mcp.tool()
def run_cmd(cmd: Sequence[str], cwd: str = ".", timeout: int = 60, env: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Run an allowlisted command (tests/lint/format) and return stdout/stderr."""
    return t.run_cmd(cmd=cmd, cwd=cwd, timeout=timeout, env=env)


# ---------- OLLAMA CONTROL ----------
@mcp.tool()
def ollama_ps() -> Dict[str, Any]:
    """Show currently loaded Ollama models (RAM usage check)."""
    return t.ollama_ps()

@mcp.tool()
def ollama_stop(model: str) -> Dict[str, Any]:
    """Unload a model to free RAM."""
    return t.ollama_stop(model)

@mcp.tool()
def ollama_warm(model: str) -> Dict[str, Any]:
    """Warm-load a model into RAM to reduce first-token latency."""
    return t.ollama_warm(model)


if __name__ == "__main__":
    # Runs with stdio transport (common for local MCP)
    mcp.run(transport="streamable-http", port=9000)
