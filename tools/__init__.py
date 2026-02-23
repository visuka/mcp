# tools/__init__.py
"""Central registration for all tool modules."""
from mcp.server.fastmcp import FastMCP

from .file_ops import register_file_tools
from .cmd_ops import register_cmd_tools
from .ollama_ops import register_ollama_tools
from .patch_ops import register_patch_tools
# from .db_ops import register_db_tools  # Uncomment if using database tools


def register_tools(mcp: FastMCP) -> None:
    """Register all tool categories with the MCP server."""
    register_file_tools(mcp)
    register_cmd_tools(mcp)
    register_ollama_tools(mcp)
    register_patch_tools(mcp)
    # register_db_tools(mcp)


__all__ = ["register_tools"]