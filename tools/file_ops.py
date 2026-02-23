# tools/file_ops.py
"""
File system operations with complete Pydantic validation.
All inputs are validated before any file operations occur.
"""
from __future__ import annotations
import shutil
from pathlib import Path
from typing import Any, Dict, Optional, List

from mcp.server.fastmcp import FastMCP, Context

from ._helpers import (
    _safe_path, _read_bytes_limited, _write_bytes_limited,
    _text_safe_decode, _is_probably_binary, _normalize_glob,
    _iter_files, _replace_n, ToolError, REPO_ROOT, DEFAULT_MAX_BYTES,
    PermissionDeniedError
)
from ._validators import (
    validate_input,
    DirectoryListInput, FileReadInput, FileWriteInput,
    SafePathInput, SafePathPair, SearchTextInput,
    ReplaceTextInput, ReplaceRegexInput, InsertAtLineInput
)
from security.rbac import check_permission, TOOL_PERMISSION_MAP
from security.auth import get_default_role


def _enforce_rbac(ctx: Context, tool_name: str) -> str:
    """Extract agent role and enforce RBAC."""
    meta = getattr(ctx, "request_context", None)
    if meta and hasattr(meta, "meta"):
        role = meta.meta.get("agent_role")
    else:
        role = getattr(ctx, "_agent_role", None)
    
    role = role or get_default_role()
    
    if not check_permission(role, tool_name):
        raise PermissionDeniedError(
            f"Role '{role}' lacks permission for tool '{tool_name}'. "
            f"Required: {TOOL_PERMISSION_MAP.get(tool_name, 'unknown')}"
        )
    return role


# ==============================
# Read Tools
# ==============================

def list_dir(
    ctx: Context,
    path: str = ".",
    recursive: bool = False,
    glob: Optional[str] = None
) -> Dict[str, Any]:
    """List directory contents within sandbox."""
    _enforce_rbac(ctx, "list_dir")
    
    # Validate inputs
    validated = validate_input(
        DirectoryListInput,
        path=path,
        recursive=recursive,
        glob=glob
    )
    
    p = _safe_path(validated["path"])
    if not p.exists():
        raise ToolError(f"Path not found: {p}")
    if not p.is_dir():
        raise ToolError(f"Expected directory but got file: {p}")

    result: List[Dict[str, Any]] = []
    if validated.get("recursive"):
        pat = _normalize_glob(validated.get("glob"))
        for fp in _iter_files(p, pat):
            if fp.is_dir():
                continue
            rel = fp.relative_to(REPO_ROOT).as_posix()
            result.append({"path": rel, "type": "file"})
    else:
        for child in sorted(p.iterdir(), key=lambda x: (x.is_file(), x.name.lower())):
            rel = child.relative_to(REPO_ROOT).as_posix()
            result.append({"path": rel, "type": "dir" if child.is_dir() else "file"})

    return {"ok": True, "path": p.relative_to(REPO_ROOT).as_posix(), "items": result}


def get_file_info(ctx: Context, path: str) -> Dict[str, Any]:
    """Get file/directory metadata."""
    _enforce_rbac(ctx, "get_file_info")
    
    validated = validate_input(SafePathInput, path=path)
    p = _safe_path(validated["path"])
    
    if not p.exists():
        raise ToolError(f"Path not found: {p}")
    
    st = p.stat()
    return {
        "ok": True,
        "path": p.relative_to(REPO_ROOT).as_posix(),
        "is_dir": p.is_dir(),
        "size_bytes": st.st_size,
        "mtime_ms": int(st.st_mtime * 1000),
    }


def read_file(
    ctx: Context,
    path: str,
    start_line: Optional[int] = None,
    end_line: Optional[int] = None,
    max_bytes: int = DEFAULT_MAX_BYTES
) -> Dict[str, Any]:
    """Read file content with optional line range."""
    _enforce_rbac(ctx, "read_file")
    
    validated = validate_input(
        FileReadInput,
        path=path,
        start_line=start_line,
        end_line=end_line,
        max_bytes=max_bytes
    )
    
    p = _safe_path(validated["path"])
    b = _read_bytes_limited(p, max_bytes=validated["max_bytes"])
    
    if _is_probably_binary(b):
        raise ToolError("File appears to be binary; refusing to read as text.")
    
    text = _text_safe_decode(b)
    lines = text.splitlines(keepends=True)
    
    s = 1 if validated.get("start_line") is None else max(1, validated["start_line"])
    e = len(lines) if validated.get("end_line") is None else min(len(lines), validated["end_line"])
    
    if s > e and len(lines) > 0:
        return {"ok": True, "path": p.relative_to(REPO_ROOT).as_posix(), "content": ""}

    chunk = "".join(lines[s - 1:e])
    return {
        "ok": True,
        "path": p.relative_to(REPO_ROOT).as_posix(),
        "start_line": s,
        "end_line": e,
        "total_lines": len(lines),
        "content": chunk,
    }


def search_text(
    ctx: Context,
    query: str,
    path: str = ".",
    glob: str = "**/*",
    case_sensitive: bool = False,
    max_hits: int = 50
) -> Dict[str, Any]:
    """Search text across files."""
    import re
    _enforce_rbac(ctx, "search_text")
    
    validated = validate_input(
        SearchTextInput,
        query=query,
        path=path,
        glob=glob,
        case_sensitive=case_sensitive,
        max_hits=max_hits
    )
    
    root = _safe_path(validated["path"])
    if not root.exists() or not root.is_dir():
        raise ToolError(f"Invalid search root: {root}")
    
    flags = 0 if validated["case_sensitive"] else re.IGNORECASE
    pattern = re.compile(re.escape(validated["query"]), flags=flags)
    
    hits: List[Dict[str, Any]] = []
    for fp in _iter_files(root, validated["glob"]):
        if len(hits) >= validated["max_hits"]:
            break
        if fp.is_dir():
            continue
        try:
            b = _read_bytes_limited(fp, max_bytes=DEFAULT_MAX_BYTES)
        except ToolError:
            continue
        if _is_probably_binary(b):
            continue
        text = _text_safe_decode(b)
        for i, line in enumerate(text.splitlines(), start=1):
            if pattern.search(line):
                hits.append({
                    "path": fp.relative_to(REPO_ROOT).as_posix(),
                    "line": i,
                    "text": line[:400],
                })
                if len(hits) >= validated["max_hits"]:
                    break
    
    return {
        "ok": True,
        "query": validated["query"],
        "hits": hits,
        "truncated": len(hits) >= validated["max_hits"]
    }


# ==============================
# Write Tools
# ==============================

def ensure_dir(ctx: Context, path: str) -> Dict[str, Any]:
    """Create directory (and parents if needed)."""
    _enforce_rbac(ctx, "ensure_dir")
    validated = validate_input(SafePathInput, path=path)
    p = _safe_path(validated["path"])
    p.mkdir(parents=True, exist_ok=True)
    return {"ok": True, "path": p.relative_to(REPO_ROOT).as_posix()}


def create_file(
    ctx: Context,
    path: str,
    content: str = "",
    overwrite: bool = False
) -> Dict[str, Any]:
    """Create new file."""
    _enforce_rbac(ctx, "create_file")
    
    validated = validate_input(
        FileWriteInput,
        path=path,
        content=content,
        overwrite=overwrite
    )
    
    p = _safe_path(validated["path"])
    if p.exists() and not validated["overwrite"]:
        raise ToolError(f"File already exists (overwrite=False): {p}")
    
    _write_bytes_limited(p, validated["content"].encode("utf-8"), max_bytes=DEFAULT_MAX_BYTES)
    return {
        "ok": True,
        "path": p.relative_to(REPO_ROOT).as_posix(),
        "bytes_written": len(validated["content"].encode("utf-8"))
    }


def write_file(
    ctx: Context,
    path: str,
    content: str,
    mode: str = "overwrite"
) -> Dict[str, Any]:
    """Write file (overwrite or append)."""
    _enforce_rbac(ctx, "write_file")
    
    if mode not in {"overwrite", "append"}:
        raise ToolError("mode must be 'overwrite' or 'append'.")
    
    validated = validate_input(
        FileWriteInput,
        path=path,
        content=content,
        mode=mode
    )
    
    p = _safe_path(validated["path"])
    data = validated["content"].encode("utf-8")
    
    if validated["mode"] == "overwrite":
        _write_bytes_limited(p, data, max_bytes=DEFAULT_MAX_BYTES)
    else:
        p.parent.mkdir(parents=True, exist_ok=True)
        if p.exists() and p.stat().st_size + len(data) > DEFAULT_MAX_BYTES:
            raise ToolError("Resulting file would exceed size limit.")
        with p.open("ab") as f:
            f.write(data)
    
    return {
        "ok": True,
        "path": p.relative_to(REPO_ROOT).as_posix(),
        "mode": validated["mode"],
        "bytes_written": len(data)
    }


def append_file(ctx: Context, path: str, content: str) -> Dict[str, Any]:
    """Append content to file."""
    return write_file(ctx, path, content, mode="append")


def copy_file(
    ctx: Context,
    src: str,
    dst: str,
    overwrite: bool = False
) -> Dict[str, Any]:
    """Copy file within sandbox."""
    _enforce_rbac(ctx, "copy_file")
    
    validated = validate_input(SafePathPair, src=src, dst=dst)
    s = _safe_path(validated["src"])
    d = _safe_path(validated["dst"])
    
    if not s.exists() or s.is_dir():
        raise ToolError(f"Source file not found or is a directory: {s}")
    if d.exists() and not overwrite:
        raise ToolError(f"Destination exists (overwrite=False): {d}")
    
    d.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(s, d)
    
    return {
        "ok": True,
        "src": s.relative_to(REPO_ROOT).as_posix(),
        "dst": d.relative_to(REPO_ROOT).as_posix()
    }


def move_file(
    ctx: Context,
    src: str,
    dst: str,
    overwrite: bool = False
) -> Dict[str, Any]:
    """Move/rename file within sandbox."""
    _enforce_rbac(ctx, "move_file")
    
    validated = validate_input(SafePathPair, src=src, dst=dst)
    s = _safe_path(validated["src"])
    d = _safe_path(validated["dst"])
    
    if not s.exists():
        raise ToolError(f"Source not found: {s}")
    if d.exists() and not overwrite:
        raise ToolError(f"Destination exists (overwrite=False): {d}")
    
    d.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(s), str(d))
    
    return {
        "ok": True,
        "src": s.relative_to(REPO_ROOT).as_posix(),
        "dst": d.relative_to(REPO_ROOT).as_posix()
    }


def replace_text(
    ctx: Context,
    path: str,
    find: str,
    replace: str,
    count: Optional[int] = None
) -> Dict[str, Any]:
    """Replace text in file."""
    _enforce_rbac(ctx, "replace_text")
    
    validated = validate_input(
        ReplaceTextInput,
        path=path,
        find=find,
        replace=replace,
        count=count
    )
    
    p = _safe_path(validated["path"])
    b = _read_bytes_limited(p)
    
    if _is_probably_binary(b):
        raise ToolError("Binary file; refusing replace_text.")
    
    text = _text_safe_decode(b)
    
    if validated["count"] is None:
        new_text = text.replace(validated["find"], validated["replace"])
        replaced = text.count(validated["find"])
    else:
        new_text, replaced = _replace_n(text, validated["find"], validated["replace"], validated["count"])
    
    if new_text == text:
        return {"ok": True, "path": p.relative_to(REPO_ROOT).as_posix(), "replacements": 0}
    
    _write_bytes_limited(p, new_text.encode("utf-8"))
    return {
        "ok": True,
        "path": p.relative_to(REPO_ROOT).as_posix(),
        "replacements": replaced
    }


def replace_regex(
    ctx: Context,
    path: str,
    pattern: str,
    replace: str,
    count: Optional[int] = None,
    flags: int = 0
) -> Dict[str, Any]:
    """Replace using regex pattern."""
    import re
    _enforce_rbac(ctx, "replace_regex")
    
    validated = validate_input(
        ReplaceRegexInput,
        path=path,
        pattern=pattern,
        replace=replace,
        count=count,
        flags=flags
    )
    
    p = _safe_path(validated["path"])
    b = _read_bytes_limited(p)
    
    if _is_probably_binary(b):
        raise ToolError("Binary file; refusing replace_regex.")
    
    text = _text_safe_decode(b)
    rx = re.compile(validated["pattern"], flags=validated["flags"])
    new_text, replaced = rx.subn(validated["replace"], text, count=0 if validated["count"] is None else validated["count"])
    
    if new_text == text:
        return {"ok": True, "path": p.relative_to(REPO_ROOT).as_posix(), "replacements": 0}
    
    _write_bytes_limited(p, new_text.encode("utf-8"))
    return {
        "ok": True,
        "path": p.relative_to(REPO_ROOT).as_posix(),
        "replacements": replaced
    }


def insert_at_line(
    ctx: Context,
    path: str,
    line_no: int,
    content: str
) -> Dict[str, Any]:
    """Insert content at specific line."""
    _enforce_rbac(ctx, "insert_at_line")
    
    validated = validate_input(
        InsertAtLineInput,
        path=path,
        line_no=line_no,
        content=content
    )
    
    p = _safe_path(validated["path"])
    b = _read_bytes_limited(p)
    
    if _is_probably_binary(b):
        raise ToolError("Binary file; refusing insert_at_line.")
    
    text = _text_safe_decode(b)
    lines = text.splitlines(keepends=True)
    
    idx = min(validated["line_no"] - 1, len(lines))
    insertion = validated["content"]
    if insertion and not insertion.endswith("\n"):
        insertion += "\n"
    
    lines.insert(idx, insertion)
    _write_bytes_limited(p, "".join(lines).encode("utf-8"))
    
    return {
        "ok": True,
        "path": p.relative_to(REPO_ROOT).as_posix(),
        "inserted_at": validated["line_no"]
    }


# ==============================
# Registration
# ==============================

def register_file_tools(mcp: FastMCP):
    """Register all file operation tools."""
    mcp.tool()(list_dir)
    mcp.tool()(get_file_info)
    mcp.tool()(read_file)
    mcp.tool()(search_text)
    mcp.tool()(ensure_dir)
    mcp.tool()(create_file)
    mcp.tool()(write_file)
    mcp.tool()(append_file)
    mcp.tool()(copy_file)
    mcp.tool()(move_file)
    mcp.tool()(replace_text)
    mcp.tool()(replace_regex)
    mcp.tool()(insert_at_line)