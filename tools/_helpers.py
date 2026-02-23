# tools/_helpers.py
"""Shared helpers for all tool modules — sandboxing, IO limits, binary detection."""
from __future__ import annotations
import os
import time
from pathlib import Path
from typing import Union, Optional, Iterable, Tuple, List, Dict, Any

# Repo root sandbox: env override or default to project root
REPO_ROOT = Path(os.environ.get("REPO_ROOT", Path(__file__).resolve().parent.parent)).resolve()
DEFAULT_MAX_BYTES = 2 * 1024 * 1024  # 2MB


class ToolError(RuntimeError):
    """Base exception for tool operations."""
    pass


class PermissionDeniedError(ToolError):
    """Raised when RBAC check fails."""
    pass


def _now_ms() -> int:
    return int(time.time() * 1000)


def _is_within_repo(p: Path) -> bool:
    """True if p is inside REPO_ROOT (after resolving symlinks)."""
    try:
        p_resolved = p.resolve()
        root_resolved = REPO_ROOT.resolve()
        return root_resolved in p_resolved.parents or p_resolved == root_resolved
    except Exception:
        return False


def _safe_path(path: Union[str, Path]) -> Path:
    """Convert to absolute Path under REPO_ROOT, preventing path traversal."""
    p = Path(path)
    if not p.is_absolute():
        p = (REPO_ROOT / p).resolve()
    else:
        p = p.resolve()
    if not _is_within_repo(p):
        raise ToolError(f"Path is outside repo sandbox: {p}")
    return p


def _read_bytes_limited(p: Path, max_bytes: int = DEFAULT_MAX_BYTES) -> bytes:
    if not p.exists():
        raise ToolError(f"File not found: {p}")
    if p.is_dir():
        raise ToolError(f"Expected file but got directory: {p}")
    size = p.stat().st_size
    if size > max_bytes:
        raise ToolError(f"File too large to read ({size} bytes). Limit: {max_bytes} bytes.")
    return p.read_bytes()


def _write_bytes_limited(p: Path, data: bytes, max_bytes: int = DEFAULT_MAX_BYTES) -> None:
    if len(data) > max_bytes:
        raise ToolError(f"Write payload too large ({len(data)} bytes). Limit: {max_bytes} bytes.")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)


def _text_safe_decode(b: bytes) -> str:
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return b.decode("utf-8", errors="replace")


def _normalize_glob(glob_pat: Optional[str]) -> str:
    return glob_pat or "**/*"


def _iter_files(root: Path, glob_pat: str) -> Iterable[Path]:
    yield from root.glob(glob_pat)


def _is_probably_binary(b: bytes) -> bool:
    return b"\x00" in b


def _replace_n(text: str, find: str, replace: str, n: int) -> Tuple[str, int]:
    """Replace up to n occurrences of find with replace in text."""
    if n <= 0:
        return text, 0
    out = []
    start = 0
    replaced = 0
    while replaced < n:
        idx = text.find(find, start)
        if idx == -1:
            break
        out.append(text[start:idx])
        out.append(replace)
        start = idx + len(find)
        replaced += 1
    out.append(text[start:])
    return "".join(out), replaced


__all__ = [
    "REPO_ROOT",
    "DEFAULT_MAX_BYTES",
    "ToolError",
    "PermissionDeniedError",
    "_now_ms",
    "_is_within_repo",
    "_safe_path",
    "_read_bytes_limited",
    "_write_bytes_limited",
    "_text_safe_decode",
    "_normalize_glob",
    "_iter_files",
    "_is_probably_binary",
    "_replace_n",
]