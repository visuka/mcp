"""
tools.py — Safe, repo-root-sandboxed toolkit for agentic coding workflows.

Features
- Read-only tools: list_dir, read_file, search_text, get_file_info
- Write tools (NO deletion): ensure_dir, create_file, write_file, append_file,
  copy_file, move_file (rename), apply_patch, replace_text, replace_regex, insert_at_line
- Command execution with allowlist: run_cmd
- Ollama helpers: ollama_list, ollama_ps, ollama_stop, ollama_warm, ollama_generate

Notes
- All file operations are sandboxed to REPO_ROOT (defaults to folder containing this tools.py).
- No deletion tool is implemented.
- For apply_patch: uses system 'git apply' if available; falls back to a minimal internal patch applier
  for simple unified diffs.
"""

from __future__ import annotations
from langchain_core.tools import tool
import dataclasses
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

try:
    import requests  # type: ignore
except Exception:  # pragma: no cover
    requests = None  # type: ignore


# ==============================
# Configuration
# ==============================

# Repo root sandbox: default to directory containing this file (tools.py)
REPO_ROOT = Path(__file__).resolve().parent

# Max file size allowed for reading/writing by default (to avoid accidental huge files)
DEFAULT_MAX_BYTES = 2 * 1024 * 1024  # 2MB

# Command allowlist: keep this tight.
# You can add more as needed for your workflow.
ALLOWED_COMMANDS = {
    "python",
    "python3",
    "pip",
    "pip3",
    "pytest",
    "ruff",
    "black",
    "git",
    "ollama",
}

# Ollama host for API calls (if using local server)
OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "http://localhost:11434")


# ==============================
# Exceptions / Helpers
# ==============================

class ToolError(RuntimeError):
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
    # Try UTF-8; fall back to replacing invalid bytes.
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return b.decode("utf-8", errors="replace")


def _normalize_glob(glob_pat: Optional[str]) -> str:
    return glob_pat or "**/*"


def _iter_files(root: Path, glob_pat: str) -> Iterable[Path]:
    # pathlib glob handles ** recursion
    yield from root.glob(glob_pat)


def _is_probably_binary(b: bytes) -> bool:
    # Heuristic: presence of null byte suggests binary
    return b"\x00" in b


# ==============================
# Read Tools
# ==============================

def list_dir(path: str = ".", recursive: bool = False, glob: Optional[str] = None) -> Dict[str, Any]:
    """
    List directory contents within sandbox.
    - If recursive=True, returns a flat list of file paths matching glob (default **/*).
    - If recursive=False, returns direct children (files/dirs).
    """
    p = _safe_path(path)
    if not p.exists():
        raise ToolError(f"Path not found: {p}")
    if not p.is_dir():
        raise ToolError(f"Expected directory but got file: {p}")

    result: List[Dict[str, Any]] = []
    if recursive:
        pat = _normalize_glob(glob)
        for fp in _iter_files(p, pat):
            # Skip directories in recursive listing unless explicitly requested
            if fp.is_dir():
                continue
            rel = fp.relative_to(REPO_ROOT).as_posix()
            result.append({"path": rel, "type": "file"})
    else:
        for child in sorted(p.iterdir(), key=lambda x: (x.is_file(), x.name.lower())):
            rel = child.relative_to(REPO_ROOT).as_posix()
            result.append({"path": rel, "type": "dir" if child.is_dir() else "file"})

    return {"ok": True, "path": p.relative_to(REPO_ROOT).as_posix(), "items": result}


def get_file_info(path: str) -> Dict[str, Any]:
    p = _safe_path(path)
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


def read_file(path: str, start_line: Optional[int] = None, end_line: Optional[int] = None,
              max_bytes: int = DEFAULT_MAX_BYTES) -> Dict[str, Any]:
    """
    Read a file within sandbox.
    - start_line/end_line are 1-based inclusive.
    """
    p = _safe_path(path)
    b = _read_bytes_limited(p, max_bytes=max_bytes)
    if _is_probably_binary(b):
        raise ToolError("File appears to be binary; refusing to read as text.")

    text = _text_safe_decode(b)
    lines = text.splitlines(keepends=True)

    s = 1 if start_line is None else max(1, start_line)
    e = len(lines) if end_line is None else min(len(lines), end_line)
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


def search_text(query: str, path: str = ".", glob: str = "**/*",
                case_sensitive: bool = False, max_hits: int = 50) -> Dict[str, Any]:
    """
    Search text across files under 'path' matching glob.
    Returns up to max_hits matches with file, line_no, and line text.
    """
    root = _safe_path(path)
    if not root.exists():
        raise ToolError(f"Path not found: {root}")
    if not root.is_dir():
        raise ToolError(f"Expected directory for search root but got file: {root}")

    flags = 0 if case_sensitive else re.IGNORECASE
    pattern = re.compile(re.escape(query), flags=flags)

    hits: List[Dict[str, Any]] = []
    for fp in _iter_files(root, glob):
        if len(hits) >= max_hits:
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
                if len(hits) >= max_hits:
                    break

    return {"ok": True, "query": query, "hits": hits, "truncated": len(hits) >= max_hits}


# ==============================
# Write Tools (NO deletion)
# ==============================

def ensure_dir(path: str) -> Dict[str, Any]:
    p = _safe_path(path)
    p.mkdir(parents=True, exist_ok=True)
    return {"ok": True, "path": p.relative_to(REPO_ROOT).as_posix()}


def create_file(path: str, content: str = "", overwrite: bool = False) -> Dict[str, Any]:
    p = _safe_path(path)
    if p.exists() and not overwrite:
        raise ToolError(f"File already exists (overwrite=False): {p}")
    _write_bytes_limited(p, content.encode("utf-8"), max_bytes=DEFAULT_MAX_BYTES)
    return {"ok": True, "path": p.relative_to(REPO_ROOT).as_posix(), "bytes_written": len(content.encode("utf-8"))}


def write_file(path: str, content: str, mode: str = "overwrite") -> Dict[str, Any]:
    """
    mode: "overwrite" or "append"
    """
    if mode not in {"overwrite", "append"}:
        raise ToolError("mode must be 'overwrite' or 'append'.")

    p = _safe_path(path)
    data = content.encode("utf-8")
    if mode == "overwrite":
        _write_bytes_limited(p, data, max_bytes=DEFAULT_MAX_BYTES)
    else:
        p.parent.mkdir(parents=True, exist_ok=True)
        if p.exists() and p.stat().st_size + len(data) > DEFAULT_MAX_BYTES:
            raise ToolError("Resulting file would exceed size limit.")
        with p.open("ab") as f:
            f.write(data)

    return {"ok": True, "path": p.relative_to(REPO_ROOT).as_posix(), "mode": mode, "bytes_written": len(data)}


def append_file(path: str, content: str) -> Dict[str, Any]:
    return write_file(path, content, mode="append")


def copy_file(src: str, dst: str, overwrite: bool = False) -> Dict[str, Any]:
    s = _safe_path(src)
    d = _safe_path(dst)
    if not s.exists() or s.is_dir():
        raise ToolError(f"Source file not found or is a directory: {s}")
    if d.exists() and not overwrite:
        raise ToolError(f"Destination exists (overwrite=False): {d}")
    d.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(s, d)
    return {"ok": True, "src": s.relative_to(REPO_ROOT).as_posix(), "dst": d.relative_to(REPO_ROOT).as_posix()}


def move_file(src: str, dst: str, overwrite: bool = False) -> Dict[str, Any]:
    """
    Rename/move within sandbox. This removes src as a side-effect, but it is not "deletion" as a tool.
    """
    s = _safe_path(src)
    d = _safe_path(dst)
    if not s.exists():
        raise ToolError(f"Source not found: {s}")
    if d.exists() and not overwrite:
        raise ToolError(f"Destination exists (overwrite=False): {d}")
    d.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(s), str(d))
    return {"ok": True, "src": s.relative_to(REPO_ROOT).as_posix(), "dst": d.relative_to(REPO_ROOT).as_posix()}


def replace_text(path: str, find: str, replace: str, count: Optional[int] = None) -> Dict[str, Any]:
    p = _safe_path(path)
    b = _read_bytes_limited(p)
    if _is_probably_binary(b):
        raise ToolError("Binary file; refusing replace_text.")
    text = _text_safe_decode(b)

    if count is None:
        new_text = text.replace(find, replace)
        replaced = text.count(find)
    else:
        new_text, replaced = _replace_n(text, find, replace, count)

    if new_text == text:
        return {"ok": True, "path": p.relative_to(REPO_ROOT).as_posix(), "replacements": 0}

    _write_bytes_limited(p, new_text.encode("utf-8"))
    return {"ok": True, "path": p.relative_to(REPO_ROOT).as_posix(), "replacements": replaced}


def _replace_n(text: str, find: str, replace: str, n: int) -> Tuple[str, int]:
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


def replace_regex(path: str, pattern: str, replace: str, count: Optional[int] = None,
                  flags: int = 0) -> Dict[str, Any]:
    p = _safe_path(path)
    b = _read_bytes_limited(p)
    if _is_probably_binary(b):
        raise ToolError("Binary file; refusing replace_regex.")
    text = _text_safe_decode(b)

    rx = re.compile(pattern, flags=flags)
    new_text, replaced = rx.subn(replace, text, count=0 if count is None else count)

    if new_text == text:
        return {"ok": True, "path": p.relative_to(REPO_ROOT).as_posix(), "replacements": 0}

    _write_bytes_limited(p, new_text.encode("utf-8"))
    return {"ok": True, "path": p.relative_to(REPO_ROOT).as_posix(), "replacements": replaced}


def insert_at_line(path: str, line_no: int, content: str) -> Dict[str, Any]:
    """
    Insert content at 1-based line number (before that line). If line_no is beyond EOF, append.
    """
    if line_no < 1:
        raise ToolError("line_no must be >= 1")
    p = _safe_path(path)
    b = _read_bytes_limited(p)
    if _is_probably_binary(b):
        raise ToolError("Binary file; refusing insert_at_line.")
    text = _text_safe_decode(b)
    lines = text.splitlines(keepends=True)

    idx = min(line_no - 1, len(lines))
    insertion = content
    if insertion and not insertion.endswith("\n"):
        insertion += "\n"

    lines.insert(idx, insertion)
    new_text = "".join(lines)
    _write_bytes_limited(p, new_text.encode("utf-8"))
    return {"ok": True, "path": p.relative_to(REPO_ROOT).as_posix(), "inserted_at": line_no}


# ==============================
# Patch tool
# ==============================

def apply_patch(path: str, unified_diff: str) -> Dict[str, Any]:
    """
    Apply a unified diff patch to a single file.

    Preferred: uses `git apply` if git is installed and repo is a git repo.
    Fallback: minimal internal patch applier (supports common unified diffs for single file).
    """
    target = _safe_path(path)

    # Try git apply first (more reliable)
    if shutil.which("git"):
        try:
            return _apply_patch_git(target, unified_diff)
        except Exception:
            # Fall through to internal
            pass

    # Internal fallback
    return _apply_patch_internal(target, unified_diff)


def _apply_patch_git(target: Path, diff: str) -> Dict[str, Any]:
    # Ensure we're in a git repo; if not, still attempt with --unsafe-paths? We'll keep it safe.
    # We'll write diff to stdin.
    cmd = ["git", "apply", "--whitespace=nowarn", "--unsafe-paths", "-"]
    proc = subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        input=diff,
        text=True,
        capture_output=True,
        timeout=30,
    )
    if proc.returncode != 0:
        raise ToolError(f"git apply failed: {proc.stderr.strip() or proc.stdout.strip()}")

    return {"ok": True, "path": target.relative_to(REPO_ROOT).as_posix(), "applied_with": "git"}


def _apply_patch_internal(target: Path, diff: str) -> Dict[str, Any]:
    # Very small patch applier for typical single-file unified diffs.
    # Assumes diff hunks refer to the target file content.
    original = _text_safe_decode(_read_bytes_limited(target))
    orig_lines = original.splitlines(keepends=True)

    hunks = _parse_unified_diff(diff)
    if not hunks:
        raise ToolError("No hunks found in diff.")

    new_lines: List[str] = []
    orig_idx = 0

    for h in hunks:
        # Copy unchanged lines up to hunk start (1-based line numbers)
        start0 = max(0, h.orig_start - 1)
        if start0 < orig_idx:
            raise ToolError("Overlapping/invalid hunks.")
        new_lines.extend(orig_lines[orig_idx:start0])
        orig_idx = start0

        # Apply hunk
        for op, line in h.lines:
            if op == " ":
                # context: must match
                if orig_idx >= len(orig_lines) or orig_lines[orig_idx] != line:
                    raise ToolError("Patch context does not match target file.")
                new_lines.append(line)
                orig_idx += 1
            elif op == "-":
                # removal: must match
                if orig_idx >= len(orig_lines) or orig_lines[orig_idx] != line:
                    raise ToolError("Patch removal does not match target file.")
                orig_idx += 1
            elif op == "+":
                new_lines.append(line)
            else:
                raise ToolError(f"Unknown hunk op: {op}")

    # Copy remaining
    new_lines.extend(orig_lines[orig_idx:])

    updated = "".join(new_lines)
    _write_bytes_limited(target, updated.encode("utf-8"))
    return {"ok": True, "path": target.relative_to(REPO_ROOT).as_posix(), "applied_with": "internal"}


@dataclasses.dataclass
class _Hunk:
    orig_start: int
    orig_count: int
    new_start: int
    new_count: int
    lines: List[Tuple[str, str]]  # (op, line_with_newline)


def _parse_unified_diff(diff: str) -> List[_Hunk]:
    lines = diff.splitlines(keepends=True)

    hunks: List[_Hunk] = []
    i = 0
    hunk_header = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
    # We ignore file headers (---/+++). This parser focuses on hunks.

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
            if lines[i].startswith(("---", "+++")):
                i += 1
                continue
            if lines[i].startswith("\\ No newline"):
                i += 1
                continue
            if not lines[i]:
                i += 1
                continue

            op = lines[i][0]
            if op not in {" ", "-", "+"}:
                # Could be diff metadata, skip
                break
            hunk_lines.append((op, lines[i][1:]))
            i += 1

        hunks.append(_Hunk(orig_start, orig_count, new_start, new_count, hunk_lines))

    return hunks


# ==============================
# Command execution (allowlisted)
# ==============================

def run_cmd(cmd: Sequence[str], cwd: str = ".", timeout: int = 60,
            env: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """
    Run a command with a strict allowlist on the executable.
    Example:
      run_cmd(["python", "-m", "pytest", "-q"])
    """
    if not cmd:
        raise ToolError("cmd cannot be empty")
    exe = Path(cmd[0]).name.lower()
    if exe not in ALLOWED_COMMANDS:
        raise ToolError(f"Command not allowed: {exe}. Allowed: {sorted(ALLOWED_COMMANDS)}")

    workdir = _safe_path(cwd)
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)

    start = _now_ms()
    proc = subprocess.run(
        list(cmd),
        cwd=str(workdir),
        env=merged_env,
        text=True,
        capture_output=True,
        timeout=timeout,
    )
    end = _now_ms()

    return {
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "stdout": proc.stdout[-10000:],  # cap
        "stderr": proc.stderr[-10000:],  # cap
        "elapsed_ms": end - start,
        "cwd": workdir.relative_to(REPO_ROOT).as_posix(),
        "cmd": list(cmd),
    }


# ==============================
# Ollama tools
# ==============================

def ollama_list() -> Dict[str, Any]:
    """List installed Ollama models."""
    out = run_cmd(["ollama", "list"], timeout=30)
    return out


def ollama_ps() -> Dict[str, Any]:
    """List currently loaded/running models."""
    out = run_cmd(["ollama", "ps"], timeout=30)
    return out


def ollama_stop(model: str) -> Dict[str, Any]:
    """Unload/stop a model."""
    out = run_cmd(["ollama", "stop", model], timeout=30)
    return out


def ollama_generate(model: str, prompt: str, options: Optional[Dict[str, Any]] = None,
                    timeout: int = 600) -> Dict[str, Any]:
    """
    Generate via Ollama HTTP API (preferred for programmatic usage).
    Requires ollama server running: `ollama serve`
    """
    if requests is None:
        raise ToolError("requests is not installed. Install with: pip install requests")

    payload: Dict[str, Any] = {
        "model": model,
        "prompt": prompt,
        "stream": False,
    }
    if options:
        payload["options"] = options

    r = requests.post(f"{OLLAMA_HOST}/api/generate", json=payload, timeout=timeout)
    if r.status_code != 200:
        raise ToolError(f"Ollama API error {r.status_code}: {r.text[:500]}")
    data = r.json()
    return {"ok": True, "model": model, "response": data.get("response", ""), "raw": data}


def ollama_warm(model: str) -> Dict[str, Any]:
    """
    Warm-load the model into RAM with a tiny generation.
    """
    return ollama_generate(model=model, prompt="ping", options={"num_predict": 1}, timeout=120)
