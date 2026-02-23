# security/audit.py
"""Request auditing: structured JSON logs for compliance."""
import os
import json
import hashlib
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

AUDIT_LOG_PATH = os.environ.get("AUDIT_LOG_PATH", "logs/audit.log")
Path(AUDIT_LOG_PATH).parent.mkdir(parents=True, exist_ok=True)

audit_logger = logging.getLogger("mcp.audit")
audit_logger.setLevel(logging.INFO)
handler = logging.FileHandler(AUDIT_LOG_PATH, mode="a", encoding="utf-8")
handler.setFormatter(logging.Formatter("%(asctime)s | %(message)s", datefmt="%Y-%m-%dT%H:%M:%S%z"))
audit_logger.addHandler(handler)

if os.environ.get("DEBUG_AUDIT", "false").lower() == "true":
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(logging.Formatter("%(message)s"))
    audit_logger.addHandler(console_handler)


def _hash_sensitive(value: Any, max_len: int = 50) -> str:
    if value is None:
        return "null"
    str_val = str(value)
    if len(str_val) > max_len:
        str_val = str_val[:max_len] + "..."
    if any(kw in str_val.lower() for kw in ["password", "secret", "token", "key"]):
        return f"[REDACTED:{hashlib.sha256(str_val.encode()).hexdigest()[:8]}]"
    return str_val


def log_tool_invocation(
    tool_name: str, role: str, args: Dict[str, Any],
    success: bool, error: Optional[str] = None,
    duration_ms: Optional[int] = None, metadata: Optional[Dict[str, Any]] = None,
) -> None:
    safe_args = {k: _hash_sensitive(v) for k, v in args.items()}
    audit_entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tool": tool_name, "role": role, "args": safe_args,
        "success": success, "error": error[:200] if error else None,
        "duration_ms": duration_ms, "metadata": metadata or {},
    }
    audit_logger.info(json.dumps(audit_entry, separators=(",", ":")))


def log_auth_attempt(
    api_key_hash: str, role: Optional[str],
    success: bool, source_ip: Optional[str] = None,
) -> None:
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": "auth_attempt", "api_key_hash": api_key_hash[:16] + "..." if api_key_hash else None,
        "role_granted": role, "success": success, "source_ip": source_ip,
    }
    audit_logger.info(json.dumps(entry, separators=(",", ":")))


def get_audit_summary(hours: int = 24) -> Dict[str, Any]:
    log_file = Path(AUDIT_LOG_PATH)
    if not log_file.exists():
        return {"error": "Audit log not found"}
    try:
        with open(log_file, "r") as f:
            lines = f.readlines()[-1000:]
        total = len(lines)
        by_tool: Dict[str, int] = {}
        by_role: Dict[str, int] = {}
        failures = 0
        for line in lines:
            try:
                entry = json.loads(line.strip())
                if entry.get("event") == "auth_attempt":
                    continue
                tool = entry.get("tool", "unknown")
                role = entry.get("role", "unknown")
                by_tool[tool] = by_tool.get(tool, 0) + 1
                by_role[role] = by_role.get(role, 0) + 1
                if not entry.get("success"):
                    failures += 1
            except json.JSONDecodeError:
                continue
        return {
            "period_hours": hours, "total_invocations": total,
            "by_tool": by_tool, "by_role": by_role,
            "failure_rate": round(failures / total * 100, 2) if total > 0 else 0,
        }
    except Exception as e:
        return {"error": f"Failed to generate summary: {str(e)}"}


__all__ = ["log_tool_invocation", "log_auth_attempt", "get_audit_summary", "audit_logger"]