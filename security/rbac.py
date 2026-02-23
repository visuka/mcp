# security/rbac.py
"""RBAC permission checking logic."""
import fnmatch
import yaml
from pathlib import Path
from typing import Optional, List, Dict, Any

CONFIG_PATH = Path(__file__).parent.parent / "config.yaml"

# Map tool function names to permission scopes
TOOL_PERMISSION_MAP: Dict[str, str] = {
    # File read tools
    "list_dir": "file:read",
    "get_file_info": "file:read",
    "read_file": "file:read",
    "search_text": "file:read",
    # File write tools
    "ensure_dir": "file:write",
    "create_file": "file:write",
    "write_file": "file:write",
    "append_file": "file:write",
    "copy_file": "file:write",
    "move_file": "file:write",
    "apply_patch": "file:write",
    "replace_text": "file:write",
    "replace_regex": "file:write",
    "insert_at_line": "file:write",
    # Command execution
    "run_cmd": "cmd:execute",
    # Ollama tools
    "ollama_list": "ollama:read",
    "ollama_ps": "ollama:read",
    "ollama_stop": "ollama:write",
    "ollama_warm": "ollama:write",
    "ollama_generate": "ollama:generate",
    # Database tools (if enabled)
    "db_query": "db:read",
    "db_execute": "db:write",
    "db_schema": "db:schema",
}


def load_config() -> Dict[str, Any]:
    if not CONFIG_PATH.exists():
        return {"roles": {}, "cmd_allowlist_override": None}
    with open(CONFIG_PATH, "r") as f:
        return yaml.safe_load(f) or {"roles": {}, "cmd_allowlist_override": None}


def get_required_permission(tool_name: str) -> Optional[str]:
    return TOOL_PERMISSION_MAP.get(tool_name)


def check_permission(role: str, tool_name: str) -> bool:
    config = load_config()
    roles = config.get("roles", {})
    if role not in roles:
        return False
    permissions = roles[role].get("permissions", [])
    if "*" in permissions:
        return True
    required = get_required_permission(tool_name)
    if not required:
        return False
    for perm in permissions:
        if fnmatch.fnmatch(required, perm):
            return True
    return False


def is_command_allowed(cmd_args: list, role: str) -> bool:
    config = load_config()
    base_allowed = {"python", "python3", "pip", "pip3", "pytest", "ruff", "black", "git", "ollama"}
    override = config.get("cmd_allowlist_override")
    if override and isinstance(override, str):
        base_allowed = set(x.strip() for x in override.split(",") if x.strip())
    if not cmd_args:
        return False
    from pathlib import Path
    exe = Path(cmd_args[0]).name.lower()
    if exe not in base_allowed:
        return False
    # Role-specific restrictions
    if role == "readonly" and exe == "git" and len(cmd_args) > 1:
        readonly_safe = {"status", "diff", "log", "ls-files", "show"}
        if cmd_args[1] not in readonly_safe:
            return False
    return True


__all__ = ["TOOL_PERMISSION_MAP", "check_permission", "is_command_allowed", "load_config"]