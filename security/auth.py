# security/auth.py
"""Authentication: API key validation and role extraction."""
import os
import hashlib
from typing import Optional, Dict

def parse_api_keys() -> Dict[str, str]:
    """Parse API keys from environment. Format: API_KEY_<NAME>=<role>:<key_value>"""
    keys = {}
    for key, value in os.environ.items():
        if key.startswith("API_KEY_"):
            if ":" in value:
                role, api_key = value.split(":", 1)
                keys[api_key.strip()] = role.strip()
    return keys

VALID_API_KEYS = parse_api_keys()

def get_role_from_header(auth_header: Optional[str]) -> Optional[str]:
    if not auth_header or not auth_header.startswith("Bearer "):
        return None
    token = auth_header.split(" ", 1)[1].strip()
    return VALID_API_KEYS.get(token)

def get_default_role() -> str:
    return os.environ.get("DEFAULT_AGENT_ROLE", "guest")

def hash_api_key(key: str) -> str:
    """Hash API key for audit logging (never log raw keys)."""
    return hashlib.sha256(key.encode()).hexdigest()[:16]

__all__ = ["VALID_API_KEYS", "get_role_from_header", "get_default_role", "hash_api_key"]