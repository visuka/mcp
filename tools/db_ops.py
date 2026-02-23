# tools/db_ops.py
"""Database operations with connection pooling, RBAC, and query sanitization."""
from __future__ import annotations
import os
import hashlib
import re
from contextlib import contextmanager
from typing import Any, Dict, List, Optional, Union
from urllib.parse import urlparse

from mcp.server.fastmcp import FastMCP, Context

try:
    import psycopg2  # type: ignore
    from psycopg2 import pool  # type: ignore
    from psycopg2.extras import RealDictCursor  # type: ignore
except ImportError:
    psycopg2 = None  # type: ignore

try:
    import sqlalchemy  # type: ignore
    from sqlalchemy import create_engine, text  # type: ignore
    from sqlalchemy.pool import QueuePool  # type: ignore
except ImportError:
    sqlalchemy = None  # type: ignore

from ._helpers import ToolError
from security.rbac import check_permission

# Lazy imports for security
_Requests = None
try:
    import requests  # type: ignore
    _Requests = requests
except Exception:
    pass


# ==============================
# Configuration
# ==============================

# Database connection config (loaded from env)
DB_CONFIG = {
    "postgres": {
        "host": os.environ.get("DB_POSTGRES_HOST", "localhost"),
        "port": int(os.environ.get("DB_POSTGRES_PORT", 5432)),
        "database": os.environ.get("DB_POSTGRES_NAME", "app_db"),
        "user": os.environ.get("DB_POSTGRES_USER", "app_user"),
        "password": os.environ.get("DB_POSTGRES_PASSWORD", ""),
        "pool_min": int(os.environ.get("DB_POOL_MIN", 2)),
        "pool_max": int(os.environ.get("DB_POOL_MAX", 10)),
    }
}

# Allowed SQL operations per role
ALLOWED_SQL_OPS = {
    "admin": {"SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "ALTER"},
    "developer": {"SELECT", "INSERT", "UPDATE", "DELETE"},
    "readonly": {"SELECT"},
    "agent_omega": {"SELECT"},  # Analytics agent
}

# Query safety: block dangerous patterns
DANGEROUS_PATTERNS = [
    r";\s*DROP\s+",
    r";\s*DELETE\s+FROM\s+",
    r";\s*TRUNCATE\s+",
    r"--\s*$",  # SQL comment injection at end
    r"/\*.*\*/",  # Block comments
    r"EXEC\s*\(",
    r"xp_",  # SQL Server extended procs
]


# ==============================
# Connection Pool Manager
# ==============================

class DBPoolManager:
    """Singleton connection pool manager for PostgreSQL."""
    
    _pools: Dict[str, Any] = {}
    
    @classmethod
    def get_pool(cls, db_key: str = "postgres"):
        if psycopg2 is None:
            raise ToolError("psycopg2 not installed. Install with: pip install psycopg2-binary")
        
        if db_key not in cls._pools:
            cfg = DB_CONFIG.get(db_key)
            if not cfg:
                raise ToolError(f"Unknown database config: {db_key}")
            
            cls._pools[db_key] = pool.SimpleConnectionPool(
                minconn=cfg["pool_min"],
                maxconn=cfg["pool_max"],
                host=cfg["host"],
                port=cfg["port"],
                database=cfg["database"],
                user=cfg["user"],
                password=cfg["password"],
                cursor_factory=RealDictCursor,
            )
        return cls._pools[db_key]
    
    @classmethod
    def close_all(cls):
        for pool in cls._pools.values():
            pool.closeall()
        cls._pools.clear()


@contextmanager
def get_db_connection(db_key: str = "postgres"):
    """Context manager for safe connection handling."""
    pool = DBPoolManager.get_pool(db_key)
    conn = None
    try:
        conn = pool.getconn()
        yield conn
    finally:
        if conn:
            pool.putconn(conn)


# ==============================
# Security Helpers
# ==============================

def _sanitize_query(query: str) -> str:
    """Basic query sanitization - NEVER rely solely on this; use parameterized queries."""
    # Remove trailing semicolons and whitespace
    query = query.strip().rstrip(";")
    return query


def _is_query_safe(query: str, allowed_ops: set) -> bool:
    """Check if query uses only allowed SQL operations and avoids dangerous patterns."""
    query_upper = query.upper()
    
    # Extract primary operation
    op_match = re.match(r"^\s*(SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|TRUNCATE)\b", query_upper)
    if not op_match:
        return False  # Unknown operation → deny
    
    primary_op = op_match.group(1)
    if primary_op not in allowed_ops:
        return False
    
    # Check for dangerous patterns
    for pattern in DANGEROUS_PATTERNS:
        if re.search(pattern, query_upper, re.IGNORECASE):
            return False
    
    return True


def _hash_args(args: Dict[str, Any]) -> str:
    """Create a safe hash of tool arguments for auditing (excludes sensitive values)."""
    # Exclude password-like fields
    safe_args = {k: v for k, v in args.items() if "password" not in k.lower() and "token" not in k.lower()}
    # Hash the JSON representation
    import json
    return hashlib.sha256(json.dumps(safe_args, sort_keys=True, default=str).encode()).hexdigest()[:16]


# ==============================
# RBAC Helper (consistent with other modules)
# ==============================

def _enforce_rbac(ctx: Context, tool_name: str) -> str:
    meta = getattr(ctx, "request_context", None)
    role = meta.meta.get("agent_role") if meta and hasattr(meta, "meta") else None
    from security.auth import get_default_role
    role = role or get_default_role()
    if not check_permission(role, tool_name):
        from security.rbac import TOOL_PERMISSION_MAP
        raise PermissionDeniedError(
            f"Role '{role}' lacks permission for tool '{tool_name}'. "
            f"Required: {TOOL_PERMISSION_MAP.get(tool_name, 'unknown')}"
        )
    return role


# ==============================
# Database Tools
# ==============================

def db_query(ctx: Context, query: str, params: Optional[Dict[str, Any]] = None,
             db_key: str = "postgres", fetch: str = "all") -> Dict[str, Any]:
    """
    Execute a read-only SELECT query with parameterized inputs.
    
    Args:
        query: SQL query (must be SELECT for non-admin roles)
        params: Named parameters for query (e.g., {"user_id": 123})
        db_key: Database config key (default: "postgres")
        fetch: "one", "all", or "none" for result handling
    """
    role = _enforce_rbac(ctx, "db:query")
    
    # Validate query safety
    allowed_ops = ALLOWED_SQL_OPS.get(role, set())
    if not _is_query_safe(query, allowed_ops):
        raise PermissionDeniedError(f"Query not allowed for role '{role}': {query[:100]}...")
    
    # Only SELECT allowed for non-admin (enforced at SQL level too)
    if role != "admin" and not query.strip().upper().startswith("SELECT"):
        raise PermissionDeniedError(f"Role '{role}' can only execute SELECT queries")
    
    query = _sanitize_query(query)
    
    try:
        with get_db_connection(db_key) as conn:
            with conn.cursor() as cur:
                cur.execute(query, params or {})
                
                if fetch == "one":
                    result = cur.fetchone()
                elif fetch == "all":
                    result = cur.fetchall()
                else:  # "none"
                    conn.commit()
                    result = None
                
                # Convert dict rows to plain dicts for JSON serialization
                if result:
                    if isinstance(result, (list, tuple)):
                        result = [dict(row) for row in result]
                    else:
                        result = dict(result)
                
                return {
                    "ok": True,
                    "rows_affected": cur.rowcount,
                    "results": result,
                    "query_hash": _hash_args({"query": query, "params": params}),
                }
    except Exception as e:
        raise ToolError(f"Database query failed: {str(e)}")


def db_execute(ctx: Context, query: str, params: Optional[Dict[str, Any]] = None,
               db_key: str = "postgres") -> Dict[str, Any]:
    """
    Execute a write operation (INSERT/UPDATE/DELETE) with parameterized inputs.
    Requires 'db:write' permission (typically admin or developer roles).
    """
    role = _enforce_rbac(ctx, "db:write")
    
    # Validate query safety
    allowed_ops = ALLOWED_SQL_OPS.get(role, set())
    if not _is_query_safe(query, allowed_ops):
        raise PermissionDeniedError(f"Query not allowed for role '{role}': {query[:100]}...")
    
    # Block SELECT on write endpoint (use db_query instead)
    if query.strip().upper().startswith("SELECT"):
        raise ToolError("Use db_query tool for SELECT operations")
    
    query = _sanitize_query(query)
    
    try:
        with get_db_connection(db_key) as conn:
            with conn.cursor() as cur:
                cur.execute(query, params or {})
                conn.commit()
                
                return {
                    "ok": True,
                    "rows_affected": cur.rowcount,
                    "query_hash": _hash_args({"query": query, "params": params}),
                }
    except Exception as e:
        raise ToolError(f"Database execute failed: {str(e)}")


def db_schema(ctx: Context, table: Optional[str] = None, 
              db_key: str = "postgres") -> Dict[str, Any]:
    """
    Fetch database schema information.
    - If table specified: return columns for that table
    - If no table: return list of tables
    """
    _enforce_rbac(ctx, "db:schema")
    
    try:
        with get_db_connection(db_key) as conn:
            with conn.cursor() as cur:
                if table:
                    # Get column info for specific table
                    cur.execute("""
                        SELECT column_name, data_type, is_nullable, column_default
                        FROM information_schema.columns 
                        WHERE table_name = %s 
                        ORDER BY ordinal_position
                    """, (table,))
                    columns = [dict(row) for row in cur.fetchall()]
                    return {"ok": True, "table": table, "columns": columns}
                else:
                    # List all tables
                    cur.execute("""
                        SELECT table_name, table_type 
                        FROM information_schema.tables 
                        WHERE table_schema = 'public'
                        ORDER BY table_name
                    """)
                    tables = [dict(row) for row in cur.fetchall()]
                    return {"ok": True, "tables": tables}
    except Exception as e:
        raise ToolError(f"Schema fetch failed: {str(e)}")


# ==============================
# Registration
# ==============================

def register_db_tools(mcp: FastMCP):
    """Register database tools with MCP server."""
    mcp.tool()(db_query)
    mcp.tool()(db_execute)
    mcp.tool()(db_schema)