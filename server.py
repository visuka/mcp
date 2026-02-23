"""
Central MCP Server with SSE transport, RBAC, rate limiting, and audit logging.
"""
import os
import time
import hashlib
import uvicorn
from contextvars import ContextVar

from mcp.server.fastmcp import FastMCP
from mcp.server.sse import SseServerTransport
from starlette.applications import Starlette
from starlette.routing import Mount, Route
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware

# Rate limiting imports
from slowapi import Limiter
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware

# Local imports
from security.auth import (
    get_role_from_header,
    get_default_role,
    VALID_API_KEYS,
    hash_api_key,
)
from security.audit import log_tool_invocation, log_auth_attempt
from tools import register_tools


# =============================================================================
# Rate Limiter Configuration
# =============================================================================

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["100/minute"],
    storage_uri=os.environ.get("RATE_LIMIT_STORAGE", "memory://"),
)


async def custom_rate_limit_handler(
    request: Request, exc: RateLimitExceeded
) -> JSONResponse:
    """Handle rate limit exceeded exceptions with a structured JSON response."""
    return JSONResponse(
        status_code=429,
        content={
            "error": "rate_limit_exceeded",
            "message": "Too many requests. Please slow down.",
            "retry_after": exc.headers.get("Retry-After", "60"),
        },
    )


# =============================================================================
# Context Management
# =============================================================================

_agent_role_ctx: ContextVar[str] = ContextVar(
    "agent_role", default=get_default_role()
)
_request_id_ctx: ContextVar[str] = ContextVar("request_id", default="")


def generate_request_id() -> str:
    """Generate a short unique identifier for request tracing."""
    import uuid
    return uuid.uuid4().hex[:12]


# =============================================================================
# Audit Middleware
# =============================================================================


class AuditMiddleware(BaseHTTPMiddleware):
    """Middleware to log authentication attempts and tool invocations."""

    async def dispatch(self, request: Request, call_next):
        auth_header = request.headers.get("authorization", "")
        api_key = (
            auth_header.replace("Bearer ", "")
            if auth_header.startswith("Bearer ")
            else None
        )
        api_key_hash = hash_api_key(api_key) if api_key else None
        role = get_role_from_header(auth_header) or get_default_role()
        request_id = generate_request_id()

        role_token = _agent_role_ctx.set(role)
        id_token = _request_id_ctx.set(request_id)

        start_time = time.time()
        response = None

        try:
            response = await call_next(request)
            return response
        finally:
            duration_ms = int((time.time() - start_time) * 1000)
            if request.url.path == "/sse":
                log_auth_attempt(
                    api_key_hash=api_key_hash,
                    role=role,
                    success=(
                        response.status_code < 400 if response else False
                    ),
                    source_ip=(
                        request.client.host if request.client else None
                    ),
                )
            _agent_role_ctx.reset(role_token)
            _request_id_ctx.reset(id_token)


# =============================================================================
# MCP Server Initialization
# =============================================================================

mcp = FastMCP("CentralSecureMCP")
register_tools(mcp)


# =============================================================================
# SSE Transport Endpoint
# =============================================================================

sse = SseServerTransport("/messages/")


async def handle_sse(request: Request):
    """Handle SSE connections with authentication and context injection."""
    auth_header = request.headers.get("authorization", "")
    role = get_role_from_header(auth_header) or get_default_role()

    token = _agent_role_ctx.set(role)
    request_id_token = _request_id_ctx.set(generate_request_id())

    try:
        async with sse.connect_sse(
            request.scope, request.receive, request._send
        ) as streams:
            await mcp._mcp_server.run(
                streams[0],
                streams[1],
                mcp._mcp_server.create_initialization_options(),
            )
    except Exception as e:
        import traceback
        print(f"SSE handler error: {e}")
        traceback.print_exc()
        return JSONResponse(
            status_code=500,
            content={"error": "internal_error", "message": str(e)}
        )
    finally:
        _agent_role_ctx.reset(token)
        _request_id_ctx.reset(request_id_token)


# =============================================================================
# Administrative Endpoints
# =============================================================================


async def get_audit_summary(request: Request) -> JSONResponse:
    """Return audit log summary for administrative monitoring."""
    auth_header = request.headers.get("authorization", "")
    role = get_role_from_header(auth_header)

    if role != "admin":
        return JSONResponse(
            status_code=403, content={"error": "admin_only"}
        )

    from security.audit import get_audit_summary

    hours = int(request.query_params.get("hours", 24))
    summary = get_audit_summary(hours=hours)
    return JSONResponse(content=summary)


async def health_check(request: Request) -> JSONResponse:
    """Simple health check endpoint."""
    return JSONResponse(content={"status": "healthy"})


# =============================================================================
# Starlette Application Assembly
# =============================================================================

# Define middleware using Starlette's Middleware wrapper
middleware_config = [
    Middleware(AuditMiddleware),
    Middleware(SlowAPIMiddleware),
]

app = Starlette(
    debug=os.environ.get("DEBUG", "false").lower() == "true",
    middleware=middleware_config,
    routes=[
        Route("/health", endpoint=health_check, methods=["GET"]),
        Route("/sse", endpoint=handle_sse, methods=["GET"]),
        Mount("/messages/", app=sse.handle_post_message),
        Route("/admin/audit", endpoint=get_audit_summary, methods=["GET"]),
    ],
)

# Register exception handler for rate limiting
app.add_exception_handler(RateLimitExceeded, custom_rate_limit_handler)

# Attach limiter to app state for SlowAPIMiddleware access
app.state.limiter = limiter


# =============================================================================
# Entry Point
# =============================================================================

if __name__ == "__main__":
    host = os.environ.get("MCP_SERVER_HOST", "0.0.0.0")
    port = int(os.environ.get("MCP_SERVER_PORT", 8000))

    print(f"Starting Secure MCP Server on {host}:{port}")
    print(f"Repo sandbox: {os.environ.get('REPO_ROOT', 'project root')}")
    print(f"Audit log: {os.environ.get('AUDIT_LOG_PATH', 'logs/audit.log')}")

    uvicorn.run(app, host=host, port=port)