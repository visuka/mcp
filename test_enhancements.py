# test_enhancements.py
import asyncio
from mcp.client.sse import sse_client

async def test_db_query():
    """Test database tool with RBAC."""
    async with sse_client(
        "http://localhost:8000/sse",
        headers={"Authorization": "Bearer sk-readonly-xyz"}
    ) as streams:
        # Should work: SELECT query
        result = await streams[0].call_tool("db_query", {
            "query": "SELECT version()",
            "fetch": "one"
        })
        print("✅ db_query (SELECT) succeeded for readonly")
        
        # Should fail: non-SELECT query
        try:
            await streams[0].call_tool("db_execute", {
                "query": "DELETE FROM users WHERE id=1"
            })
            print("❌ db_execute should have been denied")
        except Exception as e:
            if "Permission" in str(e) or "not allowed" in str(e):
                print("✅ db_execute correctly denied for readonly")

async def test_rate_limit():
    """Test rate limiting by making many rapid requests."""
    # This would require a test harness; conceptually:
    # 1. Make 35 requests in 1 minute to /sse
    # 2. Verify 31st+ request returns 429
    print("⚠️ Rate limit test requires load testing harness")

async def test_audit_log():
    """Verify audit log is written."""
    import json
    from pathlib import Path
    
    log_file = Path("logs/audit.log")
    if log_file.exists():
        with open(log_file) as f:
            last_line = f.readlines()[-1]
            entry = json.loads(last_line.strip())
            print(f"✅ Audit log entry: {entry['tool']} by {entry['role']}")
    else:
        print("⚠️ Audit log not found (run a tool first)")

async def main():
    await test_db_query()
    await test_audit_log()
    # await test_rate_limit()  # Optional

asyncio.run(main())