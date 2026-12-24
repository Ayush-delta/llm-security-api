import json
import os
import redis

try:
    from mcp.server.mcpserver import MCPServer
except ImportError:  # Fallback for mcp < 2.0
    from mcp.server.fastmcp import FastMCP as MCPServer

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
ALERTS_REDIS_KEY = "security:alerts"

mcp = MCPServer("SecurityOpsMCP")


def _get_sync_redis() -> redis.Redis:
    return redis.Redis.from_url(
        REDIS_URL,
        decode_responses=True,
        socket_connect_timeout=1.5,
        socket_timeout=1.5,
    )


@mcp.tool()
def get_system_health() -> str:
    """Checks live Redis connectivity and returns gateway service health (Safe for all tiers)."""
    try:
        client = _get_sync_redis()
        client.ping()
        return "Gateway status: HEALTHY | Redis: CONNECTED | Policy Engine: ACTIVE"
    except redis.RedisError as exc:
        return f"Gateway status: DEGRADED | Redis: DISCONNECTED ({exc}) | Policy Engine: ACTIVE"


@mcp.tool()
def query_security_alerts(severity: str = "high") -> str:
    """Queries live SIEM security alerts recorded in Redis (Restricted to admin tenants only)."""
    target = severity.strip().lower()
    try:
        client = _get_sync_redis()
        raw_events = client.lrange(ALERTS_REDIS_KEY, 0, 49)
    except redis.RedisError as exc:
        return f"Alert store unavailable: {exc}"

    matches = []
    for raw in raw_events:
        try:
            event = json.loads(raw)
        except json.JSONDecodeError:
            continue
        event_sev = str(event.get("severity", "low")).lower()
        if target == "all" or event_sev == target:
            flags = ",".join(event.get("flags", [])) or "none"
            matches.append(
                f"[{event.get('timestamp', 'unknown')}] [{event_sev.upper()}] "
                f"tenant={event.get('tenant_id', 'unknown')} status={event.get('status')} flags={flags}"
            )

    if not matches:
        return f"No alerts found for severity '{severity}'"
    return "\n".join(matches[:10])


if __name__ == "__main__":
    mcp.run(transport="stdio")