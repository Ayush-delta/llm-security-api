import asyncio
import os
import time
import uuid
import hashlib
import hmac
from weakref import WeakKeyDictionary
import redis.asyncio as redis
from fastapi import HTTPException, Request, Depends, Security
from fastapi.security import APIKeyHeader

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
GATEWAY_ENV = os.getenv("GATEWAY_ENV", "development").strip().lower()
RATE_LIMIT_REQUESTS = int(os.getenv("RATE_LIMIT_REQUESTS", "5"))
ADMIN_RATE_LIMIT_REQUESTS = int(os.getenv("ADMIN_RATE_LIMIT_REQUESTS", str(RATE_LIMIT_REQUESTS * 4)))
RATE_LIMIT_WINDOW_SEC = int(os.getenv("RATE_LIMIT_WINDOW_SEC", "60"))

FREE_TOKEN_BUDGET = int(os.getenv("FREE_TOKEN_BUDGET", "20000"))
ADMIN_TOKEN_BUDGET = int(os.getenv("ADMIN_TOKEN_BUDGET", "100000"))
TOKEN_BUDGET_WINDOW_SEC = int(os.getenv("TOKEN_BUDGET_WINDOW_SEC", "86400"))

AUTH_FAIL_LIMIT = int(os.getenv("AUTH_FAIL_LIMIT", "10"))
AUTH_FAIL_WINDOW_SEC = int(os.getenv("AUTH_FAIL_WINDOW_SEC", "60"))

DYNAMIC_KEYS_HASH = "gateway:keys"
REVOKED_KEYS_SET = "gateway:revoked_keys"

TENANT_RATE_LIMITS = {
    "tenant_free_tier": RATE_LIMIT_REQUESTS,
    "tenant_admin": ADMIN_RATE_LIMIT_REQUESTS,
}

TENANT_TOKEN_BUDGETS = {
    "tenant_free_tier": FREE_TOKEN_BUDGET,
    "tenant_admin": ADMIN_TOKEN_BUDGET,
}

# Per-event-loop async Redis clients so multi-loop contexts (e.g. FastAPI TestClient)
# never reuse a connection pool bound to a closed or foreign loop.
_redis_clients_by_loop: WeakKeyDictionary[asyncio.AbstractEventLoop, redis.Redis] = WeakKeyDictionary()


def get_redis_client() -> redis.Redis:
    """Returns an async Redis client bound to the currently running event loop."""
    loop = asyncio.get_running_loop()
    client = _redis_clients_by_loop.get(loop)
    if client is None:
        client = redis.from_url(REDIS_URL, decode_responses=True)
        _redis_clients_by_loop[loop] = client
    return client


# Backward-compatible module reference (prefer get_redis_client() inside async code)
redis_client = redis.from_url(REDIS_URL, decode_responses=True)

_DEFAULT_CLIENT_KEY = "gw_live_testkey123"
_DEFAULT_ADMIN_KEY = "gw_admin_secret999"

# Pre-hash allowed client keys (mirrors token hashing best practices)
RAW_CLIENT_KEY = os.getenv("GATEWAY_CLIENT_KEY", _DEFAULT_CLIENT_KEY)
RAW_ADMIN_KEY = os.getenv("GATEWAY_ADMIN_KEY", _DEFAULT_ADMIN_KEY)
ALLOWED_KEY_HASHES = {
    hashlib.sha256(RAW_CLIENT_KEY.encode()).hexdigest(): "tenant_free_tier",
    hashlib.sha256(RAW_ADMIN_KEY.encode()).hexdigest(): "tenant_admin",
}


def validate_production_config() -> None:
    """Fails startup if production mode is enabled with default dev API keys."""
    if GATEWAY_ENV != "production":
        return
    if not RAW_CLIENT_KEY or RAW_CLIENT_KEY == _DEFAULT_CLIENT_KEY:
        raise RuntimeError("GATEWAY_CLIENT_KEY must be set to a non-default secret in production")
    if not RAW_ADMIN_KEY or RAW_ADMIN_KEY == _DEFAULT_ADMIN_KEY:
        raise RuntimeError("GATEWAY_ADMIN_KEY must be set to a non-default secret in production")


api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)

# Atomic Sliding Window Log Lua Script
SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

-- 1. Remove timestamps older than the sliding window
redis.call('ZREMRANGEBYSCORE', key, 0, now - window_ms)

-- 2. Count remaining requests in the current window
local current_count = redis.call('ZCARD', key)

if current_count >= limit then
    return {0, 0} -- Blocked, 0 remaining
end

-- 3. Record this request's timestamp and refresh key TTL
redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, window_ms)

return {1, limit - current_count - 1} -- Allowed, remaining quota
"""

# Atomic Token Budget Increment Lua Script
TOKEN_BUDGET_INCR_LUA = """
local key = KEYS[1]
local tokens = tonumber(ARGV[1])
local window_sec = tonumber(ARGV[2])

local updated = redis.call('INCRBY', key, tokens)
if redis.call('TTL', key) == -1 then
    redis.call('EXPIRE', key, window_sec)
end
return updated
"""


def _get_client_ip(request: Request) -> str:
    forwarded_for = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    if forwarded_for:
        return forwarded_for
    return request.client.host if request.client else "unknown"


def _hash_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode()).hexdigest()


async def register_api_key(raw_key: str, tenant_id: str) -> str:
    """Dynamically registers a new hashed API key in Redis without restarting."""
    key_hash = _hash_key(raw_key)
    client = get_redis_client()
    await client.hset(DYNAMIC_KEYS_HASH, key_hash, tenant_id)
    await client.srem(REVOKED_KEYS_SET, key_hash)
    return key_hash


async def revoke_api_key(raw_key_or_hash: str) -> str:
    """Revokes an API key (by raw secret or 64-char SHA-256 hex digest) in Redis."""
    candidate = raw_key_or_hash.strip()
    is_sha256 = len(candidate) == 64 and all(c in "0123456789abcdefABCDEF" for c in candidate)
    key_hash = candidate.lower() if is_sha256 else _hash_key(candidate)
    client = get_redis_client()
    await client.sadd(REVOKED_KEYS_SET, key_hash)
    await client.hdel(DYNAMIC_KEYS_HASH, key_hash)
    return key_hash


async def verify_api_key(
    request: Request,
    x_api_key: str | None = Security(api_key_header),
) -> str:
    """Validates X-API-Key header using constant-time comparison, Redis dynamic keys, and IP brute-force limits."""
    if not x_api_key:
        raise HTTPException(status_code=422, detail="Missing X-API-Key header")

    client_ip = _get_client_ip(request)
    auth_fail_key = f"ratelimit:authfail:{client_ip}"
    now_ms = int(time.time() * 1000)
    fail_window_ms = AUTH_FAIL_WINDOW_SEC * 1000

    redis_conn: redis.Redis | None = None
    try:
        redis_conn = get_redis_client()
        await redis_conn.zremrangebyscore(auth_fail_key, 0, now_ms - fail_window_ms)
        recent_failures = await redis_conn.zcard(auth_fail_key)
        if int(recent_failures) >= AUTH_FAIL_LIMIT:
            raise HTTPException(
                status_code=429,
                detail="Too many failed authentication attempts",
                headers={"Retry-After": str(AUTH_FAIL_WINDOW_SEC)},
            )
    except redis.RedisError:
        redis_conn = None

    incoming_hash = _hash_key(x_api_key)

    # Check revocation list first
    if redis_conn is not None:
        try:
            if await redis_conn.sismember(REVOKED_KEYS_SET, incoming_hash):
                raise HTTPException(status_code=401, detail="API key has been revoked")
        except redis.RedisError:
            pass

    for stored_hash, tenant_id in ALLOWED_KEY_HASHES.items():
        if hmac.compare_digest(incoming_hash, stored_hash):
            return tenant_id

    if redis_conn is not None:
        try:
            dynamic_keys = await redis_conn.hgetall(DYNAMIC_KEYS_HASH)
            for stored_hash, tenant_id in dynamic_keys.items():
                if hmac.compare_digest(incoming_hash, stored_hash):
                    return tenant_id
        except redis.RedisError:
            pass

    # Record failed auth attempt per IP
    if redis_conn is not None:
        try:
            member = f"{now_ms}:{uuid.uuid4().hex[:8]}"
            allowed, _ = await redis_conn.eval(
                SLIDING_WINDOW_LUA,
                1,
                auth_fail_key,
                now_ms,
                fail_window_ms,
                AUTH_FAIL_LIMIT,
                member,
            )
            if int(allowed) == 0:
                raise HTTPException(
                    status_code=429,
                    detail="Too many failed authentication attempts",
                    headers={"Retry-After": str(AUTH_FAIL_WINDOW_SEC)},
                )
        except redis.RedisError:
            pass

    raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key")


async def require_admin(tenant_id: str = Depends(verify_api_key)) -> str:
    """Restricts administrative endpoints to tenant_admin."""
    if tenant_id != "tenant_admin":
        raise HTTPException(status_code=403, detail="Admin privileges required")
    return tenant_id


async def require_metrics_access(
    request: Request,
    x_api_key: str | None = Security(api_key_header),
) -> None:
    """Enforces admin authentication on /metrics when METRICS_AUTH_REQUIRED=true or in production."""
    setting = os.getenv("METRICS_AUTH_REQUIRED", "").strip().lower()
    required = setting == "true" if setting else (GATEWAY_ENV == "production")
    if not required:
        return
    tenant_id = await verify_api_key(request, x_api_key)
    if tenant_id != "tenant_admin":
        raise HTTPException(status_code=403, detail="Admin privileges required for /metrics")


async def enforce_rate_limit(
    request: Request,
    tenant_id: str = Depends(verify_api_key)
) -> str:
    """Enforces per-tenant sliding-window request rate limit and token budget via Redis."""
    tenant_limit = TENANT_RATE_LIMITS.get(tenant_id, RATE_LIMIT_REQUESTS)
    tenant_budget = TENANT_TOKEN_BUDGETS.get(tenant_id, FREE_TOKEN_BUDGET)
    redis_key = f"ratelimit:{tenant_id}"
    budget_key = f"tokenbudget:{tenant_id}"
    now_ms = int(time.time() * 1000)
    window_ms = RATE_LIMIT_WINDOW_SEC * 1000
    unique_member = f"{now_ms}:{uuid.uuid4().hex[:8]}"

    try:
        client = get_redis_client()
        allowed, remaining = await client.eval(
            SLIDING_WINDOW_LUA,
            1,
            redis_key,
            now_ms,
            window_ms,
            tenant_limit,
            unique_member
        )
        used_tokens_raw = await client.get(budget_key)
    except redis.RedisError:
        # Fail-closed on security gateways so an outage doesn't expose paid LLM quotas
        raise HTTPException(status_code=503, detail="Rate limiter unavailable")

    used_tokens = int(used_tokens_raw) if used_tokens_raw else 0
    budget_remaining = max(0, tenant_budget - used_tokens)

    # Attach quota info to request.state so middleware can add quota headers
    request.state.rate_limit_remaining = remaining
    request.state.token_budget_remaining = budget_remaining

    if int(allowed) == 0:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded ({tenant_limit} req/{RATE_LIMIT_WINDOW_SEC}s)",
            headers={"Retry-After": str(RATE_LIMIT_WINDOW_SEC)}
        )

    if used_tokens >= tenant_budget:
        raise HTTPException(
            status_code=429,
            detail=f"Token budget exceeded ({tenant_budget} tokens/{TOKEN_BUDGET_WINDOW_SEC}s)",
            headers={"Retry-After": str(TOKEN_BUDGET_WINDOW_SEC)}
        )

    return tenant_id


async def record_token_usage(tenant_id: str, tokens_used: int) -> int:
    """Records token consumption in Redis and returns the tenant's remaining budget."""
    tenant_budget = TENANT_TOKEN_BUDGETS.get(tenant_id, FREE_TOKEN_BUDGET)
    if tokens_used <= 0:
        return tenant_budget

    budget_key = f"tokenbudget:{tenant_id}"
    try:
        client = get_redis_client()
        updated = await client.eval(
            TOKEN_BUDGET_INCR_LUA,
            1,
            budget_key,
            int(tokens_used),
            TOKEN_BUDGET_WINDOW_SEC,
        )
        return max(0, tenant_budget - int(updated))
    except redis.RedisError:
        return 0