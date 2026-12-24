# LLM Security Gateway — Beginner's Guide & Codebase Walkthrough

Welcome! If you are new to AI engineering or backend security, this guide explains **what this project does**, **why companies use it in the real world**, and **every file in `app/` — its purpose, why it exists, and what each of its dependencies does** in plain, simple language.

---

## 1. What Is This Project? (In Plain English)

Imagine you built a helpful AI chatbot for your company. Normally, your app sends a user's message straight to an AI provider (like Groq or OpenAI) and shows the reply back to the user.

**The problem:** Sending user messages directly to an AI model is risky. Users might spam it, run up huge token bills, paste private customer data, or trick the AI into running internal tools they are not allowed to touch.

This project (`llm-security-gateway`) sits **in the middle** between the user and the AI — like an **airport security checkpoint** (or a bouncer at a club):

```text
User / Client App  --->  [ LLM Security Gateway ]  --->  AI Provider (Groq / OpenAI)
                                   |
                                   +---> Internal Tools (MCP Server)
```

Before anything reaches the AI — and before the AI's reply goes back to the user — the gateway checks **who is asking**, **how fast and how many tokens they are using**, **what they are saying**, and **which tools they are allowed to run**.

---

## 2. Why Does the Industry Use an LLM Security Gateway?

In real companies (fintech, healthcare, SaaS, enterprise IT), teams cannot connect users straight to ChatGPT or Groq. Here are the **5 real-world problems** this gateway solves:

1. **Stopping API Abuse, Brute-Force & Runaway AI Bills (Auth + Rate Limits + Token Budgets)**
   - Every caller must pass an `X-API-Key` header (checked against env keys and Redis dynamic/revoked keys).
   - Repeated invalid keys from the same IP hit an auth brute-force limiter (`AUTH_FAIL_LIMIT`, `429`).
   - `tenant_free_tier` gets **5 requests / 60s** and **20,000 tokens / 24h**, while `tenant_admin` gets **20 requests / 60s** and **100,000 tokens / 24h**.
   - **Fail-closed safety:** If Redis goes down, the gateway returns `503` instead of letting unlimited traffic through.

2. **Stopping Hackers from Tricking the AI (Prompt, Delimiter, Encoding & Classifier Defense)**
   - Cleans invisible Unicode characters (`normalize_text`), blocks plaintext and Base64-encoded attack phrases (`400 Bad Request`), optionally checks prompts with a secondary LLM classifier (`ENABLE_LLM_GUARD`), neutralizes `<user_input>` / `<tool_output>` delimiter-escape attempts, and blocks indirect prompt injections inside MCP tool outputs.

3. **Preventing Data, Password & System Leaks (Two-Way PII, Markdown Image & Canary Guards)**
   - Scrubs emails, payment cards, SSNs, phone numbers, 12-digit IDs, JWTs, PEM private keys, and API keys (`sk`, `gsk`, `ghp`, `AKIA`, `xox...`) **before** prompts go to the AI and **before** tool outputs or replies come back to the caller.
   - Strips external markdown image links (`![...](https://...)`) that could exfiltrate data and blocks replies containing system-prompt canary markers (`SYSTEM_PROMPT_CANARY`).

4. **Controlling What Tools the AI Can Run (Persistent MCP + Dual RBAC)**
   - Uses **RBAC (Role-Based Access Control)** in two places: hiding admin tools (`query_security_alerts`) from free-tier users when advertising tools to the AI, and blocking unauthorized execution (`403`) if the AI tries to call them anyway — running over a persistent loop-scoped MCP session with output length caps (`MAX_TOOL_OUTPUT_CHARS`).

5. **Monitoring & Auditing Without Storing Secrets (SIEM Logs + Redis `/metrics`)**
   - Writes structured JSON logs with a one-way `prompt_sha256` fingerprint (never saving raw prompts), records recent alerts in Redis, and exposes multi-worker Prometheus `/metrics` (admin-protected in production).

---

## 3. Step-by-Step: What Happens When a Request Arrives

```mermaid
flowchart TD
    A["1. Client sends POST /v1/chat + X-API-Key"] --> B["2. verify_api_key: Validate key"]
    B -->|Missing / Bad key| B1["Reject: 422 / 401"]
    B -->|Valid tenant| C["3. enforce_rate_limit: Check Redis request rate + token budget"]
    C -->|Redis offline| C1["Reject: 503 Service Unavailable"]
    C -->|Quota exceeded| C2["Reject: 429 Too Many Requests"]
    C -->|Allowed| D["4. Check ALLOWED_MODELS policy"]
    D -->|Not allowed| D1["Reject: 400 Bad Request"]
    D -->|Allowed| E["5. Clean Unicode & block prompt injection"]
    E -->|Attack detected| E1["Reject: 400 Bad Request"]
    E -->|Safe| F["6. Scrub PII/Secrets from prompt"]
    F --> G["7. Load tools allowed for this tenant (RBAC)"]
    G --> H["8. Send safe prompt + allowed tools to upstream AI"]
    H -->|AI requests tool calls| I["9. Re-check RBAC, run MCP tool (up to MAX_TOOL_ROUNDS), scrub & wrap output"]
    I --> H
    H -->|Final text reply| K["10. Scrub PII/Secrets from reply & record token usage"]
    K --> L["11. Return ChatResponse + update /metrics, Redis alerts & SIEM JSON log"]
```

---

## 4. Detailed Explanation of `app/` Code Files & Dependencies

### 1. [app/main.py](file:///Users/ayush_2320/Projects/llm-security-gateway/app/main.py) — *The Traffic Controller*
- **Purpose (simple words):** The main FastAPI web server. It defines `/health`, `/metrics`, `/admin/keys`, `/admin/keys/revoke`, `/v1/chat`, and the OpenAI-SDK compatible `/v1/chat/completions` (including SSE `stream=True`), runs the shared security pipeline, coordinates multi-round MCP tool calls, and logs outcomes.
- **Why it is here:** One central entry point connects authentication, sanitization, provider routing, MCP tools, metrics, and audit logging without duplicating security rules across endpoints.
- **Dependencies it uses:**
  - `contextlib.asynccontextmanager` — runs startup checks (`validate_production_config`) and closes pooled HTTP/MCP sessions cleanly on shutdown.
  - `datetime`, `timezone`, `time` — timestamps Redis security alerts, SSE chunks, and measures request latency (`duration_ms`).
  - `json`, `os`, `uuid`, `typing`, `urllib.parse.urlparse` — parses JSON/env vars, creates unique `request_id`s, adds type hints, and infers default provider names.
  - `httpx` — catches upstream HTTP status/connection errors raised by the provider adapters.
  - `redis.asyncio` — catches Redis errors safely when storing recent security alerts (`security:alerts`).
  - `dotenv` (`load_dotenv`) — loads secret config values from `.env` at startup.
  - `fastapi`, `PlainTextResponse`, `StreamingResponse` — builds HTTP routes, middleware, dependency injection, `/metrics` text output, and SSE streaming.
  - `pydantic` (`BaseModel`, `Field`) — validates `ChatRequest`, `OpenAIChatRequest`, key admin schemas, and `ChatResponse`.
  - **Internal modules:** `app.provider` (universal LLM/SLM routing + HTTP pool), `app.dependencies` (auth, brute-force limits, dynamic keys, rate/token quotas), `app.security` (prompt, tool, and reply guards), `app.audit` (SIEM logger & prompt hash), `app.mcp_gateway` (persistent MCP RBAC), `app.metrics` (Redis-shared `/metrics`).

---

### 2. [app/dependencies.py](file:///Users/ayush_2320/Projects/llm-security-gateway/app/dependencies.py) — *The ID Checker & Quota Bouncer*
- **Purpose (simple words):** Verifies `X-API-Key` (env keys + Redis dynamic/revoked keys), rate-limits repeated failed auth attempts per IP, tracks request rates and token budgets in Redis, and protects `/metrics` and `/admin/keys` endpoints.
- **Why it is here:** Separating auth, brute-force protection, key rotation, and quota checks keeps `main.py` clean and guarantees no unauthorized traffic reaches paid models.
- **Dependencies it uses:**
  - `asyncio`, `weakref.WeakKeyDictionary` — keeps one async Redis connection pool per running event loop so tests and multi-loop contexts never crash.
  - `os`, `time`, `uuid` — reads config/keys from env vars, gets current millisecond timestamps, and creates unique sorted-set members for Redis.
  - `hashlib`, `hmac` — hashes API keys with SHA-256 and compares them in constant time (`compare_digest`) to stop timing attacks.
  - `redis.asyncio` — connects to Redis for sliding-window rate limits, IP auth-failure tracking, token budgets, and live key registration/revocation.
  - `fastapi` (`HTTPException`, `Request`, `Depends`, `Security`, `APIKeyHeader`) — wires `X-API-Key` into FastAPI routes, enables **Authorize** in `/docs`, and guards admin routes.

---

### 3. [app/security.py](file:///Users/ayush_2320/Projects/llm-security-gateway/app/security.py) — *The Content Inspector*
- **Purpose (simple words):** Normalizes Unicode, blocks plaintext & Base64-encoded injections, optionally runs an LLM safety classifier (`ENABLE_LLM_GUARD`), neutralizes `<user_input>` / `<tool_output>` delimiter escapes, truncates & checks MCP tool outputs for indirect injections, and scrubs PII, markdown image beacons, and leaked system directives from replies.
- **Why it is here:** Threats come from user prompts, tool outputs, and model replies alike. Keeping all inbound and outbound inspection rules here ensures consistent defense.
- **Dependencies it uses:**
  - `base64` — decodes Base64 tokens to catch obfuscated injection payloads.
  - `os` — reads optional `ENABLE_LLM_GUARD` / `SYSTEM_PROMPT_CANARY` configuration.
  - `re` — fast compiled regular expressions for injections, delimiter tags, markdown images, and PII/secrets.
  - `unicodedata` — normalizes look-alike characters (`NFKC`) and removes invisible `Cf` characters (like zero-width spaces).
  - `dataclasses.dataclass` — defines the simple `InspectionResult` container (`is_blocked`, `sanitized_prompt`, `flags`).
  - `typing` (`List`, `Optional`, `Sequence`, `Tuple`) — type annotations for clarity and IDE checks.

---

### 4. [app/mcp_gateway.py](file:///Users/ayush_2320/Projects/llm-security-gateway/app/mcp_gateway.py) — *The Tool Gatekeeper*
- **Purpose (simple words):** Maintains a persistent loop-scoped `stdio` MCP session (`_MCPSessionWorker`), filters which tools each tenant can see (`TENANT_TOOL_ALLOWLIST`), validates JSON tool arguments, and enforces RBAC and timeouts before running tools.
- **Why it is here:** Giving an AI access to internal tools is dangerous without strict access control, and reusing a persistent session avoids spawning a new Python subprocess on every tool call.
- **Dependencies it uses:**
  - `asyncio`, `weakref.WeakKeyDictionary` — runs the persistent `stdio` MCP session in one dedicated task per event loop and enforces `MCP_TIMEOUT_SEC`.
  - `json` — parses and validates that tool arguments from the AI are a proper JSON object (`dict`).
  - `os`, `sys` — reads `MCP_TIMEOUT_SEC` and locates the current Python interpreter (`sys.executable`) to launch `app.mcp_server`.
  - `typing` — type annotations for tool schemas and allowlists.
  - `mcp` (`ClientSession`, `StdioServerParameters`, `stdio_client`) — official MCP SDK client communicating with `app.mcp_server` over `stdio`.

---

### 5. [app/mcp_server.py](file:///Users/ayush_2320/Projects/llm-security-gateway/app/mcp_server.py) — *The Internal Toolbox*
- **Purpose (simple words):** A standalone MCP server (`SecurityOpsMCP`) exposing two real-data tools: `get_system_health` (pings Redis live) and `query_security_alerts` (reads recorded security events from Redis).
- **Why it is here:** In real deployments, tools run in an isolated server process separate from the web API. This lets the gateway enforce boundaries and timeouts cleanly.
- **Dependencies it uses:**
  - `json`, `os` — reads `REDIS_URL` and decodes JSON alert entries stored in Redis.
  - `redis` — synchronous Redis client used by the tool subprocess to `ping()` Redis and fetch `security:alerts`.
  - `mcp.server.mcpserver.MCPServer` (with `FastMCP` fallback) — official MCP server framework that registers `@mcp.tool()` functions and serves them over `stdio`.

---

### 6. [app/audit.py](file:///Users/ayush_2320/Projects/llm-security-gateway/app/audit.py) — *The Black-Box Recorder*
- **Purpose (simple words):** Sets up structured JSON logging to `stdout` and creates short SHA-256 fingerprints (`hash_prompt_for_audit`) of prompts.
- **Why it is here:** Security teams need machine-readable logs for SIEM tools (Splunk, Datadog, ELK), while privacy rules require never writing raw user prompts to log files.
- **Dependencies it uses:**
  - `hashlib` — generates a truncated 16-character SHA-256 hash of each prompt for correlation without exposing text.
  - `logging`, `sys` — routes Python log output straight to `stdout` (standard practice for Docker containers).
  - `structlog` — formats every log entry as clean, single-line JSON with UTC ISO timestamps.

---

### 7. [app/metrics.py](file:///Users/ayush_2320/Projects/llm-security-gateway/app/metrics.py) — *The Live Counter Board*
- **Purpose (simple words):** Counts requests, security events, token usage per tenant, and request latency, storing shared increments in Redis (with in-memory fallback) and rendering Prometheus format on `GET /metrics`.
- **Why it is here:** Logs investigate individual incidents, while Redis-shared metrics aggregate across multiple `uvicorn` workers for live Grafana dashboards and alerts.
- **Dependencies it uses:**
  - `collections.defaultdict` — automatically starts each new metric counter at `0`.
  - `threading.Lock` — keeps in-memory fallback updates thread-safe.
  - `typing` (`Any`, `Dict`, `Tuple`) — type annotations for metric keys and lookup maps.

---

### 8. [app/provider.py](file:///Users/ayush_2320/Projects/llm-security-gateway/app/provider.py) — *The Universal Translator*
- **Purpose (simple words):** Lets the gateway talk to **any** supported cloud LLM (`groq`, `openai`, `gemini`, `anthropic`) or local SLM (`ollama`, `custom` vLLM/LM Studio) using one consistent `chat_completion(...)` method with pooled `httpx` connections and exponential-backoff retries.
- **Why it is here:** Different AI providers use different URLs, auth headers, and JSON formats (Anthropic uses `/v1/messages`, `x-api-key`, and `tool_use` blocks). Isolating translation, pooling, and retries here keeps `main.py` simple and makes small SLMs fall back gracefully if they reject `tools`.
- **Dependencies it uses:**
  - `asyncio`, `weakref.WeakKeyDictionary` — manages backoff sleep delays and one pooled `httpx.AsyncClient` per running event loop.
  - `abc` (`ABC`, `abstractmethod`) — defines the `LLMProvider` blueprint that every adapter must follow.
  - `json` — converts tool call arguments between JSON strings (OpenAI format) and dicts (Anthropic `tool_use` format).
  - `os` — reads provider keys, URLs, and retry/timeout settings from environment variables.
  - `typing` — type annotations (`Any`, `Dict`, `List`, `Optional`) for message and tool payloads.
  - `httpx` — pooled async HTTP client sending requests to the chosen cloud or local AI endpoint.

---

## 5. Tests, Containers & Config Files

| File | What It Does |
| :--- | :--- |
| [test/test_security_gateway.py](file:///Users/ayush_2320/Projects/llm-security-gateway/test/test_security_gateway.py) | 42 automated tests covering Unicode/Base64/delimiter/fake-markup bypasses, input/output PII & secret redaction, output XSS/script sanitization, markdown image & canary leak blocking, indirect tool injection, strict MCP arg validation, high-risk tool confirmation, IP brute-force auth limits, dynamic key rotation/revocation, token budgets, model allowlists, MCP RBAC isolation, persistent multi-round tool loops, live Redis alerts, `/metrics` auth & counters, OpenAI `/v1/chat/completions` + SSE streaming, upstream retries, optional LLM guard, and universal provider routing. |
| [pytest.ini](file:///Users/ayush_2320/Projects/llm-security-gateway/pytest.ini) | Configures `pytest` so async test fixtures run cleanly and tests resolve the `app` package. |
| [requirements.txt](file:///Users/ayush_2320/Projects/llm-security-gateway/requirements.txt) | Lists all Python libraries used (`fastapi`, `httpx`, `redis`, `mcp`, `structlog`, `pytest`, `respx`, etc.). |
| [.env.example](file:///Users/ayush_2320/Projects/llm-security-gateway/.env.example) | Template showing all configurable environment variables (keys, Redis URL, rate limits, token budgets, guardrails, retries, timeouts). |
| [Makefile](file:///Users/ayush_2320/Projects/llm-security-gateway/Makefile) | Short commands (`make run`, `make test`, `make up`, `make down`) so you don't have to type long CLI flags. |
| [Dockerfile](file:///Users/ayush_2320/Projects/llm-security-gateway/Dockerfile) | Packages the gateway into a non-root (`gatewayuser`) Linux container (including `pytest.ini`). |
| [.dockerignore](file:///Users/ayush_2320/Projects/llm-security-gateway/.dockerignore) | Excludes `.venv/`, `.git/`, `.env`, caches, and docs from Docker build contexts. |
| [docker-compose.yaml](file:///Users/ayush_2320/Projects/llm-security-gateway/docker-compose.yaml) | Starts `redis` and `gateway` together with healthchecks and persistent Redis storage. |
| [.github/workflows/ci.yml](file:///Users/ayush_2320/Projects/llm-security-gateway/.github/workflows/ci.yml) | Runs syntax checks and all 42 tests automatically in GitHub Actions with a Redis service container. |

---

## 6. Key Terms Glossary (Quick Reference)

- **LLM (Large Language Model):** An AI text model (such as Llama on Groq or GPT on OpenAI) that answers questions and can decide when to call tools.
- **Gateway / Reverse Proxy:** A server sitting in front of another service so security, limits, and logging are enforced in one central place.
- **Prompt Injection:** An attack where user text tries to override the AI's system instructions.
- **PII (Personally Identifiable Information):** Sensitive personal details (emails, cards, SSNs, phone numbers, IDs) that must be protected.
- **Rate Limiting (Sliding Window):** Counting requests in the exact last *N* seconds using Redis timestamps rather than fixed clock minutes.
- **Token Budget:** A cap on total AI tokens (input + output) a tenant can spend over a time window (e.g., 24 hours).
- **Redis:** A fast in-memory database used here for rate limits, token budgets, and recent security alerts.
- **MCP (Model Context Protocol):** A standard way for AI models to discover and call external tools safely.
- **RBAC (Role-Based Access Control):** Restricting what a caller can see or run based on their tier (`tenant_free_tier` vs. `tenant_admin`).
- **SHA-256 Hashing:** One-way fingerprinting used to check API keys and log prompt IDs without storing the original secret or text.
- **SIEM & Prometheus:** SIEM systems (Splunk, Datadog) ingest JSON security logs; Prometheus scrapes `/metrics` counters for dashboards and alerts.
