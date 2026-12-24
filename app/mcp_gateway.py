import asyncio
import json
import os
import sys
from typing import Any, Dict, List, Literal, Optional
from weakref import WeakKeyDictionary
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from pydantic import BaseModel, ConfigDict, ValidationError

# Role-Based Access Control (RBAC) policy mapping tenant_id -> allowed MCP tools
TENANT_TOOL_ALLOWLIST: Dict[str, List[str]] = {
    "tenant_free_tier": ["get_system_health"],
    "tenant_admin": ["get_system_health", "query_security_alerts"],
}

MCP_TIMEOUT_SEC = float(os.getenv("MCP_TIMEOUT_SEC", "10.0"))


def _parse_confirmation_tools(raw: str) -> set[str]:
    return {t.strip() for t in raw.split(",") if t.strip()}


CONFIRMATION_REQUIRED_TOOLS = _parse_confirmation_tools(
    os.getenv("MCP_CONFIRMATION_REQUIRED_TOOLS", "")
)


class GetSystemHealthArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")


class QuerySecurityAlertsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    severity: Literal["low", "medium", "high", "all"] = "high"


TOOL_ARG_VALIDATORS: Dict[str, type[BaseModel]] = {
    "get_system_health": GetSystemHealthArgs,
    "query_security_alerts": QuerySecurityAlertsArgs,
}

SERVER_PARAMS = StdioServerParameters(
    command=sys.executable,
    args=["-m", "app.mcp_server"],
)

_cached_openai_tools: Optional[List[Dict[str, Any]]] = None


class _MCPSessionWorker:
    """
    Owns a persistent stdio MCP subprocess and ClientSession inside a single
    dedicated task so AnyIO cancel scopes enter and exit cleanly on the same task.
    """

    def __init__(self) -> None:
        self._queue: asyncio.Queue[Any] = asyncio.Queue()
        self._task: Optional[asyncio.Task[None]] = None

    def ensure_started(self) -> None:
        if self._task is None or self._task.done():
            self._queue = asyncio.Queue()
            self._task = asyncio.create_task(self._run())

    async def _run(self) -> None:
        try:
            async with stdio_client(SERVER_PARAMS) as (read, write):
                async with ClientSession(read, write) as session:
                    await asyncio.wait_for(session.initialize(), timeout=MCP_TIMEOUT_SEC)
                    while True:
                        item = await self._queue.get()
                        if item is None:
                            break
                        op, payload, future = item
                        if future.cancelled():
                            continue
                        try:
                            if op == "list_tools":
                                res = await asyncio.wait_for(
                                    session.list_tools(), timeout=MCP_TIMEOUT_SEC
                                )
                            elif op == "call_tool":
                                tool_name, parsed_args = payload
                                res = await asyncio.wait_for(
                                    session.call_tool(tool_name, arguments=parsed_args),
                                    timeout=MCP_TIMEOUT_SEC,
                                )
                            else:
                                raise ValueError(f"Unknown MCP op: {op}")
                            if not future.done():
                                future.set_result(res)
                        except BaseException as exc:
                            if not future.done():
                                future.set_exception(exc)
        except BaseException as exc:
            while not self._queue.empty():
                item = self._queue.get_nowait()
                if item is not None:
                    _, _, future = item
                    if not future.done():
                        future.set_exception(exc)

    async def request(self, op: str, payload: Any = None) -> Any:
        self.ensure_started()
        loop = asyncio.get_running_loop()
        future = loop.create_future()
        await self._queue.put((op, payload, future))
        return await asyncio.wait_for(future, timeout=MCP_TIMEOUT_SEC + 2.0)

    async def close(self) -> None:
        if self._task is not None and not self._task.done():
            await self._queue.put(None)
            try:
                await asyncio.wait_for(self._task, timeout=2.0)
            except Exception:
                self._task.cancel()


_mcp_workers_by_loop: WeakKeyDictionary[asyncio.AbstractEventLoop, _MCPSessionWorker] = WeakKeyDictionary()


def _get_mcp_worker() -> _MCPSessionWorker:
    loop = asyncio.get_running_loop()
    worker = _mcp_workers_by_loop.get(loop)
    if worker is None:
        worker = _MCPSessionWorker()
        _mcp_workers_by_loop[loop] = worker
    return worker


async def close_mcp_sessions() -> None:
    """Shuts down persistent MCP subprocess sessions cleanly."""
    workers = list(_mcp_workers_by_loop.values())
    _mcp_workers_by_loop.clear()
    for worker in workers:
        await worker.close()


def clear_tool_cache() -> None:
    """Clears cached MCP tool schemas (useful in tests or after tool updates)."""
    global _cached_openai_tools
    _cached_openai_tools = None


def is_tool_allowed(tenant_id: str, tool_name: str) -> bool:
    return tool_name in TENANT_TOOL_ALLOWLIST.get(tenant_id, [])


def requires_tool_confirmation(tool_name: str) -> bool:
    env_raw = os.getenv("MCP_CONFIRMATION_REQUIRED_TOOLS")
    configured = _parse_confirmation_tools(env_raw) if env_raw is not None else CONFIRMATION_REQUIRED_TOOLS
    return tool_name in configured


def _reject_dangerous_strings(value: Any, tool_name: str) -> None:
    if isinstance(value, str):
        if "../" in value or "..\\" in value or "\x00" in value:
            raise ValueError(f"Unsafe argument value rejected for tool '{tool_name}'")
    elif isinstance(value, dict):
        for v in value.values():
            _reject_dangerous_strings(v, tool_name)
    elif isinstance(value, list):
        for item in value:
            _reject_dangerous_strings(item, tool_name)


def validate_tool_arguments(tool_name: str, raw_arguments: str) -> Dict[str, Any]:
    """Parses JSON arguments, blocks traversal payloads, and validates per-tool schema."""
    try:
        parsed_args = json.loads(raw_arguments) if raw_arguments else {}
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON arguments for tool '{tool_name}': {exc.msg}") from exc

    if not isinstance(parsed_args, dict):
        raise ValueError(f"Arguments for tool '{tool_name}' must decode to a JSON object")

    _reject_dangerous_strings(parsed_args, tool_name)

    validator_cls = TOOL_ARG_VALIDATORS.get(tool_name)
    if validator_cls is not None:
        try:
            return validator_cls(**parsed_args).model_dump()
        except ValidationError as exc:
            raise ValueError(f"Invalid arguments for tool '{tool_name}': {exc.errors()[0]['msg']}") from exc

    return parsed_args


def _to_openai_tool(tool: Any) -> Dict[str, Any]:
    # mcp >= 2.0 uses snake_case `input_schema`; mcp 1.x used `inputSchema`
    input_schema = getattr(tool, "input_schema", None)
    if input_schema is None:
        input_schema = getattr(tool, "inputSchema", {})
    return {
        "type": "function",
        "function": {
            "name": tool.name,
            "description": tool.description or "",
            "parameters": input_schema,
        },
    }


async def get_authorized_tools_for_llm(tenant_id: str) -> List[Dict[str, Any]]:
    """Fetches MCP tools (cached after first discovery) and filters by tenant RBAC."""
    global _cached_openai_tools
    if _cached_openai_tools is None:
        mcp_tools = await _get_mcp_worker().request("list_tools")
        _cached_openai_tools = [_to_openai_tool(tool) for tool in mcp_tools.tools]

    return [
        tool
        for tool in _cached_openai_tools
        if is_tool_allowed(tenant_id, tool["function"]["name"])
    ]


async def execute_authorized_mcp_tool(
    tenant_id: str, tool_name: str, raw_arguments: str
) -> str:
    """Enforces RBAC, validates JSON arguments, and runs the MCP tool on the persistent session."""
    if not is_tool_allowed(tenant_id, tool_name):
        raise PermissionError(
            f"RBAC Policy Violation: '{tenant_id}' is not authorized to execute '{tool_name}'"
        )

    parsed_args = validate_tool_arguments(tool_name, raw_arguments)

    result = await _get_mcp_worker().request("call_tool", (tool_name, parsed_args))
    return "\n".join(
        block.text for block in result.content if hasattr(block, "text")
    )
