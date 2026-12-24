import asyncio
import json
import os
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional
from weakref import WeakKeyDictionary
import httpx

UPSTREAM_TIMEOUT_SEC = float(os.getenv("UPSTREAM_TIMEOUT_SEC", "30.0"))
MAX_UPSTREAM_RETRIES = int(os.getenv("MAX_UPSTREAM_RETRIES", "2"))
UPSTREAM_RETRY_BACKOFF_SEC = float(os.getenv("UPSTREAM_RETRY_BACKOFF_SEC", "0.2"))
RETRYABLE_STATUS_CODES = {429, 502, 503, 504}

_http_clients_by_loop: WeakKeyDictionary[asyncio.AbstractEventLoop, httpx.AsyncClient] = WeakKeyDictionary()


def _get_http_client() -> httpx.AsyncClient:
    """Returns a pooled httpx.AsyncClient bound to the currently running event loop."""
    loop = asyncio.get_running_loop()
    client = _http_clients_by_loop.get(loop)
    if client is None or client.is_closed:
        client = httpx.AsyncClient(
            timeout=UPSTREAM_TIMEOUT_SEC,
            limits=httpx.Limits(max_connections=100, max_keepalive_connections=20),
        )
        _http_clients_by_loop[loop] = client
    return client


async def close_http_clients() -> None:
    """Closes any open pooled HTTP clients on application shutdown."""
    clients = list(_http_clients_by_loop.values())
    _http_clients_by_loop.clear()
    for client in clients:
        if not client.is_closed:
            await client.aclose()


async def _post_with_retry(
    url: str,
    payload: Dict[str, Any],
    headers: Dict[str, str],
) -> httpx.Response:
    """Posts JSON with bounded exponential backoff on transient upstream failures."""
    client = _get_http_client()
    last_exc: Optional[Exception] = None

    for attempt in range(MAX_UPSTREAM_RETRIES + 1):
        try:
            resp = await client.post(url, json=payload, headers=headers)
            if resp.status_code in RETRYABLE_STATUS_CODES and attempt < MAX_UPSTREAM_RETRIES:
                await asyncio.sleep(UPSTREAM_RETRY_BACKOFF_SEC * (2 ** attempt))
                continue
            return resp
        except httpx.TransportError as exc:
            last_exc = exc
            if attempt < MAX_UPSTREAM_RETRIES:
                await asyncio.sleep(UPSTREAM_RETRY_BACKOFF_SEC * (2 ** attempt))
                continue
            raise

    assert last_exc is not None
    raise last_exc


class LLMProvider(ABC):
    """Abstract contract implemented by all upstream LLM/SLM adapters."""

    @abstractmethod
    async def chat_completion(
        self,
        messages: List[Dict[str, Any]],
        model: str,
        max_tokens: int,
        tools: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        pass


class OpenAICompatibleProvider(LLMProvider):
    """
    Universal adapter for OpenAI-compatible endpoints:
    - Cloud: Groq, OpenAI, Gemini, OpenRouter, Together, Fireworks
    - Local SLMs: Ollama, vLLM, LM Studio (set requires_api_key=False)
    """

    def __init__(
        self,
        base_url: str,
        api_key: str = "",
        requires_api_key: bool = True,
    ):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.requires_api_key = requires_api_key

    async def chat_completion(
        self,
        messages: List[Dict[str, Any]],
        model: str,
        max_tokens: int,
        tools: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "model": model,
            "messages": messages,
            "max_tokens": max_tokens,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"

        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        url = f"{self.base_url}/chat/completions"
        resp = await _post_with_retry(url, payload, headers)

        # Graceful fallback if a small local SLM rejects tool schemas with HTTP 400
        if resp.status_code == 400 and "tools" in payload:
            payload.pop("tools", None)
            payload.pop("tool_choice", None)
            resp = await _post_with_retry(url, payload, headers)

        resp.raise_for_status()
        return resp.json()


class AnthropicProvider(LLMProvider):
    """Translates OpenAI-style messages/tools to Anthropic /v1/messages and normalizes output."""

    def __init__(self, api_key: str, base_url: str = "https://api.anthropic.com/v1"):
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.requires_api_key = True

    async def chat_completion(
        self,
        messages: List[Dict[str, Any]],
        model: str,
        max_tokens: int,
        tools: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        system_parts: List[str] = []
        anthropic_messages: List[Dict[str, Any]] = []

        for msg in messages:
            if msg["role"] == "system":
                if msg.get("content"):
                    system_parts.append(str(msg["content"]))
            elif msg["role"] == "tool":
                tool_result_block = {
                    "type": "tool_result",
                    "tool_use_id": msg["tool_call_id"],
                    "content": msg["content"],
                }
                if (
                    anthropic_messages
                    and anthropic_messages[-1]["role"] == "user"
                    and isinstance(anthropic_messages[-1]["content"], list)
                ):
                    anthropic_messages[-1]["content"].append(tool_result_block)
                else:
                    anthropic_messages.append({"role": "user", "content": [tool_result_block]})
            elif msg["role"] == "assistant" and msg.get("tool_calls"):
                assistant_blocks: List[Dict[str, Any]] = []
                if msg.get("content"):
                    assistant_blocks.append({"type": "text", "text": msg["content"]})
                for tc in msg["tool_calls"]:
                    raw_args = tc.get("function", {}).get("arguments", "")
                    try:
                        parsed_input = json.loads(raw_args) if raw_args else {}
                    except json.JSONDecodeError:
                        parsed_input = {}
                    assistant_blocks.append({
                        "type": "tool_use",
                        "id": tc["id"],
                        "name": tc["function"]["name"],
                        "input": parsed_input,
                    })
                anthropic_messages.append({"role": "assistant", "content": assistant_blocks})
            else:
                anthropic_messages.append({
                    "role": msg["role"],
                    "content": msg.get("content") or "",
                })

        payload: Dict[str, Any] = {
            "model": model,
            "messages": anthropic_messages,
            "max_tokens": max_tokens,
        }
        if system_parts:
            payload["system"] = "\n\n".join(system_parts)

        if tools:
            payload["tools"] = [
                {
                    "name": t["function"]["name"],
                    "description": t["function"].get("description", ""),
                    "input_schema": t["function"]["parameters"],
                }
                for t in tools
            ]

        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        }

        resp = await _post_with_retry(f"{self.base_url}/messages", payload, headers)
        resp.raise_for_status()
        raw = resp.json()

        # Normalize Anthropic response into standard OpenAI format for main.py
        text_parts = []
        tool_calls = []
        for block in raw.get("content", []):
            if block["type"] == "text":
                text_parts.append(block["text"])
            elif block["type"] == "tool_use":
                tool_calls.append({
                    "id": block["id"],
                    "type": "function",
                    "function": {
                        "name": block["name"],
                        "arguments": json.dumps(block["input"]),
                    },
                })

        message_obj: Dict[str, Any] = {
            "role": "assistant",
            "content": "\n".join(text_parts),
        }
        if tool_calls:
            message_obj["tool_calls"] = tool_calls

        usage = raw.get("usage", {})
        input_tokens = usage.get("input_tokens", 0)
        output_tokens = usage.get("output_tokens", 0)
        return {
            "model": raw.get("model", model),
            "choices": [{"message": message_obj}],
            "usage": {
                "prompt_tokens": input_tokens,
                "completion_tokens": output_tokens,
                "total_tokens": input_tokens + output_tokens,
            },
        }


def get_provider(provider_name: str) -> LLMProvider:
    registry: Dict[str, LLMProvider] = {
        "groq": OpenAICompatibleProvider(
            base_url=os.getenv("GROQ_BASE_URL", "https://api.groq.com/openai/v1"),
            api_key=os.getenv("GROQ_API_KEY", os.getenv("LLM_API_KEY", "")),
        ),
        "openai": OpenAICompatibleProvider(
            base_url=os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1"),
            api_key=os.getenv("OPENAI_API_KEY", ""),
        ),
        "gemini": OpenAICompatibleProvider(
            base_url=os.getenv(
                "GEMINI_BASE_URL",
                "https://generativelanguage.googleapis.com/v1beta/openai",
            ),
            api_key=os.getenv("GEMINI_API_KEY", ""),
        ),
        "anthropic": AnthropicProvider(
            api_key=os.getenv("ANTHROPIC_API_KEY", ""),
        ),
        "ollama": OpenAICompatibleProvider(
            base_url=os.getenv("OLLAMA_BASE_URL", "http://localhost:11434/v1"),
            api_key=os.getenv("OLLAMA_API_KEY", "ollama"),
            requires_api_key=False,
        ),
        "custom": OpenAICompatibleProvider(
            base_url=os.getenv("CUSTOM_BASE_URL", ""),
            api_key=os.getenv("CUSTOM_API_KEY", ""),
            requires_api_key=bool(os.getenv("CUSTOM_API_KEY", "")),
        ),
    }

    provider = registry.get(provider_name.lower())
    if not provider:
        raise ValueError(f"Unsupported LLM provider: '{provider_name}'")
    if not getattr(provider, "base_url", ""):
        raise RuntimeError(f"Base URL missing for provider '{provider_name}'")
    if getattr(provider, "requires_api_key", True) and not getattr(provider, "api_key", ""):
        raise RuntimeError(f"API key missing for provider '{provider_name}'")
    return provider
