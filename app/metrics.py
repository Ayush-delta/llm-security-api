from collections import defaultdict
from threading import Lock
from typing import Any, Dict, Tuple


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


METRICS_REQUESTS_KEY = "metrics:requests"
METRICS_SECURITY_KEY = "metrics:security_events"
METRICS_TOKENS_KEY = "metrics:tokens"
METRICS_SUMMARY_KEY = "metrics:summary"


class MetricsRegistry:
    """Thread-safe Prometheus metrics collector with optional Redis multi-worker aggregation."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._requests: Dict[Tuple[str, str, str], int] = defaultdict(int)
        self._security_events: Dict[str, int] = defaultdict(int)
        self._tokens: Dict[Tuple[str, str], int] = defaultdict(int)
        self._duration_ms_sum: float = 0.0
        self._duration_ms_count: int = 0

    def record_request(
        self,
        method: str,
        path: str,
        status: int,
        duration_ms: float,
        tenant_id: str,
        security_flags: list[str],
        input_tokens: int,
        output_tokens: int,
    ) -> None:
        with self._lock:
            self._requests[(method, path, str(status))] += 1
            self._duration_ms_sum += duration_ms
            self._duration_ms_count += 1

            for flag in security_flags:
                event_key = flag.split("(", 1)[0]
                self._security_events[event_key] += 1

            if status in (401, 403, 429):
                self._security_events[f"http_{status}"] += 1

            if input_tokens > 0:
                self._tokens[(tenant_id, "input")] += input_tokens
            if output_tokens > 0:
                self._tokens[(tenant_id, "output")] += output_tokens

    async def record_request_async(
        self,
        redis_client: Any,
        method: str,
        path: str,
        status: int,
        duration_ms: float,
        tenant_id: str,
        security_flags: list[str],
        input_tokens: int,
        output_tokens: int,
    ) -> None:
        """Records metrics locally and persists increments to Redis for multi-worker aggregation."""
        self.record_request(
            method=method,
            path=path,
            status=status,
            duration_ms=duration_ms,
            tenant_id=tenant_id,
            security_flags=security_flags,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
        )
        if redis_client is None:
            return
        try:
            pipe = redis_client.pipeline()
            pipe.hincrby(METRICS_REQUESTS_KEY, f"{method}|{path}|{status}", 1)
            pipe.hincrbyfloat(METRICS_SUMMARY_KEY, "duration_ms_sum", duration_ms)
            pipe.hincrby(METRICS_SUMMARY_KEY, "duration_ms_count", 1)

            for flag in security_flags:
                event_key = flag.split("(", 1)[0]
                pipe.hincrby(METRICS_SECURITY_KEY, event_key, 1)

            if status in (401, 403, 429):
                pipe.hincrby(METRICS_SECURITY_KEY, f"http_{status}", 1)

            if input_tokens > 0:
                pipe.hincrby(METRICS_TOKENS_KEY, f"{tenant_id}|input", input_tokens)
            if output_tokens > 0:
                pipe.hincrby(METRICS_TOKENS_KEY, f"{tenant_id}|output", output_tokens)

            await pipe.execute()
        except Exception:
            pass

    @staticmethod
    def _format_prometheus(
        requests: Dict[Tuple[str, str, str], int],
        security_events: Dict[str, int],
        tokens: Dict[Tuple[str, str], int],
        duration_ms_sum: float,
        duration_ms_count: int,
    ) -> str:
        lines = [
            "# HELP gateway_requests_total Total HTTP requests processed by the gateway.",
            "# TYPE gateway_requests_total counter",
        ]
        for (method, path, status), count in sorted(requests.items()):
            lines.append(
                f'gateway_requests_total{{method="{_escape_label(method)}",'
                f'path="{_escape_label(path)}",status="{_escape_label(status)}"}} {count}'
            )

        lines.extend([
            "# HELP gateway_security_events_total Security policy triggers and blocks.",
            "# TYPE gateway_security_events_total counter",
        ])
        for event, count in sorted(security_events.items()):
            lines.append(
                f'gateway_security_events_total{{event="{_escape_label(event)}"}} {count}'
            )

        lines.extend([
            "# HELP gateway_tokens_total Total LLM tokens processed per tenant and direction.",
            "# TYPE gateway_tokens_total counter",
        ])
        for (tenant_id, direction), count in sorted(tokens.items()):
            lines.append(
                f'gateway_tokens_total{{tenant_id="{_escape_label(tenant_id)}",'
                f'direction="{_escape_label(direction)}"}} {count}'
            )

        lines.extend([
            "# HELP gateway_request_duration_ms_sum Cumulative request latency in milliseconds.",
            "# TYPE gateway_request_duration_ms_sum counter",
            f"gateway_request_duration_ms_sum {round(duration_ms_sum, 2)}",
            "# HELP gateway_request_duration_ms_count Total timed requests.",
            "# TYPE gateway_request_duration_ms_count counter",
            f"gateway_request_duration_ms_count {duration_ms_count}",
        ])
        return "\n".join(lines) + "\n"

    def render_prometheus(self) -> str:
        """Formats in-memory metrics in Prometheus text exposition format (0.0.4)."""
        with self._lock:
            return self._format_prometheus(
                requests=dict(self._requests),
                security_events=dict(self._security_events),
                tokens=dict(self._tokens),
                duration_ms_sum=self._duration_ms_sum,
                duration_ms_count=self._duration_ms_count,
            )

    async def render_prometheus_async(self, redis_client: Any) -> str:
        """Reads shared multi-worker counters from Redis, falling back to in-memory counters."""
        if redis_client is not None:
            try:
                raw_reqs = await redis_client.hgetall(METRICS_REQUESTS_KEY)
                if raw_reqs:
                    raw_sec = await redis_client.hgetall(METRICS_SECURITY_KEY)
                    raw_tok = await redis_client.hgetall(METRICS_TOKENS_KEY)
                    raw_sum = await redis_client.hgetall(METRICS_SUMMARY_KEY)

                    requests: Dict[Tuple[str, str, str], int] = {}
                    for k, v in raw_reqs.items():
                        method, path, status = k.split("|", 2)
                        requests[(method, path, status)] = int(v)

                    security_events = {k: int(v) for k, v in raw_sec.items()}
                    tokens: Dict[Tuple[str, str], int] = {}
                    for k, v in raw_tok.items():
                        tenant_id, direction = k.split("|", 1)
                        tokens[(tenant_id, direction)] = int(v)

                    return self._format_prometheus(
                        requests=requests,
                        security_events=security_events,
                        tokens=tokens,
                        duration_ms_sum=float(raw_sum.get("duration_ms_sum", 0.0)),
                        duration_ms_count=int(raw_sum.get("duration_ms_count", 0)),
                    )
            except Exception:
                pass
        return self.render_prometheus()


metrics = MetricsRegistry()
