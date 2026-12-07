"""Zero-dependency OpenAI-compatible HTTP/SSE client for Nodecode Cyber v1."""

import json
import os
import random
import ssl
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib import error as urllib_error
from urllib import request as urllib_request

from .guards import redact_secrets, validate_base_url


USER_AGENT = "nodecode-sublime/0.1.0"
RETRYABLE_STATUS_CODES = frozenset((429, 502, 503, 504))
VALID_REASONING_EFFORTS = frozenset(("none", "low", "medium", "high"))

# Cyber v1 published USD pricing per 1M tokens.
CYBER_V1_UNCACHED_INPUT_PER_M = 0.33
CYBER_V1_CACHED_INPUT_PER_M = 0.009
CYBER_V1_LONG_CONTEXT_THRESHOLD = 262144
CYBER_V1_LONG_CONTEXT_CACHE_MULT = 4.0
CYBER_V1_OUTPUT_PER_M = 1.32


class NodecodeError(Exception):
    """Sanitized error raised by the Nodecode API client."""

    def __init__(self, message: str, status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class RequestCancelledError(NodecodeError):
    """Raised when a user cancels an active request."""


def resolve_api_key(
    configured_key: str,
    env_var_name: str = "NODECODE_API_KEY",
) -> str:
    """Resolve API key from settings first, then environment variable."""
    key = (configured_key or "").strip()
    if key:
        return key
    env_name = (env_var_name or "NODECODE_API_KEY").strip()
    if env_name:
        return (os.environ.get(env_name) or "").strip()
    return ""


def estimate_prompt_tokens(messages: List[Dict[str, str]]) -> int:
    """Conservative ~4 chars/token heuristic for pre-flight cost guardrails."""
    total_chars = sum(len(m.get("content") or "") + 16 for m in messages)
    return max(1, (total_chars + 3) // 4)


def compute_cyber_v1_cost_usd(
    prompt_tokens: int,
    cached_tokens: int,
    completion_tokens: int,
) -> float:
    """Compute exact USD cost for nodecode-cyber-v1 including tiered cache pricing."""
    prompt_tokens = max(0, int(prompt_tokens or 0))
    cached_tokens = max(0, min(prompt_tokens, int(cached_tokens or 0)))
    completion_tokens = max(0, int(completion_tokens or 0))
    uncached_tokens = prompt_tokens - cached_tokens

    cached_rate = CYBER_V1_CACHED_INPUT_PER_M
    if prompt_tokens > CYBER_V1_LONG_CONTEXT_THRESHOLD:
        cached_rate *= CYBER_V1_LONG_CONTEXT_CACHE_MULT

    return (
        (uncached_tokens / 1_000_000.0) * CYBER_V1_UNCACHED_INPUT_PER_M
        + (cached_tokens / 1_000_000.0) * cached_rate
        + (completion_tokens / 1_000_000.0) * CYBER_V1_OUTPUT_PER_M
    )


def check_preflight_cost_cap(
    messages: List[Dict[str, str]],
    max_tokens: Optional[int],
    max_cost_usd: Optional[float],
    model: str,
) -> None:
    """Abort before sending a request if worst-case uncached cost exceeds cap."""
    if max_cost_usd is None:
        return
    try:
        cap = float(max_cost_usd)
    except (TypeError, ValueError):
        return
    if cap <= 0 or "cyber" not in (model or "").lower():
        return
    est_in = estimate_prompt_tokens(messages)
    est_out = int(max_tokens) if max_tokens and max_tokens > 0 else 1024
    est_cost = compute_cyber_v1_cost_usd(est_in, 0, est_out)
    if est_cost > cap:
        raise NodecodeError(
            "Pre-flight cost guardrail blocked request: estimated max cost ${:.4f} "
            "exceeds max_cost_per_request_usd=${:.4f} (~{} input tokens, {} max output tokens).".format(
                est_cost,
                cap,
                est_in,
                est_out,
            )
        )


def parse_retry_after(header_value: Optional[str], max_wait: float = 15.0) -> Optional[float]:
    """Parse numeric Retry-After seconds header, clamped safely."""
    if not header_value:
        return None
    try:
        secs = float(str(header_value).strip())
    except ValueError:
        return None
    if secs < 0:
        return None
    return min(secs, max_wait)


def format_usage_summary(usage: Optional[Dict[str, Any]], model: str) -> str:
    """Format token usage, cache hit ratio, and Cyber v1 cost as one concise line."""
    if not isinstance(usage, dict):
        return ""
    prompt_tokens = int(usage.get("prompt_tokens") or 0)
    completion_tokens = int(usage.get("completion_tokens") or 0)
    details = usage.get("prompt_tokens_details") or {}
    cached_tokens = int(details.get("cached_tokens") or 0) if isinstance(details, dict) else 0
    if prompt_tokens == 0 and completion_tokens == 0:
        return ""

    parts = [
        "in={}".format(prompt_tokens),
        "out={}".format(completion_tokens),
    ]
    if cached_tokens > 0:
        pct = (100.0 * cached_tokens / prompt_tokens) if prompt_tokens else 0.0
        parts.append("cached={} ({:.0f}%)".format(cached_tokens, pct))
    if "cyber" in (model or "").lower():
        cost = compute_cyber_v1_cost_usd(prompt_tokens, cached_tokens, completion_tokens)
        parts.append("est=${:.5f}".format(cost))
    return " | ".join(parts)


class NodecodeClient:
    """OpenAI-compatible client using Python stdlib urllib only."""

    def __init__(
        self,
        api_key: str,
        base_url: str = "https://api.nodecode.ai/v1",
        timeout_seconds: float = 180.0,
        max_retries: int = 2,
    ) -> None:
        self.base_url = validate_base_url(base_url)
        self.api_key = (api_key or "").strip()
        self.timeout_seconds = max(10.0, min(600.0, float(timeout_seconds)))
        self.max_retries = max(0, min(5, int(max_retries)))
        self._ssl_context = ssl.create_default_context()

    def _headers(self, accept: str = "application/json") -> Dict[str, str]:
        headers = {
            "Accept": accept,
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
        }
        if self.api_key:
            headers["Authorization"] = "Bearer " + self.api_key
        return headers

    def _sleep_with_cancel(self, seconds: float, cancel_event: Optional[threading.Event]) -> None:
        if cancel_event is not None:
            if cancel_event.wait(seconds):
                raise RequestCancelledError("Request cancelled by user.")
        else:
            time.sleep(seconds)

    def _open_with_retries(
        self,
        req: urllib_request.Request,
        cancel_event: Optional[threading.Event] = None,
    ):
        attempt = 0
        while True:
            if cancel_event is not None and cancel_event.is_set():
                raise RequestCancelledError("Request cancelled by user.")
            try:
                return urllib_request.urlopen(
                    req,
                    timeout=self.timeout_seconds,
                    context=self._ssl_context,
                )
            except urllib_error.HTTPError as exc:
                status = exc.code
                raw_body = ""
                try:
                    raw_body = exc.read(4096).decode("utf-8", "replace")
                except Exception:
                    raw_body = ""
                retry_hdr = exc.headers.get("Retry-After") if exc.headers else None
                exc.close()
                if status in RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                    attempt += 1
                    wait_secs = parse_retry_after(retry_hdr)
                    if wait_secs is None:
                        wait_secs = min(12.0, (0.75 * (2 ** (attempt - 1))) + random.uniform(0.0, 0.35))
                    self._sleep_with_cancel(wait_secs, cancel_event)
                    continue
                detail = _extract_error_message(raw_body) or str(exc.reason or "HTTP error")
                safe_detail = redact_secrets(detail, (self.api_key,))
                raise NodecodeError(
                    "HTTP {}: {}".format(status, safe_detail),
                    status_code=status,
                ) from None
            except urllib_error.URLError as exc:
                if attempt < self.max_retries:
                    attempt += 1
                    wait_secs = min(8.0, (0.75 * (2 ** (attempt - 1))) + random.uniform(0.0, 0.25))
                    self._sleep_with_cancel(wait_secs, cancel_event)
                    continue
                safe_reason = redact_secrets(str(exc.reason), (self.api_key,))
                raise NodecodeError("Connection error: {}".format(safe_reason)) from None
            except OSError as exc:
                safe_reason = redact_secrets(str(exc), (self.api_key,))
                raise NodecodeError("Network error: {}".format(safe_reason)) from None

    def list_models(self, cancel_event: Optional[threading.Event] = None) -> List[str]:
        req = urllib_request.Request(
            self.base_url + "/models",
            headers=self._headers(),
            method="GET",
        )
        with self._open_with_retries(req, cancel_event=cancel_event) as resp:
            payload = json.loads(resp.read().decode("utf-8", "replace"))
        items = payload.get("data") if isinstance(payload, dict) else []
        if not isinstance(items, list):
            return []
        return [str(item.get("id")) for item in items if isinstance(item, dict) and item.get("id")]

    def get_usage(self, cancel_event: Optional[threading.Event] = None) -> Optional[Dict[str, Any]]:
        req = urllib_request.Request(
            self.base_url + "/usage",
            headers=self._headers(),
            method="GET",
        )
        try:
            with self._open_with_retries(req, cancel_event=cancel_event) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
                return data if isinstance(data, dict) else None
        except NodecodeError as exc:
            if exc.status_code in (404, 405, 501):
                return None
            raise

    def chat_completion(
        self,
        messages: List[Dict[str, str]],
        model: str = "nodecode-cyber-v1",
        reasoning_effort: Optional[str] = "medium",
        temperature: Optional[float] = 0.2,
        max_tokens: Optional[int] = 4096,
        prompt_cache_key: Optional[str] = None,
        stream: bool = True,
        on_content: Optional[Callable[[str], None]] = None,
        on_reasoning: Optional[Callable[[str], None]] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> Tuple[str, str, Optional[Dict[str, Any]]]:
        """Execute /chat/completions, returning (content, reasoning, usage)."""
        body: Dict[str, Any] = {
            "model": model,
            "messages": messages,
            "stream": bool(stream),
        }
        if temperature is not None:
            body["temperature"] = float(temperature)
        if max_tokens is not None and int(max_tokens) > 0:
            body["max_tokens"] = int(max_tokens)
        if reasoning_effort in VALID_REASONING_EFFORTS:
            body["reasoning_effort"] = reasoning_effort
        if prompt_cache_key:
            body["prompt_cache_key"] = prompt_cache_key
        if stream:
            body["stream_options"] = {"include_usage": True}

        encoded = json.dumps(body).encode("utf-8")
        req = urllib_request.Request(
            self.base_url + "/chat/completions",
            data=encoded,
            headers=self._headers(
                accept="text/event-stream" if stream else "application/json"
            ),
            method="POST",
        )

        if not stream:
            with self._open_with_retries(req, cancel_event=cancel_event) as resp:
                payload = json.loads(resp.read().decode("utf-8", "replace"))
            content, reasoning, usage = _parse_blocking_response(payload)
            if reasoning and on_reasoning:
                on_reasoning(reasoning)
            if content and on_content:
                on_content(content)
            return content, reasoning, usage

        content_parts: List[str] = []
        reasoning_parts: List[str] = []
        final_usage: Optional[Dict[str, Any]] = None

        with self._open_with_retries(req, cancel_event=cancel_event) as resp:
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise RequestCancelledError("Request cancelled by user.")
                raw_line = resp.readline()
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", "replace").strip()
                if not line or line.startswith(":"):
                    continue
                if not line.startswith("data:"):
                    continue
                data_str = line[5:].strip()
                if data_str == "[DONE]":
                    break
                try:
                    chunk = json.loads(data_str)
                except ValueError:
                    continue
                if not isinstance(chunk, dict):
                    continue
                if isinstance(chunk.get("usage"), dict):
                    final_usage = chunk["usage"]
                choices = chunk.get("choices") or []
                if not choices or not isinstance(choices[0], dict):
                    continue
                delta = choices[0].get("delta") or {}
                if not isinstance(delta, dict):
                    continue
                r_piece = delta.get("reasoning") or delta.get("reasoning_content")
                if isinstance(r_piece, str) and r_piece:
                    reasoning_parts.append(r_piece)
                    if on_reasoning:
                        on_reasoning(r_piece)
                c_piece = delta.get("content")
                if isinstance(c_piece, str) and c_piece:
                    content_parts.append(c_piece)
                    if on_content:
                        on_content(c_piece)

        return "".join(content_parts), "".join(reasoning_parts), final_usage


def _extract_error_message(raw_body: str) -> str:
    if not raw_body:
        return ""
    try:
        parsed = json.loads(raw_body)
    except ValueError:
        return raw_body.strip()[:300]
    if isinstance(parsed, dict):
        err = parsed.get("error")
        if isinstance(err, dict) and err.get("message"):
            return str(err["message"])
        if isinstance(err, str) and err:
            return err
        if parsed.get("message"):
            return str(parsed["message"])
    return raw_body.strip()[:300]


def _parse_blocking_response(
    payload: Dict[str, Any],
) -> Tuple[str, str, Optional[Dict[str, Any]]]:
    choices = payload.get("choices") if isinstance(payload, dict) else None
    if not isinstance(choices, list) or not choices:
        raise NodecodeError("API response contained no completion choices.")
    message = choices[0].get("message") if isinstance(choices[0], dict) else None
    if not isinstance(message, dict):
        raise NodecodeError("API response choice contained no message object.")
    content = str(message.get("content") or "")
    reasoning = str(message.get("reasoning") or message.get("reasoning_content") or "")
    usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else None
    return content, reasoning, usage
