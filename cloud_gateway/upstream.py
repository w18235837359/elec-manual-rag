"""Unified OpenAI-compatible upstream LLM client for both External Cloud APIs and Self-Hosted SGLang.

Features:
- Host allowlist validation (supports exact hosts and wildcard prefixes like `100.*`) to prevent SSRF.
- Supports both `external_api` (DeepSeek / DashScope Qwen / OpenAI) and `self_hosted_sglang` (SGLang GPU server).
- Passes optional `extra_body` JSON (e.g. `{"chat_template_kwargs": {"enable_thinking": false}}` for SGLang/Qwen3).
- Resilient tool_calls parser that converts malformed small-model / SGLang JSON into structured
  `UPSTREAM_MALFORMED_TOOL_CALL` errors instead of 500 crashes so `rag-app` can gracefully fall back to Track A.
"""

from __future__ import annotations

import fnmatch
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import urlparse

import httpx

from cloud_gateway.policy import ALLOWED_REACT_TOOLS

logger = logging.getLogger(__name__)


class UpstreamHostBlockedError(RuntimeError):
    """Raised when CLOUD_API_BASE_URL violates CLOUD_ALLOWED_UPSTREAM_HOSTS."""


@dataclass(frozen=True)
class ParsedToolCall:
    call_id: str
    tool_name: str
    tool_args: Dict[str, Any]


@dataclass(frozen=True)
class UpstreamStepResult:
    status: str  # ok | malformed_tool_call | upstream_error
    decision: str  # ALLOW | UPSTREAM_MALFORMED_TOOL_CALL | UPSTREAM_ERROR
    upstream_status: int
    latency_ms: int
    content: str = ""
    tool_calls: List[ParsedToolCall] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    error_detail: str = ""


def validate_upstream_host(base_url: str, allowed_patterns: Sequence[str]) -> str:
    """Validate upstream URL scheme and host against configured allowlist patterns."""
    cleaned = (base_url or "").strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"}:
        raise UpstreamHostBlockedError(f"Unsupported upstream scheme: {parsed.scheme!r}")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise UpstreamHostBlockedError(f"Empty host in CLOUD_API_BASE_URL: {base_url!r}")
    patterns = [p.strip().lower() for p in allowed_patterns if p and p.strip()]
    if not patterns:
        raise UpstreamHostBlockedError("CLOUD_ALLOWED_UPSTREAM_HOSTS must not be empty.")
    for pat in patterns:
        if host == pat or fnmatch.fnmatch(host, pat):
            return cleaned
    raise UpstreamHostBlockedError(
        f"Upstream host '{host}' is not allowed by CLOUD_ALLOWED_UPSTREAM_HOSTS={patterns}."
    )


def _validate_tool_arguments(tool_name: str, args: Dict[str, Any]) -> Optional[str]:
    if tool_name == "search_manuals":
        q = args.get("query")
        if not isinstance(q, str) or not q.strip():
            return "missing_required_query"
        return None
    if tool_name == "lookup_fault_code":
        fc = args.get("fault_code")
        if not isinstance(fc, str) or not fc.strip():
            return "missing_required_fault_code"
        return None
    if tool_name == "query_wiring_graph":
        m = args.get("model")
        if not isinstance(m, str) or not m.strip():
            return "missing_required_model"
        return None
    return f"unknown_tool:{tool_name}"


def parse_upstream_step_response(
    payload: Dict[str, Any],
    *,
    upstream_status: int,
    latency_ms: int,
    max_parallel_calls: int = 2,
) -> UpstreamStepResult:
    """Parse OpenAI/SGLang chat completion JSON safely with malformed tool_call protection."""
    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices:
        return UpstreamStepResult(
            status="upstream_error",
            decision="UPSTREAM_ERROR",
            upstream_status=upstream_status,
            latency_ms=latency_ms,
            error_detail="empty_choices",
        )

    msg = choices[0].get("message") or {}
    usage = payload.get("usage") or {}
    prompt_tokens = int(usage.get("prompt_tokens") or 0)
    completion_tokens = int(usage.get("completion_tokens") or 0)

    raw_tool_calls = msg.get("tool_calls")
    parsed_calls: List[ParsedToolCall] = []
    if raw_tool_calls is not None:
        if not isinstance(raw_tool_calls, list):
            return UpstreamStepResult(
                status="malformed_tool_call",
                decision="UPSTREAM_MALFORMED_TOOL_CALL",
                upstream_status=upstream_status,
                latency_ms=latency_ms,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                error_detail="tool_calls_not_list",
            )
        for idx, tc in enumerate(raw_tool_calls[:max_parallel_calls]):
            if not isinstance(tc, dict):
                return UpstreamStepResult(
                    status="malformed_tool_call",
                    decision="UPSTREAM_MALFORMED_TOOL_CALL",
                    upstream_status=upstream_status,
                    latency_ms=latency_ms,
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    error_detail="tool_call_item_not_dict",
                )
            fn = tc.get("function") or {}
            tool_name = str(fn.get("name") or "").strip()
            if tool_name not in ALLOWED_REACT_TOOLS:
                return UpstreamStepResult(
                    status="malformed_tool_call",
                    decision="UPSTREAM_MALFORMED_TOOL_CALL",
                    upstream_status=upstream_status,
                    latency_ms=latency_ms,
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    error_detail=f"disallowed_tool:{tool_name}",
                )
            raw_args = fn.get("arguments", "{}")
            if isinstance(raw_args, dict):
                args_dict = raw_args
            elif isinstance(raw_args, str):
                try:
                    decoded = json.loads(raw_args)
                    if not isinstance(decoded, dict):
                        raise ValueError("arguments_not_json_object")
                    args_dict = decoded
                except Exception:
                    return UpstreamStepResult(
                        status="malformed_tool_call",
                        decision="UPSTREAM_MALFORMED_TOOL_CALL",
                        upstream_status=upstream_status,
                        latency_ms=latency_ms,
                        prompt_tokens=prompt_tokens,
                        completion_tokens=completion_tokens,
                        error_detail="malformed_tool_arguments_json",
                    )
            else:
                return UpstreamStepResult(
                    status="malformed_tool_call",
                    decision="UPSTREAM_MALFORMED_TOOL_CALL",
                    upstream_status=upstream_status,
                    latency_ms=latency_ms,
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    error_detail="invalid_tool_arguments_type",
                )

            arg_err = _validate_tool_arguments(tool_name, args_dict)
            if arg_err:
                return UpstreamStepResult(
                    status="malformed_tool_call",
                    decision="UPSTREAM_MALFORMED_TOOL_CALL",
                    upstream_status=upstream_status,
                    latency_ms=latency_ms,
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    error_detail=arg_err,
                )

            call_id = str(tc.get("id") or f"call_{idx + 1}")[:64]
            parsed_calls.append(ParsedToolCall(call_id=call_id, tool_name=tool_name, tool_args=args_dict))

    content_text = str(msg.get("content") or "").strip()
    return UpstreamStepResult(
        status="ok",
        decision="ALLOW",
        upstream_status=upstream_status,
        latency_ms=latency_ms,
        content=content_text,
        tool_calls=parsed_calls,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
    )


class UpstreamLLMClient:
    """Async OpenAI-compatible client working identically with External Cloud APIs & SGLang."""

    def __init__(
        self,
        *,
        provider_mode: str,
        base_url: str,
        api_key: str,
        model_name: str,
        allowed_hosts: Sequence[str],
        extra_body: Optional[Dict[str, Any]] = None,
        timeout_sec: float = 20.0,
    ) -> None:
        self.provider_mode = provider_mode
        self.base_url = validate_upstream_host(base_url, allowed_hosts)
        self.api_key = (api_key or "").strip()
        self.model_name = model_name
        self.extra_body = dict(extra_body or {})
        self.timeout_sec = float(timeout_sec)
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(self.timeout_sec, connect=5.0),
            trust_env=False,
        )

    async def close(self) -> None:
        await self._client.aclose()

    def _headers(self) -> Dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.api_key and self.api_key.upper() != "EMPTY":
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def _completions_url(self) -> str:
        if self.base_url.endswith("/v1"):
            return f"{self.base_url}/chat/completions"
        return f"{self.base_url}/v1/chat/completions"

    def _models_url(self) -> str:
        if self.base_url.endswith("/v1"):
            return f"{self.base_url}/models"
        return f"{self.base_url}/v1/models"

    async def probe_health(self) -> Dict[str, Any]:
        try:
            resp = await self._client.get(self._models_url(), headers=self._headers(), timeout=4.0)
            return {"reachable": resp.status_code < 500, "http_status": resp.status_code}
        except Exception as exc:
            return {"reachable": False, "error": type(exc).__name__}

    async def complete_step(
        self,
        *,
        messages: List[Dict[str, Any]],
        tools: List[Dict[str, Any]],
        max_tokens: int = 1024,
        temperature: float = 0.0,
    ) -> UpstreamStepResult:
        t0 = time.monotonic()
        body: Dict[str, Any] = {
            "model": self.model_name,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": False,
        }
        if tools:
            body["tools"] = tools
            body["tool_choice"] = "auto"
        # Merge optional SGLang / provider-specific extra_body fields safely
        for k, v in self.extra_body.items():
            if k not in {"model", "messages", "tools", "stream"}:
                body[k] = v

        try:
            resp = await self._client.post(self._completions_url(), headers=self._headers(), json=body)
            latency_ms = int((time.monotonic() - t0) * 1000)
            if resp.status_code >= 400:
                logger.warning(
                    "Upstream LLM returned HTTP %d (mode=%s, model=%s)",
                    resp.status_code,
                    self.provider_mode,
                    self.model_name,
                )
                return UpstreamStepResult(
                    status="upstream_error",
                    decision="UPSTREAM_ERROR",
                    upstream_status=resp.status_code,
                    latency_ms=latency_ms,
                    error_detail=f"http_{resp.status_code}",
                )
            data = resp.json()
            return parse_upstream_step_response(
                data,
                upstream_status=resp.status_code,
                latency_ms=latency_ms,
            )
        except Exception as exc:
            latency_ms = int((time.monotonic() - t0) * 1000)
            logger.warning("Upstream LLM call failed (%s): %s", type(exc).__name__, exc)
            return UpstreamStepResult(
                status="upstream_error",
                decision="UPSTREAM_ERROR",
                upstream_status=0,
                latency_ms=latency_ms,
                error_detail=type(exc).__name__,
            )
