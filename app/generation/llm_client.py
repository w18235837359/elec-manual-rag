"""Local LLM client supporting SGLang (OpenAI-compat) and native Ollama with Qwen3 thinking disabled."""

from __future__ import annotations

import json
import re
from typing import Any, AsyncIterator, Dict, List, Optional, Tuple

import httpx

from app.core.config import Settings
from app.core.security import OutboundGuard

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>\s*", re.DOTALL | re.IGNORECASE)


def strip_think_blocks(text: str) -> str:
    """Defensive removal of any leaked <think>...</think> reasoning block."""
    if not text:
        return ""
    cleaned = _THINK_BLOCK_RE.sub("", text)
    # Also strip unclosed leading <think> block if truncated
    if "<think>" in cleaned.lower():
        idx = cleaned.lower().find("<think>")
        cleaned = cleaned[:idx]
    return cleaned.strip()


class StreamThinkStripper:
    """Incremental streaming state machine ensuring <think>...</think> tokens never reach the client."""

    OPEN_TAG = "<think>"
    CLOSE_TAG = "</think>"

    def __init__(self) -> None:
        self._in_think = False
        self._buf = ""

    def feed(self, chunk: str) -> str:
        if not chunk:
            return ""
        self._buf += chunk
        out: List[str] = []

        while self._buf:
            low = self._buf.lower()
            if self._in_think:
                close_pos = low.find(self.CLOSE_TAG)
                if close_pos != -1:
                    self._buf = self._buf[close_pos + len(self.CLOSE_TAG) :]
                    self._in_think = False
                    # Skip leading whitespace right after </think>
                    self._buf = self._buf.lstrip("\r\n")
                else:
                    # Keep tail in case </think> is split across chunks
                    if len(self._buf) > len(self.CLOSE_TAG):
                        self._buf = self._buf[-len(self.CLOSE_TAG) :]
                    break
            else:
                open_pos = low.find(self.OPEN_TAG)
                if open_pos != -1:
                    if open_pos > 0:
                        out.append(self._buf[:open_pos])
                    self._buf = self._buf[open_pos + len(self.OPEN_TAG) :]
                    self._in_think = True
                else:
                    # Emit all except potential partial '<think>' prefix at tail
                    keep = 0
                    for k in range(1, min(len(self.OPEN_TAG), len(self._buf)) + 1):
                        if self.OPEN_TAG.startswith(low[-k:]):
                            keep = k
                    emit_end = len(self._buf) - keep
                    if emit_end > 0:
                        out.append(self._buf[:emit_end])
                        self._buf = self._buf[emit_end:]
                    break

        return "".join(out)

    def flush(self) -> str:
        if self._in_think:
            self._buf = ""
            return ""
        rem = self._buf
        self._buf = ""
        return rem


class LocalLLMClient:
    """Unified async client for SGLang (/v1/chat/completions) and Ollama native (/api/chat).

    Guarantees Qwen3 thinking mode is explicitly disabled (`enable_thinking=False` for SGLang,
    `think=False` for Ollama native) and validates outbound URL via OutboundGuard.
    """

    def __init__(
        self,
        settings: Settings,
        guard: OutboundGuard,
        *,
        provider: Optional[str] = None,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        model_name: Optional[str] = None,
    ) -> None:
        self.settings = settings
        self.provider = (provider or settings.llm_provider).strip().lower()
        self.base_url = (base_url or settings.llm_base_url).rstrip("/")
        self.api_key = api_key if api_key is not None else settings.llm_api_key
        self.model_name = model_name or settings.llm_model_name
        guard.validate_url(self.base_url)
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=httpx.Timeout(settings.llm_request_timeout_sec, connect=5.0),
            verify=self.base_url.startswith("https://"),
            trust_env=False,
        )

    async def close(self) -> None:
        await self._client.aclose()

    def build_sglang_payload(
        self,
        messages: List[Dict[str, str]],
        max_tokens: int,
        temperature: float = 0.1,
        stream: bool = True,
        json_schema: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "model": self.model_name,
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": temperature,
            "stream": stream,
        }
        if self.provider == "sglang":
            # Explicitly disable Qwen3 thinking mode in SGLang chat template!
            payload["chat_template_kwargs"] = {"enable_thinking": self.settings.llm_enable_thinking}
        elif self.provider == "openai_compat" and not self.settings.llm_enable_thinking:
            # LM Studio / llama.cpp / vLLM OpenAI-compat disables Qwen3/Qwen3.5/Qwen3.6 reasoning cleanly
            payload["reasoning_effort"] = "none"
            payload["chat_template_kwargs"] = {"enable_thinking": False}
        if json_schema is not None:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": "structured_response",
                    "strict": True,
                    "schema": json_schema,
                },
            }
        return payload

    def build_ollama_payload(
        self,
        messages: List[Dict[str, str]],
        max_tokens: int,
        temperature: float = 0.1,
        stream: bool = True,
        json_schema: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        # Native Ollama /api/chat supports explicit `"think": false` + exact `num_ctx`
        payload: Dict[str, Any] = {
            "model": self.model_name,
            "messages": messages,
            "stream": stream,
            "think": self.settings.llm_enable_thinking,
            "options": {
                "num_ctx": self.settings.llm_context_length,
                "num_predict": max_tokens,
                "temperature": temperature,
            },
        }
        if json_schema is not None:
            payload["format"] = json_schema
        return payload

    async def health(self) -> bool:
        try:
            if self.provider == "ollama":
                r = await self._client.get("/api/tags", timeout=3.0)
            else:
                r = await self._client.get("/v1/models", timeout=3.0)
            return r.status_code == 200
        except Exception:
            return False

    async def complete_json(
        self,
        messages: List[Dict[str, str]],
        json_schema: Dict[str, Any],
        max_tokens: int = 256,
    ) -> Dict[str, Any]:
        """Non-streaming structured JSON completion for multi-turn rewrite & CRAG expansion."""
        if self.provider == "ollama":
            payload = self.build_ollama_payload(
                messages, max_tokens=max_tokens, temperature=0.0, stream=False, json_schema=json_schema
            )
            resp = await self._client.post("/api/chat", json=payload)
            resp.raise_for_status()
            raw = resp.json().get("message", {}).get("content", "")
        else:
            payload = self.build_sglang_payload(
                messages, max_tokens=max_tokens, temperature=0.0, stream=False, json_schema=json_schema
            )
            headers = {"Authorization": f"Bearer {self.api_key}"}
            endpoint = "/chat/completions" if self.base_url.endswith("/v1") else "/v1/chat/completions"
            resp = await self._client.post(endpoint, json=payload, headers=headers)
            resp.raise_for_status()
            raw = resp.json()["choices"][0]["message"]["content"]

        cleaned = strip_think_blocks(raw)
        # Extract JSON object defensively if surrounded by fences
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned.strip())
        return json.loads(cleaned)

    async def stream_chat(
        self,
        messages: List[Dict[str, str]],
        max_tokens: Optional[int] = None,
        temperature: float = 0.1,
    ) -> AsyncIterator[Tuple[str, Optional[Dict[str, int]]]]:
        """Yield (text_delta, optional_usage_dict) with <think> blocks stripped on the fly."""
        limit = max_tokens or self.settings.max_output_tokens
        stripper = StreamThinkStripper()

        if self.provider == "ollama":
            payload = self.build_ollama_payload(
                messages, max_tokens=limit, temperature=temperature, stream=True
            )
            async with self._client.stream("POST", "/api/chat", json=payload) as resp:
                resp.raise_for_status()
                async for line in resp.aiter_lines():
                    if not line.strip():
                        continue
                    data = json.loads(line)
                    delta = data.get("message", {}).get("content", "")
                    if delta:
                        clean_delta = stripper.feed(delta)
                        if clean_delta:
                            yield clean_delta, None
                    if data.get("done"):
                        rem = stripper.flush()
                        usage = {
                            "prompt_tokens": int(data.get("prompt_eval_count") or 0),
                            "completion_tokens": int(data.get("eval_count") or 0),
                        }
                        yield rem, usage
                        return
        else:
            payload = self.build_sglang_payload(
                messages, max_tokens=limit, temperature=temperature, stream=True
            )
            payload["stream_options"] = {"include_usage": True}
            headers = {"Authorization": f"Bearer {self.api_key}"}
            endpoint = "/chat/completions" if self.base_url.endswith("/v1") else "/v1/chat/completions"
            async with self._client.stream("POST", endpoint, json=payload, headers=headers) as resp:
                resp.raise_for_status()
                usage_final: Optional[Dict[str, int]] = None
                async for line in resp.aiter_lines():
                    line = line.strip()
                    if not line or not line.startswith("data:"):
                        continue
                    body = line[5:].strip()
                    if body == "[DONE]":
                        break
                    data = json.loads(body)
                    if data.get("usage"):
                        usage_final = {
                            "prompt_tokens": int(data["usage"].get("prompt_tokens") or 0),
                            "completion_tokens": int(data["usage"].get("completion_tokens") or 0),
                        }
                    choices = data.get("choices") or []
                    if choices:
                        delta = choices[0].get("delta", {}).get("content") or ""
                        if delta:
                            clean_delta = stripper.feed(delta)
                            if clean_delta:
                                yield clean_delta, None
                rem = stripper.flush()
                yield rem, usage_final
