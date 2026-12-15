"""Structured JSON logging (secret-scrubbed) and Prometheus metrics registry."""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import datetime, timezone
from typing import Any, Dict

try:
    from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest

    HAS_PROMETHEUS = True
except ImportError:  # pragma: no cover
    HAS_PROMETHEUS = False
    CONTENT_TYPE_LATEST = "text/plain; version=0.0.4"

_SECRET_SCRUB_RE = re.compile(
    r"(?i)(bearer\s+[A-Za-z0-9\-_.]+|access_token=[^;\s]+|password['\"]?\s*[:=]\s*['\"]?[^'\"\s,}]+)"
)


class JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        msg = _SECRET_SCRUB_RE.sub("[REDACTED]", record.getMessage())
        payload: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": msg,
        }
        for key in ("trace_id", "user_id", "latency_ms", "module", "action"):
            val = getattr(record, key, None)
            if val is not None:
                payload[key] = val
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonLogFormatter())
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(getattr(logging, level.upper(), logging.INFO))


class _NoOpMetric:
    def labels(self, *args: Any, **kwargs: Any) -> "_NoOpMetric":
        return self

    def inc(self, amount: float = 1.0) -> None:
        return None

    def observe(self, value: float) -> None:
        return None


if HAS_PROMETHEUS:
    CHAT_REQUESTS_TOTAL = Counter(
        "rag_chat_requests_total",
        "Total RAG chat requests by final outcome and query path",
        ["outcome", "path"],  # outcome: ok|refused|clarify|degraded|error; path: first_turn|multi_turn|crag
    )
    CHAT_TTFT_SECONDS = Histogram(
        "rag_ttft_seconds",
        "Time to first token in seconds segmented by path",
        ["path"],
        buckets=(0.2, 0.5, 1.0, 1.5, 2.5, 3.5, 4.5, 6.0, 10.0, 20.0),
    )
    RETRIEVAL_LATENCY_SECONDS = Histogram(
        "rag_retrieval_latency_seconds",
        "End-to-end retrieval + rerank latency in seconds",
        buckets=(0.05, 0.1, 0.2, 0.4, 0.6, 1.0, 1.5, 2.0, 4.0),
    )
    RERANK_TOP1_SCORE = Histogram(
        "rag_rerank_top1_score",
        "Normalized sigmoid top-1 rerank score distribution",
        buckets=(0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0),
    )
    INGESTION_JOBS_TOTAL = Counter(
        "rag_ingestion_jobs_total",
        "Ingestion job outcomes",
        ["status"],  # ready|failed|dead_letter
    )
    VERIFIER_WARNINGS_TOTAL = Counter(
        "rag_verifier_warnings_total",
        "Post-generation deterministic verifier warning count",
        ["kind"],  # invalid_citation|ungrounded_param|strict_downgrade
    )
    SECURITY_BLOCKS_TOTAL = Counter(
        "rag_security_blocks_total",
        "Blocked security violations",
        ["reason"],
    )
else:  # pragma: no cover
    CHAT_REQUESTS_TOTAL = _NoOpMetric()
    CHAT_TTFT_SECONDS = _NoOpMetric()
    RETRIEVAL_LATENCY_SECONDS = _NoOpMetric()
    RERANK_TOP1_SCORE = _NoOpMetric()
    INGESTION_JOBS_TOTAL = _NoOpMetric()
    VERIFIER_WARNINGS_TOTAL = _NoOpMetric()
    SECURITY_BLOCKS_TOTAL = _NoOpMetric()


def render_prometheus_metrics() -> bytes:
    if HAS_PROMETHEUS:
        return generate_latest()
    return b"# prometheus_client not installed\n"
