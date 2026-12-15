"""Isolated internal Prometheus metrics app listening on port 9090 (never exposed on business port 8000)."""

from __future__ import annotations

import hmac
from fastapi import FastAPI, Header, HTTPException, Response

from app.core.config import get_settings
from app.core.metrics import CONTENT_TYPE_LATEST, render_prometheus_metrics

metrics_app = FastAPI(title="Elec-RAG Internal Metrics", docs_url=None, redoc_url=None)


@metrics_app.get("/metrics")
async def scrape_metrics(authorization: str = Header(default="")):
    settings = get_settings()
    expected = f"Bearer {settings.metrics_bearer_token}"
    if not hmac.compare_digest(authorization, expected):
        raise HTTPException(status_code=401, detail="Unauthorized metrics scrape")
    return Response(content=render_prometheus_metrics(), media_type=CONTENT_TYPE_LATEST)
