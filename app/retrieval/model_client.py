"""Async HTTP client for the standalone model-service (Embedding, Reranker, and Token Counter)."""

from __future__ import annotations

from typing import Dict, List, Literal, Tuple

import httpx

from app.core.config import Settings
from app.core.security import OutboundGuard


class ModelServiceClient:
    """Talks to the isolated model-service container over backend_net."""

    def __init__(self, settings: Settings, guard: OutboundGuard) -> None:
        self.base_url = settings.model_service_url.rstrip("/")
        guard.validate_url(self.base_url)
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=60.0,
            verify=self.base_url.startswith("https://"),
            trust_env=False,
        )

    async def close(self) -> None:
        await self._client.aclose()

    async def health(self) -> Dict[str, str]:
        resp = await self._client.get("/health", timeout=5.0)
        resp.raise_for_status()
        return resp.json()

    async def embed(
        self, texts: List[str], input_type: Literal["query", "passage"] = "passage"
    ) -> List[List[float]]:
        if not texts:
            return []
        all_vectors: List[List[float]] = []
        for i in range(0, len(texts), 128):
            batch = texts[i : i + 128]
            resp = await self._client.post(
                "/v1/embed",
                json={"texts": batch, "input_type": input_type},
            )
            resp.raise_for_status()
            all_vectors.extend(resp.json()["vectors"])
        return all_vectors

    async def rerank(self, query: str, documents: List[str]) -> List[Tuple[int, float]]:
        """Return list of (original_doc_index, sigmoid_score) sorted descending by score."""
        resp = await self._client.post(
            "/v1/rerank",
            json={"query": query, "documents": documents},
        )
        resp.raise_for_status()
        return [(int(r["index"]), float(r["score"])) for r in resp.json()["results"]]

    async def count_tokens(
        self, texts: List[str], input_type: Literal["query", "passage"] = "passage"
    ) -> List[int]:
        if not texts:
            return []
        all_counts: List[int] = []
        for i in range(0, len(texts), 128):
            batch = texts[i : i + 128]
            resp = await self._client.post(
                "/v1/count_tokens",
                json={"texts": batch, "input_type": input_type},
            )
            resp.raise_for_status()
            all_counts.extend(int(c) for c in resp.json()["counts"])
        return all_counts
