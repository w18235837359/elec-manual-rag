"""Standalone model-service container hosting Embedding & Cross-Encoder Reranker.

Running models in a dedicated single-process container prevents multi-worker rag-app
from duplicating memory/VRAM and enables independent CPU/GPU placement:
  - A-profile : EMBEDDING_DEVICE=cpu, RERANKER_DEVICE=cuda (or dedicated GPU 1)
  - B-profile (RTX 3060 6GB): EMBEDDING_DEVICE=cpu, RERANKER_DEVICE=cpu (0 GB VRAM)
"""

from __future__ import annotations

import asyncio
import logging
import math
import os
import threading
from contextlib import asynccontextmanager
from typing import Any, List, Literal, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

logger = logging.getLogger("model_service")

EMBEDDING_MODEL_NAME = os.getenv("EMBEDDING_MODEL_NAME", "intfloat/multilingual-e5-small")
EMBEDDING_DEVICE = os.getenv("EMBEDDING_DEVICE", "cpu")
RERANKER_MODEL_NAME = os.getenv("RERANKER_MODEL_NAME", "BAAI/bge-reranker-base")
RERANKER_DEVICE = os.getenv("RERANKER_DEVICE", "cpu")
RERANKER_MAX_LENGTH = int(os.getenv("RERANKER_MAX_LENGTH", "512"))
RERANKER_DEFAULT_MAX_DOC_CHARS = int(os.getenv("RERANKER_DEFAULT_MAX_DOC_CHARS", "1800"))
RERANKER_BATCH_SIZE = int(os.getenv("RERANKER_BATCH_SIZE", "32"))
# Overload shedding for 2-vCPU hosts (Little's Law / Netflix concurrency limits):
# Run at most RERANK_MAX_CONCURRENCY Cross-Encoder inference at once to prevent CPU thrashing,
# and cap total in-flight (running + queued) at RERANK_MAX_INFLIGHT; shed excess immediately with HTTP 429.
RERANK_MAX_CONCURRENCY = max(1, int(os.getenv("RERANK_MAX_CONCURRENCY", "1")))
RERANK_MAX_INFLIGHT = max(RERANK_MAX_CONCURRENCY, int(os.getenv("RERANK_MAX_INFLIGHT", "2")))
ENABLE_RERANK = os.getenv("ENABLE_RERANK", "true").lower() in ("1", "true", "yes")
HF_OFFLINE = os.getenv("HF_HUB_OFFLINE", "1") == "1"

_state: dict[str, Any] = {
    "embedder": None,
    "reranker": None,
    "reranker_status": "disabled",
    "reranker_error": None,
    "tokenizer": None,
    "rerank_sem": None,
    "rerank_inflight": 0,
    "rerank_rejected_total": 0,
}


def _needs_e5_prefix(model_name: str) -> bool:
    return "e5" in model_name.lower()


def format_text_for_embedding(text: str, input_type: Literal["query", "passage"], model_name: str) -> str:
    """Apply mandatory 'query: ' / 'passage: ' prefixes for multilingual-e5 models."""
    if _needs_e5_prefix(model_name): # 检查模型是否为E5系列模型，如果是，则根据输入类型添加前缀 防止重复添加
        prefix = "query: " if input_type == "query" else "passage: "
        if not text.startswith(prefix):
            return prefix + text
    return text


def sigmoid(x: float) -> float:
    """数值稳定的 sigmoid 函数，将原始 Cross-Encoder 的 logits 映射到 (0, 1) 之间。"""
    if x >= 0:
        z = math.exp(-x)
        return 1.0 / (1.0 + z)
    z = math.exp(x)
    return z / (1.0 + z)


def _resolve_local_model_dir(model_name: str) -> Optional[str]:
    """如果本地磁盘上完整，返回预先获取的本地模型目录（例如来自 ModelScope）。"""
    safe = model_name.replace("/", "--")
    cand = os.path.join(os.getenv("HF_HOME", "/models/hf_cache"), "local_models", safe)
    if os.path.isfile(os.path.join(cand, "config.json")) and (
        os.path.isfile(os.path.join(cand, "model.safetensors"))
        or os.path.isfile(os.path.join(cand, "pytorch_model.bin"))
    ):
        return cand
    return None


def _load_reranker_background() -> None:
    from sentence_transformers import CrossEncoder

    try:
        local_dir = _resolve_local_model_dir(RERANKER_MODEL_NAME)
        target = local_dir or RERANKER_MODEL_NAME
        logger.info("Background downloading/loading reranker: %s", target)
        reranker = CrossEncoder(
            target,
            device=RERANKER_DEVICE,
            local_files_only=bool(local_dir),
            max_length=RERANKER_MAX_LENGTH,
        )
        _state["reranker"] = reranker
        _state["reranker_status"] = "ready"
        _state["reranker_error"] = None
        logger.info("Reranker ready: %s", target)
    except Exception as exc:
        _state["reranker_status"] = "failed"
        _state["reranker_error"] = str(exc)
        logger.warning("Background reranker load failed (retrieval will fallback to RRF+cosine): %s", exc)


@asynccontextmanager
async def lifespan(_: FastAPI):
    from sentence_transformers import CrossEncoder, SentenceTransformer

    # Always try local cache first (zero network latency when weights are already cached!)
    emb_target = _resolve_local_model_dir(EMBEDDING_MODEL_NAME) or EMBEDDING_MODEL_NAME
    try:
        embedder = SentenceTransformer(
            emb_target,
            device=EMBEDDING_DEVICE,
            local_files_only=True,
        )
    except Exception:
        if HF_OFFLINE:
            raise
        embedder = SentenceTransformer(
            EMBEDDING_MODEL_NAME,
            device=EMBEDDING_DEVICE,
            local_files_only=False,
        )

    _state["embedder"] = embedder # 常驻内存 存进全局变量
    _state["tokenizer"] = getattr(embedder, "tokenizer", None) # 分词器常驻

    if ENABLE_RERANK:
        rr_target = _resolve_local_model_dir(RERANKER_MODEL_NAME) or RERANKER_MODEL_NAME
        try:
            reranker = CrossEncoder(
                rr_target,
                device=RERANKER_DEVICE,
                local_files_only=True,
                max_length=RERANKER_MAX_LENGTH,
            )
            _state["reranker"] = reranker # 有缓存直接装进内存常驻
            _state["reranker_status"] = "ready"
        except Exception as exc:
            if HF_OFFLINE:
                _state["reranker_status"] = "failed"
                _state["reranker_error"] = f"HF_HUB_OFFLINE=1 and cache missing: {exc}"
            else:
                # Non-blocking background download so rag-app boots in seconds instead of hanging!
                _state["reranker_status"] = "loading"
                threading.Thread(target=_load_reranker_background, daemon=True).start()
    else:
        _state["reranker_status"] = "disabled" 
    yield
    _state.clear() # 只要不关机 一直停在这里


app = FastAPI(title="Elec-RAG Model Service", version="1.0.0", lifespan=lifespan)


class EmbedRequest(BaseModel):
    texts: List[str] = Field(..., min_length=1, max_length=256)
    input_type: Literal["query", "passage"] = "passage"


class EmbedResponse(BaseModel):
    model: str
    dim: int
    vectors: List[List[float]]


class RerankRequest(BaseModel):
    query: str = Field(..., min_length=1)
    documents: List[str] = Field(..., min_length=1, max_length=64)
    max_doc_chars: int = Field(default=RERANKER_DEFAULT_MAX_DOC_CHARS, ge=200, le=4000)


class RerankScoreItem(BaseModel):
    index: int
    raw_logit: float
    score: float  # sigmoid normalized to (0, 1)


class RerankResponse(BaseModel):
    model: str
    results: List[RerankScoreItem]


class TokenCountRequest(BaseModel):
    texts: List[str] = Field(..., min_length=1, max_length=256)
    input_type: Literal["query", "passage"] = "passage"


class TokenCountResponse(BaseModel):
    model: str
    counts: List[int]


@app.get("/health")
async def health():
    if _state.get("embedder") is None:
        raise HTTPException(status_code=503, detail="Embedding model not loaded")
    return {
        "status": "ok",
        "embedding_model": EMBEDDING_MODEL_NAME,
        "embedding_device": EMBEDDING_DEVICE,
        "reranker_enabled": ENABLE_RERANK,
        "reranker_status": _state.get("reranker_status", "disabled"),
        "reranker_ready": _state.get("reranker") is not None,
        "reranker_model": RERANKER_MODEL_NAME if ENABLE_RERANK else None,
        "reranker_device": RERANKER_DEVICE if ENABLE_RERANK else None,
        "rerank_inflight": int(_state.get("rerank_inflight") or 0),
        "rerank_max_concurrency": RERANK_MAX_CONCURRENCY,
        "rerank_max_inflight": RERANK_MAX_INFLIGHT,
        "rerank_rejected_total": int(_state.get("rerank_rejected_total") or 0),
    }


@app.post("/v1/embed", response_model=EmbedResponse)
async def embed(req: EmbedRequest):
    embedder = _state.get("embedder")
    if embedder is None:
        raise HTTPException(status_code=503, detail="Embedding model unavailable")
    import torch

    prepared = [format_text_for_embedding(t, req.input_type, EMBEDDING_MODEL_NAME) for t in req.texts]

    def _run_embed():
        with torch.inference_mode():
            return embedder.encode(prepared, normalize_embeddings=True, show_progress_bar=False)

    vecs = await asyncio.to_thread(_run_embed)
    as_list = vecs.tolist()
    return EmbedResponse(
        model=EMBEDDING_MODEL_NAME,
        dim=len(as_list[0]) if as_list else 0, # 维度的向量
        vectors=as_list, # 向量维度列表
    )


@app.post("/v1/rerank", response_model=RerankResponse)
async def rerank(req: RerankRequest):
    reranker = _state.get("reranker")
    if reranker is None:
        raise HTTPException(status_code=503, detail="Reranker model unavailable")

    # Fast load-shedding: never build an unbounded queue on 2-vCPU hosts
    inflight = int(_state.get("rerank_inflight") or 0)
    if inflight >= RERANK_MAX_INFLIGHT:
        _state["rerank_rejected_total"] = int(_state.get("rerank_rejected_total") or 0) + 1
        raise HTTPException(
            status_code=429,
            detail=f"RERANK_OVERLOADED: inflight={inflight} >= max={RERANK_MAX_INFLIGHT}; fallback to RRF fast mode",
        )

    sem = _state.get("rerank_sem")
    if sem is None:
        sem = asyncio.Semaphore(RERANK_MAX_CONCURRENCY)
        _state["rerank_sem"] = sem

    _state["rerank_inflight"] = inflight + 1
    try:
        import torch

        pairs = [(req.query, doc[: req.max_doc_chars]) for doc in req.documents] # 问题 文档
        bs = max(1, min(len(pairs), RERANKER_BATCH_SIZE))

        def _run_rerank():
            # Use Identity activation_fn so sentence-transformers v3+ returns raw logits (avoid double-sigmoid!)
            with torch.inference_mode():
                return reranker.predict(
                    pairs,
                    batch_size=bs,
                    show_progress_bar=False,
                    activation_fn=torch.nn.Identity(),
                )

        async with sem:
            logits = await asyncio.to_thread(_run_rerank)
    finally:
        _state["rerank_inflight"] = max(0, int(_state.get("rerank_inflight") or 1) - 1)

    items = [
        RerankScoreItem(index=i, raw_logit=float(val), score=sigmoid(float(val)))
        for i, val in enumerate(logits)
    ] # 原始下表 原始分数
    items.sort(key=lambda item: item.score, reverse=True) # 归一化后的分数从高到低
    return RerankResponse(model=RERANKER_MODEL_NAME, results=items)


@app.post("/v1/count_tokens", response_model=TokenCountResponse)
async def count_tokens(req: TokenCountRequest):
    tokenizer = _state.get("tokenizer")
    counts: List[int] = []
    for text in req.texts:
        prepared = format_text_for_embedding(text, req.input_type, EMBEDDING_MODEL_NAME)
        if tokenizer is not None:
            ids = tokenizer.encode(prepared, add_special_tokens=True)
            counts.append(len(ids))
        else:
            counts.append(max(1, int(len(prepared) * 0.75)))
    return TokenCountResponse(model=EMBEDDING_MODEL_NAME, counts=counts)
