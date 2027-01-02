"""Qdrant 向量存储：基于“稠密向量 + 稀疏向量（使用 IDF 修饰符）+ RRF（倒数排名融合）+ 别名切换”机制构建的不可变索引。"""

from __future__ import annotations

import math
import uuid
from typing import Any, Dict, List, Optional, Sequence, Tuple

from app.core.config import ELEC_RAG_NAMESPACE, Settings
from app.core.security import OutboundGuard

try:
    from qdrant_client import AsyncQdrantClient, models as qmodels

    HAS_QDRANT = True
except ImportError:  # pragma: no cover
    HAS_QDRANT = False
    AsyncQdrantClient = Any  # type: ignore[misc,assignment]
    qmodels = Any  # type: ignore[misc,assignment]


def deterministic_point_id(doc_id: str, chunk_index: int) -> str:
    """Deterministic UUIDv5 using project-dedicated namespace for idempotent upserts."""
    return str(uuid.uuid5(ELEC_RAG_NAMESPACE, f"{doc_id}:{chunk_index}"))


class QdrantHybridStore:
    """Manages independent Prod & Baseline Qdrant collections via aliases.

    Key security invariant:
    - Qdrant stores ONLY immutable chunk attributes (no is_active/sensitivity/departments).
    - Every query MUST supply server-computed `allowed_doc_ids` from PostgreSQL.
    """

    DENSE_NAME = "dense"
    SPARSE_NAME = "sparse_bm25"

    def __init__(self, settings: Settings, guard: OutboundGuard) -> None:
        self.settings = settings
        guard.validate_url(settings.qdrant_url)
        self.client: Optional[AsyncQdrantClient] = None

    async def open(self) -> None:
        if not HAS_QDRANT:
            raise RuntimeError("qdrant-client is required to connect to Qdrant.")
        self.client = AsyncQdrantClient(
            url=self.settings.qdrant_url,
            api_key=self.settings.qdrant_api_key,
            timeout=15.0,
            check_compatibility=False,
        )

    async def close(self) -> None:
        if self.client is not None:
            await self.client.close()
            self.client = None

    async def ping(self) -> bool:
        assert self.client is not None
        await self.client.get_collections()
        return True

    async def ensure_collection_and_alias(
        self, alias_name: str, physical_collection_name: Optional[str] = None
    ) -> str:
        """Create physical collection with Dense + Sparse(IDF) vectors and attach alias if absent."""
        assert self.client is not None
        target = physical_collection_name or f"{alias_name}_v1"
        exists = await self.client.collection_exists(target)
        if not exists:
            try:
                await self.client.create_collection(
                    collection_name=target,
                    vectors_config={
                        self.DENSE_NAME: qmodels.VectorParams(
                            size=self.settings.embedding_dim,
                            distance=qmodels.Distance.COSINE,
                        )
                    },
                    sparse_vectors_config={
                        self.SPARSE_NAME: qmodels.SparseVectorParams(
                            modifier=qmodels.Modifier.IDF,
                        )
                    },
                )
            except Exception as exc:
                # Tolerate multi-worker startup race (409 Conflict: collection already exists)
                if "already exists" not in str(exc).lower() and "409" not in str(exc):
                    raise
            # Create payload indexes for fast immutable filtering
            for field_name in ("doc_id", "brand", "applicable_models", "chunk_type"):
                try:
                    await self.client.create_payload_index(
                        collection_name=target,
                        field_name=field_name,
                        field_schema=qmodels.PayloadSchemaType.KEYWORD,
                    )
                except Exception:
                    pass

        # Ensure alias exists
        aliases = await self.client.get_aliases()
        existing_aliases = {a.alias_name for a in aliases.aliases}
        if alias_name not in existing_aliases:
            try:
                await self.client.update_collection_aliases(
                    change_aliases_operations=[
                        qmodels.CreateAliasOperation(
                            create_alias=qmodels.CreateAlias(
                                collection_name=target,
                                alias_name=alias_name,
                            )
                        )
                    ]
                )
            except Exception as exc:
                if "already exists" not in str(exc).lower() and "409" not in str(exc):
                    raise
        return target

    async def swap_alias(self, alias_name: str, new_physical_collection: str) -> None:
        """Zero-downtime blue/green alias swap after reindexing from PostgreSQL child_chunks."""
        assert self.client is not None
        await self.client.update_collection_aliases(
            change_aliases_operations=[
                qmodels.DeleteAliasOperation(
                    delete_alias=qmodels.DeleteAlias(alias_name=alias_name)
                ),
                qmodels.CreateAliasOperation(
                    create_alias=qmodels.CreateAlias(
                        collection_name=new_physical_collection,
                        alias_name=alias_name,
                    )
                ),
            ]
        )

    async def upsert_chunks(
        self,
        collection_or_alias: str,
        doc_id: str,
        brand: str,
        chunks: Sequence[Dict[str, Any]],
        dense_vectors: Sequence[List[float]],
        sparse_vectors: Sequence[Tuple[List[int], List[float]]],
    ) -> int:
        """Idempotently upsert chunk vectors with immutable payload only."""
        assert self.client is not None
        points: List[Any] = []
        for chunk, dense_vec, (sp_idx, sp_val) in zip(chunks, dense_vectors, sparse_vectors):
            pid = deterministic_point_id(doc_id, int(chunk["chunk_index"]))
            points.append(
                qmodels.PointStruct(
                    id=pid,
                    vector={
                        self.DENSE_NAME: dense_vec,
                        self.SPARSE_NAME: qmodels.SparseVector(indices=sp_idx, values=sp_val),
                    },
                    payload={
                        # Strictly immutable attributes only!
                        "doc_id": doc_id,
                        "chunk_id": chunk["chunk_id"],
                        "parent_id": chunk["parent_id"],
                        "brand": brand,
                        "applicable_models": chunk.get("applicable_models", []),
                        "chunk_type": chunk.get("chunk_type", "text"),
                        "source_modality": chunk.get("source_modality", "native"),
                        "page_start": int(chunk["page_start"]),
                        "page_end": int(chunk["page_end"]),
                        "has_safety_warning": bool(chunk.get("has_safety_warning", False)),
                        "snippet": chunk["content"][:400],
                    },
                )
            )
        if not points:
            return 0
        # Upsert in clean batches of 128
        for i in range(0, len(points), 128):
            await self.client.upsert(
                collection_name=collection_or_alias,
                points=points[i : i + 128],
                wait=True,
            )
        return len(points)

    async def delete_by_doc_id(self, collection_or_alias: str, doc_id: str) -> None:
        assert self.client is not None
        await self.client.delete(
            collection_name=collection_or_alias,
            points_selector=qmodels.FilterSelector(
                filter=qmodels.Filter(
                    must=[
                        qmodels.FieldCondition(
                            key="doc_id", match=qmodels.MatchValue(value=doc_id)
                        )
                    ]
                )
            ),
            wait=True,
        )

    async def count_by_doc_id(self, collection_or_alias: str, doc_id: str) -> int:
        """Return exact Qdrant point count for a single doc_id (used by bidirectional reconciler)."""
        assert self.client is not None
        res = await self.client.count(
            collection_name=collection_or_alias,
            count_filter=qmodels.Filter(
                must=[
                    qmodels.FieldCondition(
                        key="doc_id", match=qmodels.MatchValue(value=doc_id)
                    )
                ]
            ),
            exact=True,
        )
        return int(getattr(res, "count", 0) or 0)

    async def hybrid_search(
        self,
        collection_or_alias: str,
        allowed_doc_ids: Sequence[str],
        dense_query: List[float],
        sparse_query: Tuple[List[int], List[float]],
        filter_models: Optional[Sequence[str]] = None,
        dense_limit: int = 20,
        sparse_limit: int = 20,
        final_limit: int = 15,
        dense_only: bool = False,
    ) -> List[Dict[str, Any]]:
        """Execute hybrid Dense + Electrical Sparse(IDF) search with mandatory PG doc_id whitelist."""
        if not allowed_doc_ids:
            return []
        assert self.client is not None

        must_conditions: List[Any] = [
            qmodels.FieldCondition(
                key="doc_id",
                match=qmodels.MatchAny(any=list(allowed_doc_ids)),
            )
        ]
        if filter_models:
            must_conditions.append(
                qmodels.FieldCondition(
                    key="applicable_models",
                    match=qmodels.MatchAny(any=list(filter_models)),
                )
            )

        q_filter = qmodels.Filter(must=must_conditions)

        if dense_only or not sparse_query[0]:
            resp = await self.client.query_points(
                collection_name=collection_or_alias,
                query=dense_query,
                using=self.DENSE_NAME,
                query_filter=q_filter,
                limit=final_limit,
                with_payload=True,
                with_vectors=[self.DENSE_NAME],
            )
        else:
            sp_idx, sp_val = sparse_query # 拆除词编号 和权重
            resp = await self.client.query_points(
                collection_name=collection_or_alias,
                prefetch=[
                    qmodels.Prefetch(
                        query=dense_query,
                        using=self.DENSE_NAME,
                        filter=q_filter,
                        limit=dense_limit,
                    ),
                    qmodels.Prefetch(
                        query=qmodels.SparseVector(indices=sp_idx, values=sp_val),
                        using=self.SPARSE_NAME,
                        filter=q_filter,
                        limit=sparse_limit,
                    ),
                ],
                query=qmodels.FusionQuery(fusion=qmodels.Fusion.RRF), # RRF倒数排名融合
                limit=final_limit,
                with_payload=True, # 元数据
                with_vectors=[self.DENSE_NAME], # 文档的稠密向量
            )
        # 计算余弦相似度 防止RRF把稠密向量的相关性给冲掉了 精排模型没开或者报错 Qdrant融合用完就丢 所以这里还得算一次
        q_norm = math.sqrt(sum(v * v for v in dense_query)) or 1.0 
        hits: List[Dict[str, Any]] = []
        for pt in resp.points: 
            payload = pt.payload or {}
            # Compute true dense cosine similarity so relevance gating works even when Reranker is off
            dense_cos: Optional[float] = None
            raw_vec = getattr(pt, "vector", None)
            cand_vec = raw_vec.get(self.DENSE_NAME) if isinstance(raw_vec, dict) else (raw_vec if isinstance(raw_vec, list) else None)
            if cand_vec and len(cand_vec) == len(dense_query):
                c_norm = math.sqrt(sum(v * v for v in cand_vec)) or 1.0
                dense_cos = sum(a * b for a, b in zip(dense_query, cand_vec)) / (q_norm * c_norm)
            elif dense_only or not sparse_query[0]:
                dense_cos = float(pt.score)

            hits.append(
                {
                    "point_id": str(pt.id),
                    "score": float(pt.score),
                    "dense_score": round(float(dense_cos), 4) if dense_cos is not None else None,
                    "doc_id": payload.get("doc_id", ""),
                    "chunk_id": payload.get("chunk_id", ""),
                    "parent_id": payload.get("parent_id", ""),
                    "brand": payload.get("brand", ""),
                    "applicable_models": payload.get("applicable_models", []),
                    "chunk_type": payload.get("chunk_type", "text"),
                    "page_start": payload.get("page_start", 1),
                    "page_end": payload.get("page_end", 1),
                    "has_safety_warning": bool(payload.get("has_safety_warning", False)),
                    "snippet": payload.get("snippet", ""),
                }
            )
        return hits
