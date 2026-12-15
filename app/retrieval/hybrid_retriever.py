"""Permission-enforced hybrid retriever with Rerank threshold gate and Round-Robin multi-model budgeting."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set

logger = logging.getLogger(__name__)

from app.core.auth import UserContext
from app.core.config import SENSITIVITY_RANK, SensitivityLevel, Settings
from app.core.metrics import RERANK_TOP1_SCORE, RETRIEVAL_LATENCY_SECONDS
from app.ingestion.chunker import estimate_tokens
from app.ingestion.safety_extractor import _is_near_duplicate_text
from app.ingestion.tokenizer import ElectricalTokenizer
from app.retrieval.model_client import ModelServiceClient
from app.storage.postgres import PostgresRepository
from app.storage.qdrant_store import QdrantHybridStore


@dataclass
class RetrievalOutcome:
    parents: List[Dict[str, Any]]
    top5_parents_for_eval: List[Dict[str, Any]]
    retrieval_meta: List[Dict[str, Any]]
    rerank_meta: List[Dict[str, Any]]
    top1_score: float
    passed_threshold: bool
    distinct_block_models: List[str]
    max_sensitivity: SensitivityLevel
    referenced_doc_family_ids: List[str]
    latency_ms: int
    doc_meta_map: Dict[str, Dict[str, Any]] = field(default_factory=dict)


def select_parents_round_robin(
    ranked_parents: Sequence[Dict[str, Any]],
    max_parents: int,
    max_context_tokens: int,
    grouped_models: Optional[Sequence[str]] = None,
) -> List[Dict[str, Any]]:
    """Select parent chunks honoring total context token budget.

    When answering across 2-3 ambiguous models, allocates budget round-robin per model
    so no single model monopolizes all context slots.
    """
    if not ranked_parents:
        return []

    if not grouped_models or len(grouped_models) <= 1:
        selected: List[Dict[str, Any]] = []
        used = 0
        for p in ranked_parents:
            tok = int(p.get("token_count") or estimate_tokens(p.get("content", "")))
            if selected and (len(selected) >= max_parents or used + tok > max_context_tokens):
                break
            if not selected and tok > max_context_tokens:
                # Trim single oversized parent safely
                trimmed = dict(p)
                ratio = max_context_tokens / max(1, tok)
                trimmed["content"] = p["content"][: max(200, int(len(p["content"]) * ratio))]
                trimmed["token_count"] = max_context_tokens
                selected.append(trimmed)
                break
            selected.append(p)
            used += tok
        return selected

    # Multi-model grouped mode (2-3 models): fair per-model token quota + round-robin
    num_models = len(grouped_models)
    per_model_budget = max(350, max_context_tokens // num_models)
    buckets: Dict[str, List[Dict[str, Any]]] = {m: [] for m in grouped_models}
    for p in ranked_parents:
        p_models = {m.upper() for m in (p.get("applicable_models") or [])}
        for gm in grouped_models:
            if gm.upper() in p_models:
                buckets[gm].append(p)

    selected = []
    seen_ids: Set[str] = set()
    used_by_model: Dict[str, int] = {m: 0 for m in grouped_models}
    total_used = 0

    for round_idx in range(max(max_parents, 2)):
        progressed = False
        for gm in grouped_models:
            cand_list = buckets.get(gm, [])
            if round_idx >= len(cand_list):
                continue
            cand = cand_list[round_idx]
            pid = cand["parent_id"]
            if pid in seen_ids:
                continue
            tok = int(cand.get("token_count") or estimate_tokens(cand.get("content", "")))
            remaining_model = per_model_budget - used_by_model[gm]
            remaining_total = max_context_tokens - total_used
            allowed_tok = min(remaining_model, remaining_total)
            if allowed_tok < 180:
                continue
            item = dict(cand)
            if tok > allowed_tok:
                ratio = allowed_tok / max(1, tok)
                item["content"] = cand["content"][: max(180, int(len(cand["content"]) * ratio))] + "..."
                item["token_count"] = allowed_tok
                item["truncated_for_multi_model"] = True
                tok = allowed_tok
            selected.append(item)
            seen_ids.add(pid)
            used_by_model[gm] += tok
            total_used += tok
            progressed = True
        if not progressed or total_used >= max_context_tokens:
            break

    return selected


class HybridRetriever:
    """Executes PG whitelist -> Qdrant Hybrid Search -> Rerank -> Threshold Gate -> Parent Expansion."""

    def __init__(
        self,
        settings: Settings,
        pg: PostgresRepository,
        qdrant: QdrantHybridStore,
        model_client: ModelServiceClient,
    ) -> None:
        self.settings = settings
        self.pg = pg
        self.qdrant = qdrant
        self.model_client = model_client
        self.tokenizer = ElectricalTokenizer()

    async def retrieve(
        self,
        user: UserContext,
        query: str,
        filter_models: Optional[Sequence[str]] = None,
        narrow_doc_ids: Optional[Sequence[str]] = None,
        narrow_brands: Optional[Sequence[str]] = None,
        collection_alias: Optional[str] = None,
        dense_only: bool = False,
        enable_rerank: Optional[bool] = None,
    ) -> RetrievalOutcome:
        t0 = time.monotonic()

        # Step 1: Uncached direct PostgreSQL permission whitelist (Single Source of Truth!)
        allowed_doc_ids, _, doc_meta_map = await self.pg.get_allowed_doc_ids_and_families(
            user=user,
            narrow_doc_ids=narrow_doc_ids,
            narrow_brands=narrow_brands,
        )
        if not allowed_doc_ids:
            elapsed = int((time.monotonic() - t0) * 1000)
            return RetrievalOutcome(
                parents=[],
                top5_parents_for_eval=[],
                retrieval_meta=[],
                rerank_meta=[],
                top1_score=0.0,
                passed_threshold=False,
                distinct_block_models=[],
                max_sensitivity=SensitivityLevel.L1_PUBLIC,
                referenced_doc_family_ids=[],
                latency_ms=elapsed,
                doc_meta_map={},
            )

        # Step 2: Encode query (Dense via model-service with auto 'query: ' prefix + Electrical Sparse)
        dense_vec = (await self.model_client.embed([query], input_type="query"))[0]
        sparse_vec = self.tokenizer.encode_sparse(query)

        # Give slightly wider sparse candidate pool when query contains exact fault/terminal codes
        has_code = self.tokenizer.has_electrical_code(query)
        target_alias = collection_alias or self.settings.qdrant_prod_alias
        hits = await self.qdrant.hybrid_search(
            collection_or_alias=target_alias,
            allowed_doc_ids=allowed_doc_ids,
            dense_query=dense_vec,
            sparse_query=sparse_vec,
            filter_models=filter_models,
            dense_limit=20,
            sparse_limit=25 if has_code else 15,
            final_limit=self.settings.rerank_top_k,
            dense_only=dense_only,
        )

        # If strict model filter yielded 0 hits, caller (CRAG) may decide to broaden
        if not hits:
            elapsed = int((time.monotonic() - t0) * 1000)
            return RetrievalOutcome(
                parents=[],
                top5_parents_for_eval=[],
                retrieval_meta=[],
                rerank_meta=[],
                top1_score=0.0,
                passed_threshold=False,
                distinct_block_models=[],
                max_sensitivity=SensitivityLevel.L1_PUBLIC,
                referenced_doc_family_ids=[],
                latency_ms=elapsed,
                doc_meta_map=doc_meta_map,
            )

        retrieval_meta = [
            {
                "doc_id": h["doc_id"],
                "parent_id": h["parent_id"],
                "page_start": h["page_start"],
                "rrf_score": round(h["score"], 4),
                "models": h["applicable_models"],
            }
            for h in hits
        ]

        # Step 3: Cross-Encoder Reranking (with graceful RRF + calibrated dense-cosine fallback if off or still loading!)
        do_rerank = self.settings.enable_rerank if enable_rerank is None else enable_rerank
        rerank_succeeded = False
        reranked_hits: List[Dict[str, Any]] = []
        top1_score = 0.0
        passed = False

        if do_rerank:
            try:
                snippets = [h["snippet"] for h in hits]
                ranked_pairs = await self.model_client.rerank(query, snippets)
                for idx, score in ranked_pairs:
                    item = dict(hits[idx])
                    item["rerank_score"] = score
                    reranked_hits.append(item)
                top1_score = float(reranked_hits[0]["rerank_score"]) if reranked_hits else 0.0
                passed = top1_score >= self.settings.min_rerank_score
                rerank_succeeded = True
            except Exception as exc:
                logger.warning("Reranker unavailable/loading (%s); gracefully falling back to RRF + dense cosine gate", exc)

        if not rerank_succeeded:
            # Preserve Qdrant's Hybrid Dense+Sparse RRF ranking order!
            # NEVER overwrite RRF rank order by sorting purely on dense cosine (that drops exact Sparse keyword hits
            # such as 终端电阻/故障码/端子号). Use true dense cosine ONLY for the off-topic relevance gate!
            reranked_hits = []
            dense_scores: List[float] = []
            for h in hits:
                true_cos = h.get("dense_score")
                if true_cos is not None:
                    dense_scores.append(float(true_cos))
                    score_val = float(true_cos)
                else:
                    score_val = min(1.0, float(h["score"]))
                reranked_hits.append(dict(h, rerank_score=score_val))

            if dense_scores:
                top1_score = max(dense_scores)
                passed = top1_score >= self.settings.effective_min_dense_score
            else:
                top1_score = float(reranked_hits[0]["rerank_score"]) if reranked_hits else 0.0
                passed = bool(reranked_hits)

        RERANK_TOP1_SCORE.observe(top1_score)

        rerank_meta = [
            {
                "doc_id": h["doc_id"],
                "parent_id": h["parent_id"],
                "page_start": h["page_start"],
                "rerank_score": round(float(h["rerank_score"]), 4),
                "models": h["applicable_models"],
            }
            for h in reranked_hits[:8]
        ]

        # Step 4: Deduplicate by parent_id (and collapse same-page text+table duplicates) then hydrate from PG
        ordered_parent_ids: List[str] = []
        parent_scores: Dict[str, float] = {}
        for h in reranked_hits:
            pid = h["parent_id"]
            if pid and pid not in parent_scores:
                ordered_parent_ids.append(pid)
                parent_scores[pid] = float(h["rerank_score"])
            if len(ordered_parent_ids) >= 8:
                break

        parent_map = await self.pg.get_parent_chunks_by_ids(ordered_parent_ids)
        top5_parents: List[Dict[str, Any]] = []
        for pid in ordered_parent_ids:
            if pid not in parent_map:
                continue
            p = dict(parent_map[pid])
            # Secondary defense-in-depth permission check against allowed_doc_ids!
            if p["doc_id"] not in doc_meta_map:
                continue
            # Collapse same-doc same-page near-duplicate text+table parent blocks so distinct pages reach Top-K!
            if any(
                ex["doc_id"] == p["doc_id"]
                and ex["page_start"] == p["page_start"]
                and _is_near_duplicate_text(ex.get("content", ""), p.get("content", ""), threshold=0.45)
                for ex in top5_parents
            ):
                continue
            p["rerank_score"] = parent_scores[pid]
            top5_parents.append(p)
            if len(top5_parents) >= 5:
                break

        # Compute block-level distinct applicable_models for accurate disambiguation counting
        distinct_models: List[str] = []
        max_sens = SensitivityLevel.L1_PUBLIC
        ref_families: List[str] = []

        for p in top5_parents[: max(self.settings.top_k_parents, 3)]:
            for m in p.get("applicable_models") or []:
                if m not in distinct_models:
                    distinct_models.append(m)
            sens = SensitivityLevel(p.get("sensitivity", SensitivityLevel.L1_PUBLIC.value))
            if SENSITIVITY_RANK[sens] > SENSITIVITY_RANK[max_sens]:
                max_sens = sens
            fid = p.get("doc_family_id")
            if fid and fid not in ref_families:
                ref_families.append(fid)

        # Allocate context budget (grouped round-robin if user did not specify model & 2-3 models hit)
        grouped = distinct_models if (not filter_models and 2 <= len(distinct_models) <= 3) else None
        final_parents = select_parents_round_robin(
            ranked_parents=top5_parents,
            max_parents=self.settings.top_k_parents,
            max_context_tokens=self.settings.max_context_tokens,
            grouped_models=grouped,
        )

        elapsed_sec = time.monotonic() - t0
        RETRIEVAL_LATENCY_SECONDS.observe(elapsed_sec)

        return RetrievalOutcome(
            parents=final_parents,
            top5_parents_for_eval=top5_parents,
            retrieval_meta=retrieval_meta,
            rerank_meta=rerank_meta,
            top1_score=top1_score,
            passed_threshold=passed,
            distinct_block_models=distinct_models,
            max_sensitivity=max_sens,
            referenced_doc_family_ids=ref_families,
            latency_ms=int(elapsed_sec * 1000),
            doc_meta_map=doc_meta_map,
        )
