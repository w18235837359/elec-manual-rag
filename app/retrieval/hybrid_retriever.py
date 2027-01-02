"""具备权限管控的混合检索器，集成重排序（Rerank）阈值门控，并采用轮询（Round-Robin）式多模型资源分配机制。"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set

logger = logging.getLogger(__name__)

# 目录页（TOC）识别特征：密集的省略号/点状引导线接页码，或“目录”页含大量章节页码条目
_TOC_DOT_LEADER_RE = re.compile(r"(?:\.{4,}|·{4,}|…{2,}|_{4,})\s*\d{1,4}")
_TOC_HEADER_RE = re.compile(r"(?:^|\n)\s*(?:目\s*录|contents|table\s+of\s+contents)\b", re.IGNORECASE)
_TOC_SECTION_PAGE_RE = re.compile(r"(?:第\s*\d+\s*章|\d+\.\d+(?:\.\d+)?)\s*[^\n]{2,40}\s+\d{1,4}\s*(?:\n|$)")


def is_toc_snippet(text: str) -> bool:
    """判断切片是否为 PDF 目录页（避免目录页因堆满高频词骗过精排阈值）。"""
    if not text:
        return False
    if len(_TOC_DOT_LEADER_RE.findall(text)) >= 3:
        return True
    if _TOC_HEADER_RE.search(text[:200]) and len(_TOC_SECTION_PAGE_RE.findall(text)) >= 4:
        return True
    return False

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
    fast_mode: bool = False
    fast_mode_reason: str = ""


def select_parents_round_robin(
    ranked_parents: Sequence[Dict[str, Any]],
    max_parents: int,
    max_context_tokens: int,
    grouped_models: Optional[Sequence[str]] = None,
) -> List[Dict[str, Any]]:
    """选择父块时要考虑总的上下文令牌预算。

在回答涉及2-3个有歧义的模型时，按轮流方式分配每个模型的预算，这样就不会有单个模型占用所有的上下文位置。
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
                ratio = max_context_tokens / max(1, tok) # 能保留多少进行缩放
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
                item["raw_content_for_hash"] = cand["content"]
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
        cloud_egress_only: bool = False,
    ) -> RetrievalOutcome:
        t0 = time.monotonic()

        # Step 1: Uncached direct PostgreSQL permission whitelist (Single Source of Truth!)
        allowed_doc_ids, _, doc_meta_map = await self.pg.get_allowed_doc_ids_and_families(
            user=user,
            narrow_doc_ids=narrow_doc_ids,
            narrow_brands=narrow_brands,
            cloud_egress_only=cloud_egress_only,
        )#查PG库
        if not allowed_doc_ids:# 没有直接返回最高密级和耗时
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
        # 计算出dense语义向量和spars关键词向量

        # 当查询包含精确的故障/终端代码时，提供稍微更宽的稀疏候选池 RRF融合
        has_code = self.tokenizer.has_electrical_code(query) # 检查查询是否包含电气代码
        target_alias = collection_alias or self.settings.qdrant_prod_alias # 目标集合别名
        is_multi_model_compare = bool(filter_models and 2 <= len(filter_models) <= 3) # 是否进行多型号对比

        if is_multi_model_compare and filter_models:
            # 显式多型号对比（2~3个型号）：按型号并行子检索，防止单个高分文档霸占全部候选池！
            per_model_final = max(5, self.settings.rerank_top_k // len(filter_models)) # 每个型号的最终候选数 至少5条
            sub_results = await asyncio.gather(
                *(
                    self.qdrant.hybrid_search(
                        collection_or_alias=target_alias,
                        allowed_doc_ids=allowed_doc_ids,
                        dense_query=dense_vec,
                        sparse_query=sparse_vec,
                        filter_models=[m],# 只锁定这1个型号的文档，避免被其他型号的高分文档挤出Top-K
                        dense_limit=15,# 每个型号的dense候选数
                        sparse_limit=18 if has_code else 12,
                        final_limit=per_model_final,
                        dense_only=dense_only,
                    )
                    for m in filter_models
                )
            ) 
            hits: List[Dict[str, Any]] = [] # 最终候选结果
            seen_point_ids: Set[str] = set() # 避免不同型号的重复文档被重复加入候选池
            for sub_hits in sub_results:
                for h in sub_hits:
                    pt_id = str(h.get("point_id") or "")
                    if pt_id and pt_id in seen_point_ids: # 避免存在二次添加
                        continue
                    if pt_id:
                        seen_point_ids.add(pt_id)
                    hits.append(h)
        else:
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
            ) # 单型号或未指定型号时，直接按整体候选池检索

        # 过滤 PDF 目录页切片，防止目录页凭高频关键词骗过精排阈值造成张冠李戴
        if hits:
            non_toc_hits = [h for h in hits if not is_toc_snippet(str(h.get("snippet") or ""))]
            if len(non_toc_hits) < len(hits):
                logger.info(
                    "Filtered %d TOC snippet(s) before rerank (remaining=%d)",
                    len(hits) - len(non_toc_hits),
                    len(non_toc_hits),
                )
            hits = non_toc_hits

        # 如果严格的模型过滤没有结果，调用者（CRAG）可能会决定放宽条件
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

        # Step 3:精排（支持 2 核过载 HTTP 429 快速降级至 RRF 快速模式，避免无界排队雪崩）
        do_rerank = self.settings.enable_rerank if enable_rerank is None else enable_rerank
        rerank_succeeded = False
        fast_mode = False
        fast_mode_reason = ""
        reranked_hits: List[Dict[str, Any]] = []
        top1_score = 0.0
        passed = False

        if do_rerank:
            try:
                snippets = [h["snippet"] for h in hits] # 取出候选块的 snippet 文本
                ranked_pairs = await self.model_client.rerank(query, snippets)
                for idx, score in ranked_pairs: 
                    item = dict(hits[idx])
                    item["rerank_score"] = score
                    reranked_hits.append(item) # 精排后的候选列表
                top1_score = float(reranked_hits[0]["rerank_score"]) if reranked_hits else 0.0
                passed = top1_score >= self.settings.min_rerank_score
                rerank_succeeded = True
            except Exception as exc:
                fast_mode = True
                err_txt = str(exc)
                is_overload = "429" in err_txt or "RERANK_OVERLOADED" in err_txt
                fast_mode_reason = "RERANK_OVERLOAD_FAST_MODE" if is_overload else "RERANK_UNAVAILABLE_FAST_MODE"
                logger.warning(
                    "Reranker shed/unavailable (%s); switching immediately to RRF fast mode (%s)",
                    exc,
                    fast_mode_reason,
                )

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

        RERANK_TOP1_SCORE.observe(top1_score) # 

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

        # Step 4:按 parent_id 去重（并合并同页文本+表格的重复部分），然后从 PG 中填充数据
        ordered_parent_ids: List[str] = []
        parent_scores: Dict[str, float] = {}

        if is_multi_model_compare and filter_models:
            # 多型号对比时，先为每个目标型号保底保留精排前 2 个父块，避免被单个高分型号挤出 Top-5
            per_model_picked: Dict[str, int] = {m.upper(): 0 for m in filter_models} 
            for h in reranked_hits:# 第一轮扫描后 发保底名额
                pid = h["parent_id"]
                if not pid or pid in parent_scores:
                    continue # 已经收到过这个父块 跳过
                h_models = {str(m).upper() for m in (h.get("applicable_models") or [])} # 取出这条命中的适用型号集合
                matched_targets = [tm for tm in per_model_picked if tm in h_models and per_model_picked[tm] < 2] # 命中哪些没有满2个的型号
                if matched_targets:
                    ordered_parent_ids.append(pid)# 立刻收录这个父块ID
                    parent_scores[pid] = float(h["rerank_score"])
                    for tm in matched_targets:
                        per_model_picked[tm] += 1 # 对应型号已收数+1
            for h in reranked_hits:# 保底发完 不够12个 按精排分补满12个
                pid = h["parent_id"]
                if pid and pid not in parent_scores:
                    ordered_parent_ids.append(pid)
                    parent_scores[pid] = float(h["rerank_score"])
                if len(ordered_parent_ids) >= 12:
                    break
        else: # 常规型号(单型号/无型号) 只取前8个不重复父块
            for h in reranked_hits:
                pid = h["parent_id"]
                if pid and pid not in parent_scores:
                    ordered_parent_ids.append(pid)
                    parent_scores[pid] = float(h["rerank_score"])
                if len(ordered_parent_ids) >= 8:
                    break

        parent_map = await self.pg.get_parent_chunks_by_ids(ordered_parent_ids) # 从PG中获取父块数据
        candidate_limit = 9 if is_multi_model_compare else 5# 多型号 对比最多留9个候选父块
        top5_parents: List[Dict[str, Any]] = []
        for pid in ordered_parent_ids:
            if pid not in parent_map:
                continue
            p = dict(parent_map[pid])
            # 针对 allowed_doc_ids 的二次防御性权限检查！
            if p["doc_id"] not in doc_meta_map: # 文档元数据
                continue
            # 合并相同文档、同一页的近似重复文本+表格父块，这样不同页面就能达到Top-K！
            if any(
                ex["doc_id"] == p["doc_id"] # 同一本手册
                and ex["page_start"] == p["page_start"] # 同一页
                and _is_near_duplicate_text(ex.get("content", ""), p.get("content", ""), threshold=0.45) # 文字相似度》=45%
                for ex in top5_parents
            ):
                continue # 同一页的近似重复文本父块已经收录过了，跳过
            p["rerank_score"] = parent_scores[pid] # 记录精排分数
            top5_parents.append(p) # 收录父块
            if len(top5_parents) >= candidate_limit:
                break # 达到候选数量上限，停止收录

        # 计算区块级别的不同 applicable_models 以准确统计歧义
        distinct_models: List[str] = [] # 覆盖了哪些不重复的型号
        max_sens = SensitivityLevel.L1_PUBLIC # 最高密级
        ref_families: List[str] = [] # 参考了哪些文档族ID

        for p in top5_parents[: max(self.settings.top_k_parents, 3)]:  # 只统计最终候选父块的前几个
            for m in p.get("applicable_models") or []: # 统计适用型号
                if m not in distinct_models: 
                    distinct_models.append(m) # 只收录不重复的型号
            sens = SensitivityLevel(p.get("sensitivity", SensitivityLevel.L1_PUBLIC.value)) # 取出父块的密级
            if SENSITIVITY_RANK[sens] > SENSITIVITY_RANK[max_sens]: 
                max_sens = sens# 如果当前父块的密级高于已记录的最高密级，则更新最高密级
            fid = p.get("doc_family_id")
            if fid and fid not in ref_families:
                ref_families.append(fid) #

        # 分配上下文预算（显式对比 2-3 个型号，或未指定型号但命中 2-3 个型号时，均按型号轮询公平分配）
        if filter_models and 2 <= len(filter_models) <= 3:
            grouped: Optional[List[str]] = list(filter_models)
        elif not filter_models and 2 <= len(distinct_models) <= 3:
            grouped = distinct_models
        else:
            grouped = None
        final_parents = select_parents_round_robin(
            ranked_parents=top5_parents,
            max_parents=self.settings.top_k_parents,
            max_context_tokens=self.settings.max_context_tokens,
            grouped_models=grouped,
        ) # 平均上下文长度

        elapsed_sec = time.monotonic() - t0
        RETRIEVAL_LATENCY_SECONDS.observe(elapsed_sec)

        return RetrievalOutcome(
            parents=final_parents, # 最终选出的父块列表
            top5_parents_for_eval=top5_parents[:5], # 用于评估的前5个父块
            retrieval_meta=retrieval_meta, # 检索元数据
            rerank_meta=rerank_meta, # 精排元数据
            top1_score=top1_score, # 精排的最高分数
            passed_threshold=passed, # 是否通过阈值门控
            distinct_block_models=distinct_models, # 不同的适用型号
            max_sensitivity=max_sens,# 最高密级
            referenced_doc_family_ids=ref_families, # 参考的文档族ID列表
            latency_ms=int(elapsed_sec * 1000), #   延迟毫秒数
            doc_meta_map=doc_meta_map, #  文档元数据映射
            fast_mode=fast_mode,
            fast_mode_reason=fast_mode_reason,
        )
