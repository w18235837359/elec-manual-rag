"""End-to-end online RAG orchestrator: RBAC, CRAG, dual-source pinned warnings, PG concurrency gate, SSE & Trace."""

from __future__ import annotations

import json
import logging
import os
import time
import uuid
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Dict, List, Optional, Sequence

from app.core.auth import (
    UserContext,
    assert_can_query_business_rag,
    filter_history_messages_by_access,
)
from app.core.config import SensitivityLevel, Settings
from app.core.metrics import (
    CHAT_REQUESTS_TOTAL,
    CHAT_TTFT_SECONDS,
    SECURITY_BLOCKS_TOTAL,
    VERIFIER_WARNINGS_TOTAL,
)
from app.core.security import FieldCipher, OutboundGuard
from app.generation.llm_client import LocalLLMClient
from app.generation.prompts import build_budgeted_messages, format_citations_and_context
from app.generation.query_processor import QueryProcessor
from app.generation.verifier import DeterministicVerifier
from app.ingestion.model_matcher import ModelMatcher
from app.ingestion.multimodal import (
    VLM_CHAT_PHOTO_PROMPT,
    DisabledVlmProvider,
    NoopOcrProvider,
    build_ocr_provider,
    build_vlm_provider,
    partition_chunks_for_rag,
    recognize_page_with_timeout_and_cache,
)
from app.ingestion.safety_extractor import SafetyWarningRecord, build_pinned_safety_warnings
from app.retrieval.hybrid_retriever import HybridRetriever, RetrievalOutcome
from app.storage.postgres import ConcurrencyQueueTimeoutError, PostgresRepository

logger = logging.getLogger(__name__)


def format_sse(event: str, data: Dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


def decode_and_validate_chat_image(image_base64: str, max_bytes: int = 4 * 1024 * 1024) -> bytes:
    """Strictly decode base64 chat image and verify PNG/JPEG/WebP magic header (anti-XSS/polyglot)."""
    import base64

    raw_b64 = (image_base64 or "").strip()
    if "," in raw_b64 and raw_b64.lower().startswith("data:image/"):
        raw_b64 = raw_b64.split(",", 1)[1]
    try:
        data = base64.b64decode(raw_b64, validate=True)
    except Exception as exc:
        raise ValueError("上传图片不是有效的 Base64 编码。") from exc
    if not data or len(data) > max_bytes:
        raise ValueError("上传图片为空或超过 4 MB 上限。")
    is_png = data.startswith(b"\x89PNG\r\n\x1a\n")
    is_jpeg = data.startswith(b"\xff\xd8\xff")
    is_webp = len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    if not (is_png or is_jpeg or is_webp):
        raise ValueError("仅支持 PNG、JPEG 或 WebP 格式的现场图片。")
    return data


class RagOrchestrator:
    """Coordinates full online Q&A pipeline with strict security, safety warnings, and degradation."""

    def __init__(
        self,
        settings: Settings,
        pg: PostgresRepository,
        retriever: HybridRetriever,
        llm: LocalLLMClient,
        cipher: FieldCipher,
    ) -> None:
        self.settings = settings
        self.pg = pg
        self.retriever = retriever
        self.llm = llm
        self.cipher = cipher
        self.query_processor = QueryProcessor(llm)
        self.verifier = DeterministicVerifier()
        self._guard = OutboundGuard.from_settings(settings)

    async def _analyze_chat_image(self, image_base64: str) -> Dict[str, Any]:
        """Extract retrieval hints via OCR + VLM hybrid (OCR locks exact codes, VLM understands layout)."""
        img_bytes = decode_and_validate_chat_image(image_base64)
        ocr = build_ocr_provider(self.settings, self._guard)
        vlm = build_vlm_provider(self.settings, self._guard)

        ocr_text = ""
        ocr_conf = 0.0
        ocr_engine = ""
        if not isinstance(ocr, NoopOcrProvider):
            try:
                res = await recognize_page_with_timeout_and_cache(
                    ocr,
                    img_bytes,
                    confidence_threshold=self.settings.ocr_confidence_threshold,
                )
                if res.text:
                    ocr_text = res.text[:350]
                    ocr_conf = res.confidence
                    ocr_engine = res.engine
            except Exception as exc:
                logger.warning("Chat image OCR step failed gracefully: %s", exc)

        if not isinstance(vlm, DisabledVlmProvider):
            ctx_hint = (
                f"现场故障排查实拍照片；OCR已精准识别出图中文字：{ocr_text}"
                if ocr_text
                else "现场故障排查实拍照片"
            )
            try:
                cap = await vlm.caption_diagram(
                    image_bytes=img_bytes,
                    doc_id="chat_upload",
                    pdf_page_index=1,
                    diagram_index=0,
                    context_hint=ctx_hint,
                    prompt_override=VLM_CHAT_PHOTO_PROMPT,
                )
                if ocr_text:
                    return {
                        "status": "ocr_vlm_hybrid",
                        "engine": f"{ocr_engine} + {cap.vlm_model}",
                        "confidence": ocr_conf,
                        "extracted_hint": f"{cap.caption_text}\n[OCR精确文字] {ocr_text}",
                    }
                return {
                    "status": "vlm_ok",
                    "engine": cap.vlm_model,
                    "extracted_hint": cap.caption_text[:500],
                }
            except Exception as exc:
                logger.warning("Chat image VLM analysis failed gracefully: %s", exc)
                if ocr_text:
                    return {
                        "status": "ocr_ok",
                        "engine": ocr_engine,
                        "confidence": ocr_conf,
                        "extracted_hint": ocr_text,
                    }
                return {
                    "status": "vlm_error",
                    "engine": getattr(vlm, "model_name", "vlm"),
                    "extracted_hint": "",
                    "message": f"本地视觉模型识图调用异常（{exc}），已按您的文字描述完成检索。",
                }

        if ocr_text:
            return {
                "status": "ocr_ok",
                "engine": ocr_engine,
                "confidence": ocr_conf,
                "extracted_hint": ocr_text,
            }

        return {
            "status": "unconfigured",
            "engine": "none",
            "extracted_hint": "",
            "message": "已接收现场图片；当前未启用本地 OCR/VLM 引擎，已按您的文字描述完成检索。",
        }

    async def stream_answer(
        self,
        user: UserContext,
        query: str,
        session_id: Optional[str] = None,
        selected_brands: Optional[Sequence[str]] = None,
        selected_models: Optional[Sequence[str]] = None,
        narrow_doc_ids: Optional[Sequence[str]] = None,
        verification_mode: Optional[str] = None,
        image_base64: Optional[str] = None,
    ) -> AsyncIterator[str]:
        """Yield SSE formatted events adhering to TDD v2.2 contract."""
        assert_can_query_business_rag(user)

        t_start = time.monotonic()
        trace_id = str(uuid.uuid4())
        trace_created_at = datetime.now(timezone.utc)
        v_mode = verification_mode or self.settings.verification_mode
        worker_pid = str(os.getpid())

        # Ensure session exists (owned by current user)
        if not session_id:
            sess = await self.pg.create_session(
                user_id=user.user_id,
                title=query[:40],
                selected_models=list(selected_models or []),
            )
            session_id = sess["session_id"]

        # Load & permission-revalidate historical messages (Anti-Bypass #4!)
        _, allowed_family_ids, _ = await self.pg.get_allowed_doc_ids_and_families(user)
        raw_hist = await self.pg.get_session_messages_raw(session_id, user.user_id)
        _, llm_safe_history = filter_history_messages_by_access(raw_hist, allowed_family_ids, self.cipher)

        # Load device model dictionary for longest-match boundary extraction
        dict_rows = await self.pg.list_device_models_dict()
        matcher = ModelMatcher.from_dict_rows(dict_rows)

        # Optional V2.2 Field Photo Analysis (OCR / VLM pluggable)
        image_analysis: Optional[Dict[str, Any]] = None
        effective_query = query
        if image_base64:
            try:
                image_analysis = await self._analyze_chat_image(image_base64)
                hint = str(image_analysis.get("extracted_hint") or "").strip()
                if hint:
                    effective_query = f"{query}\n[现场图片识图线索] {hint}"
            except ValueError as exc:
                image_analysis = {"status": "invalid_image", "engine": "none", "extracted_hint": "", "message": str(exc)}

        # Step 1: Query processing (Turn 1 = zero LLM call!)
        pq = await self.query_processor.process(
            raw_query=effective_query,
            history=llm_safe_history,
            matcher=matcher,
            selected_models=selected_models,
        )
        query_path = pq.query_path
        crag_retried = False
        effective_brands = list(selected_brands) if selected_brands else list(pq.detected_brands or [])

        # Step 2: Pre-retrieval existence & permission guards (prevents blind recall of unrelated manuals!)
        scoped_doc_ids, _, scoped_doc_meta = await self.pg.get_allowed_doc_ids_and_families(
            user=user,
            narrow_doc_ids=narrow_doc_ids,
            narrow_brands=effective_brands or None,
        )

        permission_blocked: Optional[Dict[str, Any]] = None
        missing_doc_reason: Optional[Dict[str, Any]] = None

        # Guard A: Requested/detected brand has zero visible manuals in library
        if effective_brands and not scoped_doc_ids:
            permission_blocked = await self.pg.check_permission_blocked_brands(
                requested_brands=effective_brands,
                allowed_doc_ids=[],
                disclose_l4=False,
            )
            if permission_blocked is None:
                brand_str = "、".join(effective_brands)
                missing_doc_reason = {
                    "reason": "DOCUMENT_NOT_FOUND",
                    "missing_targets": effective_brands,
                    "message": (
                        f"知识库暂未收录品牌【{brand_str}】的相关电气说明书文档，系统已拦截其他品牌手册召回以防误导。"
                        "请联系文档管理员（doc_admin）或相关业务人员及时上传更新。"
                    ),
                }

        # Guard B: User explicitly asked about an unregistered model code (e.g. XZ-9999) not covered anywhere
        if permission_blocked is None and missing_doc_reason is None and not pq.detected_models and pq.unregistered_models:
            permission_blocked = await self.pg.check_permission_blocked_models(
                requested_models=pq.unregistered_models,
                allowed_doc_ids=scoped_doc_ids,
                disclose_l4=False,
            )
            if permission_blocked is None:
                covered = await self.pg.has_model_or_text_coverage(scoped_doc_ids, pq.unregistered_models)
                if not covered:
                    miss_str = "、".join(pq.unregistered_models)
                    missing_doc_reason = {
                        "reason": "DOCUMENT_NOT_FOUND",
                        "missing_targets": list(pq.unregistered_models),
                        "message": (
                            f"知识库暂未收录设备型号【{miss_str}】的相关说明书文档，系统已拦截无关手册召回以防跨型号误导。"
                            "请联系文档管理员（doc_admin）或相关业务人员及时上传更新该型号手册。"
                        ),
                    }

        # Guard C: Registered model in device_model_dict (e.g. MD500 / S7-1200) has zero uploaded manuals
        if permission_blocked is None and missing_doc_reason is None and pq.detected_models:
            req_upper = {m.upper() for m in pq.detected_models}
            visible_model_hit = any(
                any(dm.upper() in req_upper for dm in (meta.get("device_models") or []))
                for meta in scoped_doc_meta.values()
            )
            if not visible_model_hit:
                permission_blocked = await self.pg.check_permission_blocked_models(
                    requested_models=pq.detected_models,
                    allowed_doc_ids=scoped_doc_ids,
                    disclose_l4=False,
                )
                if permission_blocked is None:
                    miss_str = "、".join(pq.detected_models)
                    missing_doc_reason = {
                        "reason": "DOCUMENT_NOT_FOUND",
                        "missing_targets": list(pq.detected_models),
                        "message": (
                            f"知识库暂未收录设备型号【{miss_str}】的相关说明书文档，系统已拦截无关手册召回以防跨型号误导。"
                            "请联系文档管理员（doc_admin）或相关业务人员及时上传更新该型号手册。"
                        ),
                    }

        if permission_blocked is not None or missing_doc_reason is not None:
            outcome = RetrievalOutcome(
                parents=[],
                top5_parents_for_eval=[],
                retrieval_meta=[],
                rerank_meta=[],
                top1_score=0.0,
                passed_threshold=False,
                distinct_block_models=[],
                max_sensitivity=SensitivityLevel.L1_PUBLIC,
                referenced_doc_family_ids=[],
                latency_ms=int((time.monotonic() - t_start) * 1000),
                doc_meta_map=scoped_doc_meta,
            )
        else:
            # Step 2b: Hybrid retrieval + max-1 CRAG corrective retry (preserving brand/model filters!)
            outcome = await self.retriever.retrieve(
                user=user,
                query=pq.standalone_query,
                filter_models=pq.detected_models or None,
                narrow_doc_ids=narrow_doc_ids,
                narrow_brands=effective_brands or None,
            )

            if not outcome.parents and pq.detected_models:
                permission_blocked = await self.pg.check_permission_blocked_models(
                    requested_models=pq.detected_models,
                    allowed_doc_ids=list(outcome.doc_meta_map.keys()),
                    disclose_l4=False,
                )

            if not outcome.passed_threshold and permission_blocked is None and outcome.doc_meta_map:
                crag_retried = True
                query_path = "crag"
                expanded_q, _ = await self.query_processor.expand_for_crag(
                    pq.standalone_query, pq.detected_models
                )
                # CRITICAL SAFETY INVARIANT: Never drop explicit canonical model or brand filter during CRAG retry!
                retry_models = pq.detected_models or None
                outcome = await self.retriever.retrieve(
                    user=user,
                    query=expanded_q,
                    filter_models=retry_models,
                    narrow_doc_ids=narrow_doc_ids,
                    narrow_brands=effective_brands or None,
                )

        # Emit meta event immediately
        yield format_sse(
            "meta",
            {
                "trace_id": trace_id,
                "session_id": session_id,
                "detected_models": pq.detected_models,
                "rewritten_query": pq.standalone_query if pq.was_rewritten else None,
                "crag_retried": crag_retried,
                "query_path": query_path,
                "top1_rerank_score": round(outcome.top1_score, 4),
                "image_analysis": image_analysis,
            },
        )

        # Save user message early (sensitivity inherits max retrieved sensitivity below for assistant)
        await self.pg.save_message(
            session_id=session_id,
            role="user",
            content=query,
            max_sensitivity=outcome.max_sensitivity,
            referenced_doc_family_ids=outcome.referenced_doc_family_ids,
            trace_id=trace_id,
            trace_created_at=trace_created_at,
        )

        # Step 3: Permission-Denied, Missing-Manual, or Low-Relevance Hard Refusal Gate
        if permission_blocked is not None:
            SECURITY_BLOCKS_TOTAL.labels(reason="DOCUMENT_ACCESS_DENIED").inc()
            blocked_str = ", ".join(permission_blocked["blocked_models"])
            contact = permission_blocked["contact"]
            refusal_msg = (
                f"暂无权限查阅设备【{blocked_str}】的受控说明书，请联系{contact}申请访问授权。"
            )
            yield format_sse(
                "refused",
                {
                    "reason": "PERMISSION_DENIED",
                    "blocked_models": permission_blocked["blocked_models"],
                    "contact": contact,
                    "message": refusal_msg,
                    "top1_score": 0.0,
                },
            )
            total_ms = int((time.monotonic() - t_start) * 1000)
            msg_id = await self._persist_final(
                user=user,
                session_id=session_id,
                trace_id=trace_id,
                trace_created_at=trace_created_at,
                pq=pq,
                query_path=query_path,
                outcome=outcome,
                crag_retried=False,
                degraded=False,
                queued_ms=0,
                clarify=False,
                refused=True,
                answer=refusal_msg,
                safety_warnings=[],
                citations=[],
                verification_warnings=[],
                ttft_ms=None,
                total_ms=total_ms,
                prompt_tokens=0,
                completion_tokens=0,
            )
            CHAT_REQUESTS_TOTAL.labels(outcome="refused", path=query_path).inc()
            yield format_sse(
                "done",
                {
                    "trace_id": trace_id,
                    "trace_created_at": trace_created_at.isoformat(),
                    "message_id": msg_id,
                    "session_id": session_id,
                    "total_ms": total_ms,
                },
            )
            return

        if missing_doc_reason is not None or not outcome.passed_threshold or not outcome.parents:
            if missing_doc_reason is not None:
                refusal_reason = missing_doc_reason["reason"]
                refusal_msg = missing_doc_reason["message"]
            elif not outcome.doc_meta_map:
                refusal_reason = "DOCUMENT_NOT_FOUND"
                refusal_msg = (
                    "当前知识库中暂无您权限范围内的对应电气设备说明书文档，请联系文档管理员（doc_admin）或相关业务人员及时上传更新。"
                )
            else:
                refusal_reason = "BELOW_RERANK_THRESHOLD"
                refusal_msg = (
                    "当前知识库中未检索到与该问题直接相关的说明书依据，系统已拦截低相关性或无关手册召回以防误导。"
                    "请确认设备型号拼写，或联系文档管理员（doc_admin）及相关业务人员更新补充对应手册。"
                )
            yield format_sse(
                "refused",
                {
                    "reason": refusal_reason,
                    "message": refusal_msg,
                    "top1_score": round(outcome.top1_score, 4),
                },
            )
            total_ms = int((time.monotonic() - t_start) * 1000)
            msg_id = await self._persist_final(
                user=user,
                session_id=session_id,
                trace_id=trace_id,
                trace_created_at=trace_created_at,
                pq=pq,
                query_path=query_path,
                outcome=outcome,
                crag_retried=crag_retried,
                degraded=False,
                queued_ms=0,
                clarify=False,
                refused=True,
                answer=refusal_msg,
                safety_warnings=[],
                citations=[],
                verification_warnings=[],
                ttft_ms=None,
                total_ms=total_ms,
                prompt_tokens=0,
                completion_tokens=0,
            )
            CHAT_REQUESTS_TOTAL.labels(outcome="refused", path=query_path).inc()
            yield format_sse(
                "done",
                {
                    "trace_id": trace_id,
                    "trace_created_at": trace_created_at.isoformat(),
                    "message_id": msg_id,
                    "session_id": session_id,
                    "total_ms": total_ms,
                },
            )
            return

        # Step 4: Block-level Multi-Model Ambiguity Gate (> 3 distinct models & user didn't specify)
        if not pq.detected_models and len(outcome.distinct_block_models) > 3:
            models_list = outcome.distinct_block_models[:8]
            clarify_msg = (
                f"检索到多个设备型号均包含相关内容（{', '.join(models_list)}）。"
                "为防止跨型号参数或接线混淆引发安全风险，请明确您正在排查的具体设备型号。"
            )
            yield format_sse(
                "clarify",
                {"message": clarify_msg, "candidate_models": models_list},
            )
            total_ms = int((time.monotonic() - t_start) * 1000)
            msg_id = await self._persist_final(
                user=user,
                session_id=session_id,
                trace_id=trace_id,
                trace_created_at=trace_created_at,
                pq=pq,
                query_path=query_path,
                outcome=outcome,
                crag_retried=crag_retried,
                degraded=False,
                queued_ms=0,
                clarify=True,
                refused=False,
                answer=clarify_msg,
                safety_warnings=[],
                citations=[],
                verification_warnings=[],
                ttft_ms=None,
                total_ms=total_ms,
                prompt_tokens=0,
                completion_tokens=0,
            )
            CHAT_REQUESTS_TOTAL.labels(outcome="clarify", path=query_path).inc()
            yield format_sse(
                "done",
                {
                    "trace_id": trace_id,
                    "trace_created_at": trace_created_at.isoformat(),
                    "message_id": msg_id,
                    "session_id": session_id,
                    "total_ms": total_ms,
                },
            )
            return

        # Step 5: Code-level Dual-Source Safety Warnings (ALWAYS emitted before LLM tokens!)
        pinned_warnings = self._collect_dual_source_safety_warnings(
            outcome=outcome,
            operation_tags=pq.operation_tags,
            target_models=pq.detected_models,
        )
        if pinned_warnings["expanded"] or pinned_warnings["collapsed"]:
            yield format_sse("safety_warning", pinned_warnings)

        # Step 6: Emit structured citations (exact page numbers + snippets) & isolate retrieval-only diagram captions
        gen_parents, _locate_only = partition_chunks_for_rag(outcome.parents)
        citations, all_context_blocks = format_citations_and_context(outcome.parents)
        if gen_parents:
            _, context_blocks = format_citations_and_context(gen_parents)
        else:
            context_blocks = all_context_blocks[:1]
        yield format_sse("citations", {"citations": citations})

        # Step 7: Assemble hard-budgeted prompt (never exceeds LLM_CONTEXT_LENGTH!)
        grouped_models = (
            outcome.distinct_block_models
            if (not pq.detected_models and 2 <= len(outcome.distinct_block_models) <= 3)
            else None
        )
        safety_hint = " ".join(w["text"] for w in pinned_warnings["expanded"][:2])
        budgeted = build_budgeted_messages(
            settings=self.settings,
            query=pq.standalone_query,
            history=llm_safe_history,
            context_blocks=context_blocks,
            grouped_models=grouped_models,
            safety_summary_hint=safety_hint,
        )

        # Step 8: Cross-process PG Concurrency Gate + Streaming Generation (or Retrieval-Only Degrade!)
        queued_events: List[str] = []

        async def _on_queued(pos: int) -> None:
            queued_events.append(
                format_sse(
                    "queued",
                    {
                        "position": pos,
                        "message": f"当前推理服务繁忙，您的请求正在排队（第 {pos} 位），超时将自动降级展示原文出处...",
                    },
                )
            )

        answer_chunks: List[str] = []
        ttft_ms: Optional[int] = None
        prompt_tokens = budgeted.estimated_prompt_tokens
        completion_tokens = 0
        queued_ms = 0
        degraded = False
        strict_downgraded = False

        try:
            async with self.pg.acquire_llm_slot(
                user_id=user.user_id, worker_pid=worker_pid, on_queued=_on_queued
            ) as q_ms:
                for qev in queued_events:
                    yield qev
                queued_ms = q_ms

                async for delta, usage in self.llm.stream_chat(
                    messages=budgeted.messages,
                    max_tokens=budgeted.max_output_tokens,
                ):
                    if delta:
                        if ttft_ms is None:
                            ttft_ms = int((time.monotonic() - t_start) * 1000)
                            CHAT_TTFT_SECONDS.labels(path=query_path).observe(ttft_ms / 1000.0)
                        answer_chunks.append(delta)
                        if v_mode != "strict":
                            yield format_sse("token", {"delta": delta})
                    if usage:
                        if usage.get("prompt_tokens"):
                            prompt_tokens = usage["prompt_tokens"]
                        if usage.get("completion_tokens"):
                            completion_tokens = usage["completion_tokens"]

        except (ConcurrencyQueueTimeoutError, Exception) as exc:
            # Graceful Retrieval-Only Degradation! Field engineer still gets safety warnings + ranked citations!
            degraded = True
            logger.warning("LLM unavailable or queue timeout; degrading to Retrieval-Only: %s", exc)
            degraded_msg = (
                "当前本地大模型推理繁忙或暂不可用，系统已自动切换为【纯检索降级模式】。"
                "请直接查阅上方置顶安全警示与下方按相关性排序的原版手册切片及页码。"
            )
            answer_chunks = [degraded_msg]
            yield format_sse("degraded", {"message": degraded_msg, "reason": type(exc).__name__})

        full_answer = "".join(answer_chunks).strip()

        # Step 9: Post-Generation Deterministic Citation & Electrical Parameter Verification
        verification_warnings: List[Dict[str, Any]] = []
        if not degraded:
            ctx_texts = [p.get("content", "") for p in outcome.parents]
            report = self.verifier.verify(
                answer=full_answer,
                context_texts=ctx_texts,
                num_citations=len(citations),
                strict_mode=(v_mode == "strict"),
            )
            verification_warnings = report.warnings
            for w in verification_warnings:
                VERIFIER_WARNINGS_TOTAL.labels(kind=w.get("kind", "other")).inc()

            if report.strict_should_downgrade:
                strict_downgraded = True
                VERIFIER_WARNINGS_TOTAL.labels(kind="strict_downgrade").inc()
                full_answer = (
                    "【严格安全模式拦截】模型生成的回复中存在未在召回说明书原文中匹配到的电气数值或非法引用，"
                    "为保障电气操作安全，已拦截生成文本。请直接查看上方安全警示及下方原版手册引用切片。"
                )
                yield format_sse("token", {"delta": full_answer})
            elif v_mode == "strict":
                # Strict mode passed verification -> emit buffered verified answer
                yield format_sse("token", {"delta": full_answer})

            yield format_sse("verification", report.to_dict())

        total_ms = int((time.monotonic() - t_start) * 1000)
        flat_warnings = pinned_warnings["expanded"] + pinned_warnings["collapsed"]

        msg_id = await self._persist_final(
            user=user,
            session_id=session_id,
            trace_id=trace_id,
            trace_created_at=trace_created_at,
            pq=pq,
            query_path=query_path,
            outcome=outcome,
            crag_retried=crag_retried,
            degraded=degraded or strict_downgraded,
            queued_ms=queued_ms,
            clarify=False,
            refused=False,
            answer=full_answer,
            safety_warnings=flat_warnings,
            citations=citations,
            verification_warnings=verification_warnings,
            ttft_ms=ttft_ms,
            total_ms=total_ms,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
        )

        final_outcome = "degraded" if degraded else "ok"
        CHAT_REQUESTS_TOTAL.labels(outcome=final_outcome, path=query_path).inc()
        yield format_sse(
            "done",
            {
                "trace_id": trace_id,
                "trace_created_at": trace_created_at.isoformat(),
                "message_id": msg_id,
                "session_id": session_id,
                "ttft_ms": ttft_ms,
                "total_ms": total_ms,
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "degraded": degraded,
            },
        )

    @staticmethod
    def _collect_dual_source_safety_warnings(
        outcome: RetrievalOutcome,
        operation_tags: Sequence[str],
        target_models: Sequence[str],
    ) -> Dict[str, List[Dict[str, Any]]]:
        section_recs: List[SafetyWarningRecord] = []
        global_recs: List[SafetyWarningRecord] = []
        seen_docs = set()

        for p in outcome.parents:
            if p.get("has_safety_warning") and p.get("safety_warning_text"):
                section_recs.append(
                    SafetyWarningRecord(
                        severity=p.get("safety_severity") or "WARNING",
                        text=p["safety_warning_text"],
                        operation_tags=["general"],
                        applicable_models=list(p.get("applicable_models") or []),
                        source_type="section",
                        doc_id=p.get("doc_id", ""),
                        file_name=p.get("file_name", ""),
                        page_num=int(p.get("page_start", 1)),
                    )
                )
            did = p.get("doc_id", "")
            if did and did not in seen_docs:
                seen_docs.add(did)
                for gw in p.get("global_safety_warnings") or []:
                    global_recs.append(
                        SafetyWarningRecord(
                            severity=gw.get("severity", "WARNING"),
                            text=gw.get("text", ""),
                            operation_tags=list(gw.get("operation_tags") or ["general"]),
                            applicable_models=list(gw.get("applicable_models") or []),
                            source_type="global_preface",
                            doc_id=did,
                            file_name=p.get("file_name", ""),
                            page_num=int(gw.get("page_num", 1)),
                        )
                    )

        return build_pinned_safety_warnings(
            section_warnings=section_recs,
            global_warnings=global_recs,
            query_operation_tags=operation_tags,
            target_models=target_models,
            max_non_danger_expanded=3,
        )

    async def _persist_final(
        self,
        *,
        user: UserContext,
        session_id: str,
        trace_id: str,
        trace_created_at: datetime,
        pq: Any,
        query_path: str,
        outcome: RetrievalOutcome,
        crag_retried: bool,
        degraded: bool,
        queued_ms: int,
        clarify: bool,
        refused: bool,
        answer: str,
        safety_warnings: List[Dict[str, Any]],
        citations: List[Dict[str, Any]],
        verification_warnings: List[Dict[str, Any]],
        ttft_ms: Optional[int],
        total_ms: int,
        prompt_tokens: int,
        completion_tokens: int,
    ) -> str:
        msg_id = await self.pg.save_message(
            session_id=session_id,
            role="assistant",
            content=answer,
            max_sensitivity=outcome.max_sensitivity,
            referenced_doc_family_ids=outcome.referenced_doc_family_ids,
            safety_warnings=safety_warnings,
            citations=citations,
            verification_warnings=verification_warnings,
            trace_id=trace_id,
            trace_created_at=trace_created_at,
        )
        await self.pg.save_query_trace(
            {
                "trace_id": trace_id,
                "created_at": trace_created_at,
                "user_id": user.user_id,
                "session_id": session_id,
                "max_sensitivity": outcome.max_sensitivity.value,
                "referenced_doc_family_ids": outcome.referenced_doc_family_ids,
                "query_path": query_path,
                "raw_query": pq.raw_query,
                "rewritten_query": pq.standalone_query if pq.was_rewritten else None,
                "detected_models": pq.detected_models,
                "retrieval_meta": outcome.retrieval_meta,
                "rerank_meta": outcome.rerank_meta,
                "crag_retried": crag_retried,
                "degraded_retrieval_only": degraded,
                "queued_ms": queued_ms,
                "ambiguous_clarification": clarify,
                "refused": refused,
                "verification_warnings": verification_warnings,
                "ttft_ms": ttft_ms,
                "total_ms": total_ms,
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "answer": answer,
                "citations": citations,
            }
        )
        return msg_id
