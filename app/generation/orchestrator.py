"""端到端在线 RAG 编排器：具备 RBAC（基于角色的访问控制）、CRAG（纠错 RAG）、双源置顶警告、PG（PostgreSQL）并发控制、SSE（服务器发送事件）及链路追踪（Trace）功能。"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Dict, List, Optional, Sequence

from app.core.auth import (
    UserContext,
    assert_can_query_business_rag,
    filter_history_messages_by_access,
)
from app.core.config import SENSITIVITY_RANK, SensitivityLevel, Settings
from app.core.metrics import (
    CHAT_REQUESTS_TOTAL,
    CHAT_TTFT_SECONDS,
    SECURITY_BLOCKS_TOTAL,
    VERIFIER_WARNINGS_TOTAL,
)
from app.core.security import FieldCipher, OutboundGuard
from app.generation.intent_router import RouteDecision, classify_intent
from app.generation.llm_client import LocalLLMClient
from app.generation.prompts import (
    build_budgeted_messages,
    build_track_b_diagram_messages,
    format_citations_and_context,
)
from app.generation.query_processor import ProcessedQuery, QueryProcessor
from app.generation.react_orchestrator import CloudGatewayClient, ControlledReactRunner
from app.generation.verifier import DeterministicVerifier
from app.ingestion.model_matcher import ModelMatcher
from app.ingestion.multimodal import (
    VLM_CHAT_PHOTO_PROMPT,
    DisabledVlmProvider,
    NoopOcrProvider,
    build_backup_vlm_provider,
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
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n" # 符合流式需要的格式


def decode_and_validate_chat_image(image_base64: str, max_bytes: int = 4 * 1024 * 1024) -> bytes:
    #验证是否为真的图片 防止有人把恶意图片改后缀上传
    """严格解码聊天中的 Base64 格式图片，并验证其是否具备 PNG/JPEG/WebP 的魔数（Magic Header）标识（旨在防范 XSS 攻击及多格式混淆攻击）。"""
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

# 主类
class RagOrchestrator:
    """统筹全流程在线问答环节，并落实严格的安全保障、安全警示及降级机制。"""

    def __init__(
        self,
        settings: Settings,
        pg: PostgresRepository,
        retriever: HybridRetriever,
        llm: LocalLLMClient,
        cipher: FieldCipher,
        gateway_client: Optional[CloudGatewayClient] = None,
        backup_llm: Optional[LocalLLMClient] = None,
    ) -> None:
        self.settings = settings
        self.pg = pg
        self.retriever = retriever
        self.llm = llm
        self.backup_llm = backup_llm
        self.cipher = cipher
        self.query_processor = QueryProcessor(llm)
        self.verifier = DeterministicVerifier()
        self._guard = OutboundGuard.from_settings(settings)
        if gateway_client is not None:
            self.gateway_client: Optional[CloudGatewayClient] = gateway_client
        elif (settings.cloud_gateway_url or "").strip():
            self.gateway_client = CloudGatewayClient(settings, self._guard)
        else:
            self.gateway_client = None

    async def _analyze_chat_image(self, image_base64: str) -> Dict[str, Any]:
        """通过 OCR 与 VLM 混合方式提取检索提示（OCR 用于锁定精确代码，VLM 用于理解布局）。"""
        img_bytes = decode_and_validate_chat_image(image_base64)
        ocr = build_ocr_provider(self.settings, self._guard)
        vlm = build_vlm_provider(self.settings, self._guard)

        ocr_text = ""
        ocr_text_full = ""
        ocr_conf = 0.0
        ocr_engine = ""
        if not isinstance(ocr, NoopOcrProvider): # 如果不是无操作OCR使用者
            try:
                
                res = await recognize_page_with_timeout_and_cache(
                    ocr,
                    img_bytes,
                    confidence_threshold=self.settings.ocr_confidence_threshold,
                )
                if res.text:
                    ocr_text_full = res.text.strip()
                    ocr_text = ocr_text_full[:350]
                    ocr_conf = res.confidence # 平均置信度
                    ocr_engine = res.engine # 谁操作的
            except Exception as exc:
                logger.warning("Chat image OCR step failed gracefully: %s", exc)

        if not isinstance(vlm, DisabledVlmProvider): # 如果不是已禁用的VLM使用者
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
                    prompt_override=VLM_CHAT_PHOTO_PROMPT, #现场故障排查拍照Prompt（防止把状态码臆断成接线端子）
                )
            except Exception as exc:
                logger.warning("Primary chat image VLM failed (%s); checking local backup VLM", exc)
                cap = None
                backup_vlm = build_backup_vlm_provider(self.settings, self._guard)
                if backup_vlm is not None:
                    try:
                        cap = await backup_vlm.caption_diagram(
                            image_bytes=img_bytes,
                            doc_id="chat_upload",
                            pdf_page_index=1,
                            diagram_index=0,
                            context_hint=ctx_hint,
                            prompt_override=VLM_CHAT_PHOTO_PROMPT,
                        )
                    except Exception as bk_exc:
                        logger.warning("Local backup VLM also failed: %s", bk_exc)
                        cap = None
                if cap is None:
                    if ocr_text:
                        return {
                            "status": "ocr_ok",
                            "engine": ocr_engine,
                            "confidence": ocr_conf,
                            "ocr_confidence": ocr_conf,
                            "ocr_text_full": ocr_text_full,
                            "vlm_caption": "",
                            "extracted_hint": ocr_text,
                        }
                    return {
                        "status": "vlm_error",
                        "engine": getattr(vlm, "model_name", "vlm"),
                        "ocr_confidence": 0.0,
                        "ocr_text_full": "",
                        "vlm_caption": "",
                        "extracted_hint": "",
                        "message": f"本地视觉模型识图调用异常（{exc}），已按您的文字描述完成检索。",
                    }
            if ocr_text:
                return {
                    "status": "ocr_vlm_hybrid",
                    "engine": f"{ocr_engine} + {cap.vlm_model}",
                    "confidence": ocr_conf,
                    "ocr_confidence": ocr_conf,
                    "ocr_text_full": ocr_text_full,
                    "vlm_caption": cap.caption_text,
                    "extracted_hint": f"{cap.caption_text}\n[OCR精确文字] {ocr_text}",
                }
            return {
                "status": "vlm_ok",
                "engine": cap.vlm_model,
                "ocr_confidence": 0.0,
                "ocr_text_full": "",
                "vlm_caption": cap.caption_text,
                "extracted_hint": cap.caption_text[:500],
            }
        
        if ocr_text:
            return {
                "status": "ocr_ok",
                "engine": ocr_engine,
                "confidence": ocr_conf,
                "ocr_confidence": ocr_conf,
                "ocr_text_full": ocr_text_full,
                "vlm_caption": "",
                "extracted_hint": ocr_text,
            }

        return {
            "status": "unconfigured",
            "engine": "none",
            "ocr_confidence": 0.0,
            "ocr_text_full": "",
            "vlm_caption": "",
            "extracted_hint": "",
            "message": "已接收现场图片；当前未启用本地 OCR/VLM 引擎，已按您的文字描述完成检索。",
        }
#主函数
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
        allow_cloud: bool = False,
    ) -> AsyncIterator[str]:
        """输出符合 TDD v2.2 / v2.6 契约的 SSE 格式事件。"""
        assert_can_query_business_rag(user)

        t_start = time.monotonic()
        trace_id = str(uuid.uuid4())
        trace_created_at = datetime.now(timezone.utc)
        v_mode = verification_mode or self.settings.verification_mode
        worker_pid = str(os.getpid())

        # 纯 CPU 意图判定（零 LLM 队列占用；未开启开关时保守默认轨道 A）
        if self.settings.enable_intent_router:
            route_decision = classify_intent(
                query,
                has_image=bool(image_base64),
                min_confidence=self.settings.router_min_confidence,
            )
        else:
            route_decision = RouteDecision(
                track="A", intent="general", confidence=1.0, reason="router_disabled"
            )
        final_route_track = "A"
        router_confidence = route_decision.confidence
        cloud_consent = bool(allow_cloud)
        gateway_decision = ""
        react_steps = 0
        react_tool_calls = 0
        fallback_reason = ""

        # 第一个会话 确保会话存在（归当前用户所有）
        if not session_id:
            sess = await self.pg.create_session(
                user_id=user.user_id,
                title=query[:40],
                selected_models=list(selected_models or []),
            ) 
            session_id = sess["session_id"]

        # ---------------------------------------------------------------------
        # Track C: 受控跨手册 ReAct（独立安全网关 + OpenAI API / SGLang 统一适配）
        # 准入条件：总开关与轨道 C 开启 + 用户显式勾选 allow_cloud + 非带图 + 角色在白名单 + 网关已配置
        # ---------------------------------------------------------------------
        can_try_track_c = (
            cloud_consent
            and self.settings.enable_intent_router
            and self.settings.enable_controlled_react
            and image_base64 is None
            and user.role.value.lower() in self.settings.cloud_allowed_role_set
            and self.gateway_client is not None
        )
        if cloud_consent and not can_try_track_c:
            if image_base64 is not None:
                fallback_reason = "TRACK_C_IMAGE_EXCLUDED"
            elif user.role.value.lower() not in self.settings.cloud_allowed_role_set:
                fallback_reason = "TRACK_C_ROLE_DENIED"
            elif not self.settings.enable_controlled_react:
                fallback_reason = "TRACK_C_DISABLED"

        if can_try_track_c and self.gateway_client is not None:
            runner = ControlledReactRunner(self.settings, self.retriever, self.gateway_client)
            progress_q: asyncio.Queue[Optional[Dict[str, Any]]] = asyncio.Queue()

            async def _on_react_progress(ev: Dict[str, Any]) -> None:
                await progress_q.put(ev)

            async def _run_react() -> Any:
                try:
                    return await runner.run(
                        user=user,
                        trace_id=trace_id,
                        user_query=query,
                        narrow_doc_ids=narrow_doc_ids,
                        selected_brands=selected_brands,
                        selected_models=selected_models,
                        on_progress=_on_react_progress,
                    )
                finally:
                    await progress_q.put(None)

            react_task = asyncio.create_task(_run_react())
            while True:
                ev = await progress_q.get()
                if ev is None:
                    break
                yield format_sse("react_step", ev)
            react_res = await react_task

            react_steps = react_res.react_steps
            react_tool_calls = react_res.react_tool_calls
            gateway_decision = react_res.gateway_decision

            if react_res.succeeded and react_res.answer and react_res.evidences:
                final_route_track = "C"
                tc_outcome = RetrievalOutcome(
                    parents=react_res.evidences,
                    top5_parents_for_eval=react_res.evidences,
                    retrieval_meta=react_res.retrieval_meta,
                    rerank_meta=react_res.rerank_meta,
                    top1_score=react_res.top1_score,
                    passed_threshold=True,
                    distinct_block_models=[],
                    max_sensitivity=SensitivityLevel.L1_PUBLIC,
                    referenced_doc_family_ids=react_res.referenced_doc_family_ids,
                    latency_ms=int((time.monotonic() - t_start) * 1000),
                    doc_meta_map=react_res.doc_meta_map,
                )
                tc_pq = ProcessedQuery(
                    raw_query=query,
                    standalone_query=query,
                    detected_models=list(selected_models or []),
                    operation_tags=[],
                    query_path="react_track_c",
                    was_rewritten=False,
                    detected_brands=list(selected_brands or []),
                )
                yield format_sse(
                    "meta",
                    {
                        "trace_id": trace_id,
                        "session_id": session_id,
                        "detected_models": tc_pq.detected_models,
                        "rewritten_query": None,
                        "crag_retried": False,
                        "query_path": "react_track_c",
                        "top1_rerank_score": round(tc_outcome.top1_score, 4),
                        "image_analysis": None,
                    },
                )
                await self.pg.save_message(
                    session_id=session_id,
                    role="user",
                    content=query,
                    max_sensitivity=SensitivityLevel.L1_PUBLIC,
                    referenced_doc_family_ids=tc_outcome.referenced_doc_family_ids,
                    trace_id=trace_id,
                    trace_created_at=trace_created_at,
                )

                pinned_warnings = self._collect_dual_source_safety_warnings(
                    outcome=tc_outcome,
                    operation_tags=tc_pq.operation_tags,
                    target_models=tc_pq.detected_models,
                )
                if pinned_warnings["expanded"] or pinned_warnings["collapsed"]:
                    yield format_sse("safety_warning", pinned_warnings)

                citations, _ = format_citations_and_context(tc_outcome.parents)
                yield format_sse("citations", {"citations": citations})

                tc_report = self.verifier.verify(
                    answer=react_res.answer,
                    context_texts=[str(p.get("content") or "") for p in tc_outcome.parents],
                    num_citations=len(citations),
                    strict_mode=True,
                    extra_allowed_texts=[query],
                    context_meta=tc_outcome.parents,
                )
                for w in tc_report.warnings:
                    VERIFIER_WARNINGS_TOTAL.labels(kind=w.get("kind", "other")).inc()

                final_tc_answer = react_res.answer
                if tc_report.strict_should_downgrade:
                    VERIFIER_WARNINGS_TOTAL.labels(kind="strict_downgrade").inc()
                    fallback_reason = (
                        "TRACK_C_VALUE_CONFLICT_OMITTED"
                        if tc_report.value_conflicts
                        and not (tc_report.ungrounded_params or tc_report.ungrounded_codes or tc_report.invalid_citations)
                        else "TRACK_C_STRICT_BLOCKED"
                    )
                    if fallback_reason == "TRACK_C_VALUE_CONFLICT_OMITTED":
                        conflict_hint = "；".join(
                            w["message"] for w in tc_report.warnings if w.get("kind") == "omitted_conflicting_value"
                        )
                        final_tc_answer = (
                            f"【安全合规拦截 · 检测到同手册数值冲突】{conflict_hint}"
                            " 为防止遗漏关键差异引发误操作，系统已拦截单值回答，请直接核对下方原版手册引用切片。"
                        )
                    else:
                        final_tc_answer = (
                            "【安全合规拦截】外部跨手册综合回答中包含未在原版说明书证据中匹配的电气数值、故障码或无效引用，"
                            "为防止误导，系统已拦截该段文本。请直接查看上方安全警示及下方原版手册引用切片。"
                        )

                yield format_sse("token", {"delta": final_tc_answer})
                yield format_sse("verification", tc_report.to_dict())

                total_ms = int((time.monotonic() - t_start) * 1000)
                all_warnings = pinned_warnings["expanded"] + pinned_warnings["collapsed"]
                msg_id = await self._persist_final(
                    user=user,
                    session_id=session_id,
                    trace_id=trace_id,
                    trace_created_at=trace_created_at,
                    pq=tc_pq,
                    query_path="react_track_c",
                    outcome=tc_outcome,
                    crag_retried=False,
                    degraded=False,
                    queued_ms=0,
                    clarify=False,
                    refused=False,
                    answer=final_tc_answer,
                    safety_warnings=all_warnings,
                    citations=citations,
                    verification_warnings=tc_report.warnings,
                    ttft_ms=total_ms,
                    total_ms=total_ms,
                    prompt_tokens=react_res.prompt_tokens,
                    completion_tokens=react_res.completion_tokens,
                    route_track="C",
                    router_confidence=router_confidence,
                    cloud_consent=True,
                    gateway_decision=gateway_decision,
                    react_steps=react_steps,
                    react_tool_calls=react_tool_calls,
                    fallback_reason=fallback_reason,
                )
                CHAT_REQUESTS_TOTAL.labels(outcome="ok", path="react_track_c").inc()
                yield format_sse(
                    "done",
                    {
                        "trace_id": trace_id,
                        "trace_created_at": trace_created_at.isoformat(),
                        "message_id": msg_id,
                        "session_id": session_id,
                        "ttft_ms": total_ms,
                        "total_ms": total_ms,
                        "prompt_tokens": react_res.prompt_tokens,
                        "completion_tokens": react_res.completion_tokens,
                        "route_track": "C",
                        "router_confidence": router_confidence,
                        "cloud_consent": True,
                        "gateway_decision": gateway_decision,
                        "react_steps": react_steps,
                        "react_tool_calls": react_tool_calls,
                        "fallback_reason": fallback_reason,
                        "provider_mode": react_res.provider_mode,
                    },
                )
                return

            # 轨道 C 未成功产出（超时/无证据/密级穿透/网关拒绝/上游异常）-> 静默降级回本地轨道 A！
            fallback_reason = react_res.fallback_reason or "TRACK_C_FALLBACK_TO_A"
            yield format_sse(
                "react_step",
                {
                    "step": react_steps,
                    "max_steps": self.settings.react_max_steps,
                    "tool": "fallback",
                    "status": "fallback",
                    "message": "外部跨手册排查已安全降级，正在自动切换本地轨道 A 检索作答...",
                    "reason": fallback_reason,
                },
            )

        # 加载并重新验证历史消息的访问权限（防绕过机制 #4！） #旧上下文中有权限更高的内容 如果直接喂给模型 越权 再一次验证权限
        _, allowed_family_ids, _ = await self.pg.get_allowed_doc_ids_and_families(user)
        raw_hist = await self.pg.get_session_messages_raw(session_id, user.user_id)
        _, llm_safe_history = filter_history_messages_by_access(raw_hist, allowed_family_ids, self.cipher) 

        
        dict_rows = await self.pg.list_device_models_dict()
        matcher = ModelMatcher.from_dict_rows(dict_rows)  # 用户问的是哪个型号

        # 可选的 V2.2 现场照片分析（支持接入 OCR / VLM）
        image_analysis: Optional[Dict[str, Any]] = None
        effective_query = query
        if image_base64: # 如果传入图片
            try:
                image_analysis = await self._analyze_chat_image(image_base64) # 使用OCR+VLM识图
                hint = str(image_analysis.get("extracted_hint") or "").strip() # 提取的提示
                if hint:
                    effective_query = f"{query}\n[现场图片识图线索] {hint}" #问题+线索
            except ValueError as exc:
                image_analysis = {"status": "invalid_image", "engine": "none", "extracted_hint": "", "message": str(exc)}

        # Step 1: 查询处理（第 1 轮 / 上传新图无对比指代 = 零次大模型调用，防止旧对话历史污染新图！）
        pq = await self.query_processor.process(
            raw_query=effective_query, # 问题+线索
            history=llm_safe_history, #安全历史
            matcher=matcher, # 型号
            selected_models=selected_models, #已选择的模型
            has_image=bool(image_base64),
        )# 把用户的问题+型号等整理成标准格式
        query_path = pq.query_path
        crag_retried = False # 是否触发重试
        effective_brands = list(selected_brands) if selected_brands else list(pq.detected_brands or []) # 选了品牌就用 没有就识别的

        # Step 2: 检索前进行存在性与权限校验（防止盲目调取无关手册！）
        scoped_doc_ids, _, scoped_doc_meta = await self.pg.get_allowed_doc_ids_and_families(
            user=user,
            narrow_doc_ids=narrow_doc_ids,
            narrow_brands=effective_brands or None,
        )# 计算他的权限 是否有权看到文档

        permission_blocked: Optional[Dict[str, Any]] = None # 资料库有 但是用户没权限
        missing_doc_reason: Optional[Dict[str, Any]] = None # 资料库没有

        # Guard A:所请求/检测到的品牌在资料库中没有任何可见的手册。
        if effective_brands and not scoped_doc_ids: # 如果品牌有 但是可见手册返回0本
            permission_blocked = await self.pg.check_permission_blocked_brands(
                requested_brands=effective_brands,
                allowed_doc_ids=[],
                disclose_l4=False,
            ) # 核实库中有没有
            if permission_blocked is None: # 库中没有
                brand_str = "、".join(effective_brands)
                missing_doc_reason = {
                    "reason": "DOCUMENT_NOT_FOUND",
                    "missing_targets": effective_brands,
                    "message": (
                        f"知识库暂未收录品牌【{brand_str}】的相关电气说明书文档，系统已拦截其他品牌手册召回以防误导。"
                        "请联系文档管理员（doc_admin）或相关业务人员及时上传更新。"
                    ),
                }

        # Guard B:用户明确询问了一个未注册且在任何地方均无记录的型号代码（例如 XZ-9999）。
        if permission_blocked is None and missing_doc_reason is None and not pq.detected_models and pq.unregistered_models:#上面没拦住 也没判未收录 字典也没认出来 但是抓却抓出来野生型号
            permission_blocked = await self.pg.check_permission_blocked_models(
                requested_models=pq.unregistered_models,
                allowed_doc_ids=scoped_doc_ids,
                disclose_l4=False,
            )# 是否是无权限 对L4保密
            if permission_blocked is None:# 如果不是无权限
                covered = await self.pg.has_model_or_text_coverage(scoped_doc_ids, pq.unregistered_models)
                if not covered: # 如果查也查不到
                    miss_str = "、".join(pq.unregistered_models)
                    missing_doc_reason = {
                        "reason": "DOCUMENT_NOT_FOUND",
                        "missing_targets": list(pq.unregistered_models),
                        "message": (
                            f"知识库暂未收录设备型号【{miss_str}】的相关说明书文档，系统已拦截无关手册召回以防跨型号误导。"
                            "请联系文档管理员（doc_admin）或相关业务人员及时上传更新该型号手册。"
                        ),
                    }

        # Guard C:device_model_dict 中已注册的型号（例如 MD500 / S7-1200）未上传任何手册。
        if permission_blocked is None and missing_doc_reason is None and pq.detected_models: #AB都没贴封条 但是型号中匹配到了
            req_upper = {m.upper() for m in pq.detected_models}
            visible_model_hit = any(
                any(dm.upper() in req_upper for dm in (meta.get("device_models") or []))
                for meta in scoped_doc_meta.values()
            ) #检查能看到的手册 有没有包含这一型号的
            if not visible_model_hit: # 如果一本也没有
                permission_blocked = await self.pg.check_permission_blocked_models(
                    requested_models=pq.detected_models,
                    allowed_doc_ids=scoped_doc_ids,
                    disclose_l4=False,
                ) # 查是否无权查看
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

        # Guard D (低风险无型号新图防盲搜串台): 上传了图片、意图为高置信度低风险图面解读，
        # 但图片与提问中均未命中知识库已注册设备型号（且未手动指定型号/文档）时，
        # 若图注/OCR 同时不包含精确手册章节号/图号（如 `图 3-4`、`3.2.2 主回路端子说明`），
        # 则禁止凭通用电气词全库跨设备盲捞无关手册，直接交由轨道 B 解读图面本身；
        # 若含精确章节号/图号（且未被 Guard A 拦掉外部品牌），则放行检索先尝试精准匹配库内手册。
        import re as _re

        _img_clue_text = " ".join(
            [
                str((image_analysis or {}).get("vlm_caption") or ""),
                str((image_analysis or {}).get("ocr_text_full") or ""),
            ]
        )
        _has_specific_manual_anchor = bool(
            _re.search(r"图\s*\d+[-–.]\d+|表\s*\d+[-–.]\d+|\b\d+\.\d+\.\d+\s*[\u4e00-\u9fa5]{2,}", _img_clue_text)
        )
        if (
            permission_blocked is None
            and missing_doc_reason is None
            and image_analysis is not None
            and self.settings.enable_intent_router
            and self.settings.enable_vlm_fallback_explain
            and route_decision.intent == "diagram_overview"
            and route_decision.confidence >= self.settings.router_min_confidence
            and not pq.detected_models
            and not selected_models
            and not narrow_doc_ids
            and not _has_specific_manual_anchor
        ):
            missing_doc_reason = {
                "reason": "DOCUMENT_NOT_FOUND",
                "missing_targets": [],
                "message": (
                    "图面中未识别到知识库已收录的设备型号，系统已拦截无关手册盲搜以防跨设备误导。"
                    "请确认设备型号，或联系文档管理员（doc_admin）补充对应手册。"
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
            )# 前面如果有任一一个封条 直接跳过else 空壳往下传 为了后续可查到谁想看无权文档
        else:
            # Step 2b:混合检索 + max-1 CRAG 纠正性重试（保留品牌/型号筛选条件！）
            outcome = await self.retriever.retrieve(
                user=user,
                query=pq.standalone_query,
                filter_models=pq.detected_models or None,
                narrow_doc_ids=narrow_doc_ids,
                narrow_brands=effective_brands or None,
            ) # 交给检索模型 双路召回-RRF融合-Cross_Encoder精排-回PG库捞完整父块

            if not outcome.parents and pq.detected_models: # 如果没有父块
                permission_blocked = await self.pg.check_permission_blocked_models(
                    requested_models=pq.detected_models,
                    allowed_doc_ids=list(outcome.doc_meta_map.keys()),
                    disclose_l4=False,
                )# 查看是否是因为无权限

            if not outcome.passed_threshold and permission_blocked is None and outcome.doc_meta_map:
            # 如果精排没过及格线 用户太口语化 不是无权限 权限内确实有文档
                crag_retried = True
                query_path = "crag"
                expanded_q, _ = await self.query_processor.expand_for_crag(
                    pq.standalone_query, pq.detected_models
                ) # 翻译成标准电气术语
                # CRITICAL SAFETY INVARIANT:在 CRAG 重试过程中，切勿丢弃明确的规范模型或品牌筛选条件！
                retry_models = pq.detected_models or None
                outcome = await self.retriever.retrieve(
                    user=user,
                    query=expanded_q,
                    filter_models=retry_models,
                    narrow_doc_ids=narrow_doc_ids,
                    narrow_brands=effective_brands or None,
                ) # 换个专业的问题 再搜索一次

        # 立即触发元事件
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
                "fast_mode": bool(getattr(outcome, "fast_mode", False)),
                "fast_mode_reason": str(getattr(outcome, "fast_mode_reason", "") or ""),
            },
        ) # 当用户输入后 点击发送 立刻前端返回用户发的消息等
        if getattr(outcome, "fast_mode", False):
            yield format_sse(
                "react_step",
                {
                    "step": 0,
                    "max_steps": 0,
                    "tool": "fast_mode",
                    "status": "fallback",
                    "message": "当前并发较高，已自动切换【快速模式（跳过精排 · RRF 直出）】以保障响应速度...",
                    "reason": str(getattr(outcome, "fast_mode_reason", "") or "RERANK_OVERLOAD_FAST_MODE"),
                },
            )

        # 尽早保存用户消息（敏感度继承自下方检索到的最高敏感度，适用于助手）#检索完才知道涉及哪本 密级是多少 怕后面拒答等错误
        await self.pg.save_message(
            session_id=session_id,
            role="user",
            content=query,
            max_sensitivity=outcome.max_sensitivity,
            referenced_doc_family_ids=outcome.referenced_doc_family_ids,
            trace_id=trace_id,
            trace_created_at=trace_created_at,
        ) # 提前把用户问题存入PG库中 并继承检索命中的最高密集

        # Step 3:权限被拒绝、缺少手册或相关性低的硬性拒绝门
        if permission_blocked is not None: #存在无权访问的内容
            SECURITY_BLOCKS_TOTAL.labels(reason="DOCUMENT_ACCESS_DENIED").inc() #上报监控指标 无权访问加一
            blocked_str = ", ".join(permission_blocked["blocked_models"]) # 取出被拦截的设备
            contact = permission_blocked["contact"] # 取出联系人的信息
            refusal_msg = (
                f"暂无权限查阅设备【{blocked_str}】的受控说明书，请联系{contact}申请访问授权。"
            )
            yield format_sse(
                "refused", 
                {
                    "reason": "PERMISSION_DENIED",# 无权限
                    "blocked_models": permission_blocked["blocked_models"], # 被拦住的设备型号列表
                    "contact": contact,
                    "message": refusal_msg,
                    "top1_score": 0.0, # 没有检索到任何文档 0.0
                },
            )# 推给前端拒答原因
            total_ms = int((time.monotonic() - t_start) * 1000) #拒答耗时
            msg_id = await self._persist_final(
                user=user,
                session_id=session_id,
                trace_id=trace_id,
                trace_created_at=trace_created_at,
                pq=pq,
                query_path=query_path,
                outcome=outcome,
                crag_retried=False, # 直接拦住 不让重试
                degraded=False, # 不是模型故障
                queued_ms=0,
                clarify=False, # 不是反向澄清
                refused=True, # 拒答
                answer=refusal_msg,
                safety_warnings=[],
                citations=[],
                verification_warnings=[],
                ttft_ms=None, # 没有模型调用 首次调用None
                total_ms=total_ms, 
                prompt_tokens=0, #0消耗
                completion_tokens=0, 
                route_track="A",
                router_confidence=router_confidence,
                cloud_consent=cloud_consent,
                gateway_decision=gateway_decision,
                fallback_reason="PERMISSION_DENIED",
            )# 把拒答请求存入PG库中
            CHAT_REQUESTS_TOTAL.labels(outcome="refused", path=query_path).inc() # 结果=拒答个数
            yield format_sse(
                "done",
                {
                    "trace_id": trace_id,
                    "trace_created_at": trace_created_at.isoformat(),
                    "message_id": msg_id,
                    "session_id": session_id,
                    "total_ms": total_ms,
                    "route_track": "A",
                    "router_confidence": router_confidence,
                    "cloud_consent": cloud_consent,
                    "gateway_decision": gateway_decision,
                    "fallback_reason": "PERMISSION_DENIED",
                },
            )# 带上拒答的消息ID和耗时
            return

        # 未被上面Guard拦住，但检索结果分数未达到阈值，没有召回任何可用的父文档
        if missing_doc_reason is not None or not outcome.passed_threshold or not outcome.parents:
            if missing_doc_reason is not None: #检测到缺失文档
                refusal_reason = missing_doc_reason["reason"]
                refusal_msg = missing_doc_reason["message"] # 直接使用Guard的拒绝理由
            elif not outcome.doc_meta_map: # 权限内一本页没可见的手册
                refusal_reason = "DOCUMENT_NOT_FOUND"
                refusal_msg = (
                    "当前知识库中暂无您权限范围内的对应电气设备说明书文档，请联系文档管理员（doc_admin）或相关业务人员及时上传更新。"
                )
            else: # 有手册 但是相关性太低没过阈值
                refusal_reason = "BELOW_RERANK_THRESHOLD"
                refusal_msg = (
                    "当前知识库中未检索到与该问题直接相关的说明书依据，系统已拦截低相关性或无关手册召回以防误导。"
                    "请确认设备型号拼写，或联系文档管理员（doc_admin）及相关业务人员更新补充对应手册。"
                )

            # Track B（VLM 图面解读降级润色）：物理隔离于 permission_blocked 之后，仅允许在
            # DOCUMENT_NOT_FOUND / BELOW_RERANK_THRESHOLD 且高置信低风险看图意图下触发。
            tb_prompt_tokens = 0
            tb_completion_tokens = 0
            tb_queued_ms = 0
            tb_ttft_ms: Optional[int] = None
            tb_verification_warnings: List[Dict[str, Any]] = []

            can_try_track_b = (
                self.settings.enable_intent_router
                and self.settings.enable_vlm_fallback_explain
                and refusal_reason in ("DOCUMENT_NOT_FOUND", "BELOW_RERANK_THRESHOLD")
                and image_analysis is not None
                and route_decision.intent == "diagram_overview"
                and route_decision.confidence >= self.settings.router_min_confidence
            )
            if can_try_track_b:
                ocr_full = str(image_analysis.get("ocr_text_full") or "").strip()
                ocr_conf = float(image_analysis.get("ocr_confidence") or 0.0)
                vlm_caption = str(image_analysis.get("vlm_caption") or "").strip()

                has_valid_ocr = (
                    len(ocr_full) >= self.settings.track_b_min_ocr_chars
                    and ocr_conf >= self.settings.track_b_min_ocr_confidence
                )
                has_valid_vlm = len(vlm_caption) >= 20

                if not has_valid_ocr and not has_valid_vlm:
                    fallback_reason = "UNREADABLE_IMAGE"
                else:
                    ocr_for_prompt = (
                        ocr_full
                        if has_valid_ocr
                        else "（本图分辨率偏低，本地 OCR 未提取到清晰文字，请仅基于下方视觉图注进行概览整理，严禁补充图注外的数值与参数）"
                    )
                    tb_budgeted = build_track_b_diagram_messages(
                        settings=self.settings,
                        query=query,
                        ocr_full=ocr_for_prompt,
                        vlm_caption=vlm_caption,
                    )
                    tb_prompt_tokens = tb_budgeted.estimated_prompt_tokens
                    tb_chunks: List[str] = []
                    tb_queued_events: List[str] = []
                    tb_llm_failed = False

                    async def _on_tb_queued(pos: int) -> None:
                        tb_queued_events.append(
                            format_sse(
                                "queued",
                                {
                                    "position": pos,
                                    "message": f"当前推理服务繁忙，您的图纸解读请求正在排队（第 {pos} 位）...",
                                },
                            )
                        )

                    try:
                        async with self.pg.acquire_llm_slot(
                            user_id=user.user_id, worker_pid=worker_pid, on_queued=_on_tb_queued
                        ) as q_ms:
                            for qev in tb_queued_events:
                                yield qev
                            tb_queued_ms = q_ms
                            async for delta, usage in self.llm.stream_chat(
                                messages=tb_budgeted.messages,
                                max_tokens=tb_budgeted.max_output_tokens,
                            ):
                                if delta:
                                    if tb_ttft_ms is None:
                                        tb_ttft_ms = int((time.monotonic() - t_start) * 1000)
                                    tb_chunks.append(delta)
                                if usage:
                                    if usage.get("prompt_tokens"):
                                        tb_prompt_tokens = usage["prompt_tokens"]
                                    if usage.get("completion_tokens"):
                                        tb_completion_tokens = usage["completion_tokens"]
                    except (ConcurrencyQueueTimeoutError, Exception) as exc:
                        if self.backup_llm is not None and not tb_chunks:
                            logger.warning("Track B primary LLM failed (%s); switching to local backup LLM", exc)
                            try:
                                async for delta, usage in self.backup_llm.stream_chat(
                                    messages=tb_budgeted.messages,
                                    max_tokens=tb_budgeted.max_output_tokens,
                                ):
                                    if delta:
                                        if tb_ttft_ms is None:
                                            tb_ttft_ms = int((time.monotonic() - t_start) * 1000)
                                        tb_chunks.append(delta)
                                    if usage:
                                        if usage.get("prompt_tokens"):
                                            tb_prompt_tokens = usage["prompt_tokens"]
                                        if usage.get("completion_tokens"):
                                            tb_completion_tokens = usage["completion_tokens"]
                                if tb_chunks:
                                    fallback_reason = "TRACK_B_LOCAL_BACKUP"
                                else:
                                    tb_llm_failed = True
                            except Exception as bk_exc:
                                tb_llm_failed = True
                                fallback_reason = f"TRACK_B_LLM_ERROR:{type(bk_exc).__name__}"
                                logger.warning("Track B local backup LLM also failed: %s", bk_exc)
                        else:
                            tb_llm_failed = True
                            fallback_reason = f"TRACK_B_LLM_ERROR:{type(exc).__name__}"
                            logger.warning("Track B diagram explanation LLM failed; falling back to v1 refusal: %s", exc)

                    if not tb_llm_failed:
                        draft_answer = "".join(tb_chunks).strip()
                        if not draft_answer:
                            fallback_reason = "TRACK_B_EMPTY_ANSWER"
                        else:
                            # 有达标 OCR 时严格以完整 ocr_full 为依据；纯 VLM 兜底时以 vlm_caption 为依据，严禁编造图注外数值
                            tb_verify_contexts = [ocr_full] if has_valid_ocr else [vlm_caption]
                            tb_report = self.verifier.verify(
                                answer=draft_answer,
                                context_texts=tb_verify_contexts,
                                num_citations=0,
                                strict_mode=True,
                                extra_allowed_texts=[query],
                                require_citations=False,
                            )
                            tb_verification_warnings = tb_report.warnings
                            for w in tb_verification_warnings:
                                VERIFIER_WARNINGS_TOTAL.labels(kind=w.get("kind", "other")).inc()

                            if tb_report.strict_should_downgrade:
                                VERIFIER_WARNINGS_TOTAL.labels(kind="strict_downgrade").inc()
                                fallback_reason = "TRACK_B_STRICT_BLOCKED"
                            else:
                                final_route_track = "B"
                                track_b_banner = {
                                    "severity": "WARNING",
                                    "text": "当前回答仅基于图面视觉识别整理，知识库暂未收录对应原厂手册，严禁直接作为现场接线或调参依据。",
                                    "file_name": "现场图纸视觉识别",
                                    "page_num": None,
                                }
                                yield format_sse(
                                    "safety_warning",
                                    {"expanded": [track_b_banner], "collapsed": []},
                                )
                                yield format_sse("token", {"delta": draft_answer})
                                yield format_sse("verification", tb_report.to_dict())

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
                                    queued_ms=tb_queued_ms,
                                    clarify=False,
                                    refused=False,
                                    answer=draft_answer,
                                    safety_warnings=[track_b_banner],
                                    citations=[],
                                    verification_warnings=tb_verification_warnings,
                                    ttft_ms=tb_ttft_ms,
                                    total_ms=total_ms,
                                    prompt_tokens=tb_prompt_tokens,
                                    completion_tokens=tb_completion_tokens,
                                    route_track="B",
                                    router_confidence=router_confidence,
                                    cloud_consent=cloud_consent,
                                    gateway_decision=gateway_decision,
                                    fallback_reason="",
                                )
                                CHAT_REQUESTS_TOTAL.labels(outcome="ok", path="track_b").inc()
                                yield format_sse(
                                    "done",
                                    {
                                        "trace_id": trace_id,
                                        "trace_created_at": trace_created_at.isoformat(),
                                        "message_id": msg_id,
                                        "session_id": session_id,
                                        "ttft_ms": tb_ttft_ms,
                                        "total_ms": total_ms,
                                        "prompt_tokens": tb_prompt_tokens,
                                        "completion_tokens": tb_completion_tokens,
                                        "degraded": False,
                                        "route_track": "B",
                                        "router_confidence": router_confidence,
                                        "cloud_consent": cloud_consent,
                                        "gateway_decision": gateway_decision,
                                        "fallback_reason": "",
                                    },
                                )
                                return

            yield format_sse(
                "refused",
                {
                    "reason": refusal_reason,
                    "message": refusal_msg,
                    "top1_score": round(outcome.top1_score, 4),
                },
            ) # 推给前端拒答原因
            total_ms = int((time.monotonic() - t_start) * 1000) # 拒答耗时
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
                queued_ms=tb_queued_ms,
                clarify=False,
                refused=True, # 拒答
                answer=refusal_msg, # 存下拒答话术
                safety_warnings=[],
                citations=[],
                verification_warnings=tb_verification_warnings,
                ttft_ms=tb_ttft_ms,
                total_ms=total_ms,
                prompt_tokens=tb_prompt_tokens,
                completion_tokens=tb_completion_tokens,
                route_track=final_route_track,
                router_confidence=router_confidence,
                cloud_consent=cloud_consent,
                gateway_decision=gateway_decision,
                fallback_reason=fallback_reason,
            ) # 把拒答信息和耗时存入PG库中
            CHAT_REQUESTS_TOTAL.labels(outcome="refused", path=query_path).inc() # 结果=拒答次数
            yield format_sse(
                "done",
                {
                    "trace_id": trace_id,
                    "trace_created_at": trace_created_at.isoformat(),
                    "message_id": msg_id,
                    "session_id": session_id,
                    "ttft_ms": tb_ttft_ms,
                    "total_ms": total_ms,
                    "prompt_tokens": tb_prompt_tokens,
                    "completion_tokens": tb_completion_tokens,
                    "route_track": final_route_track,
                    "router_confidence": router_confidence,
                    "cloud_consent": cloud_consent,
                    "gateway_decision": gateway_decision,
                    "fallback_reason": fallback_reason,
                },
            )# 带上拒答的消息ID和耗时
            return

        # Step 4:块级多模型歧义拦截（涉及 3 个以上不同型号，且用户未明确指定）
        if not pq.detected_models and len(outcome.distinct_block_models) > 3:
            models_list = outcome.distinct_block_models[:8]
            clarify_msg = (
                f"检索到多个设备型号均包含相关内容（{', '.join(models_list)}）。"
                "为防止跨型号参数或接线混淆引发安全风险，请明确您正在排查的具体设备型号。"
            )
            yield format_sse(
                "clarify",
                {"message": clarify_msg, "candidate_models": models_list},
            ) # 推给前端拒答消息和候选型号列表
            total_ms = int((time.monotonic() - t_start) * 1000)
            msg_id = await self._persist_final(
                user=user,
                session_id=session_id,
                trace_id=trace_id,
                trace_created_at=trace_created_at,
                pq=pq, # 查询解析结果
                query_path=query_path, # 查询路径
                outcome=outcome, #检索结果
                crag_retried=crag_retried,
                degraded=False,
                queued_ms=0,
                clarify=True,
                refused=False, # 不是拒答
                answer=clarify_msg, # 原因存入库中
                safety_warnings=[],
                citations=[],
                verification_warnings=[],
                ttft_ms=None,
                total_ms=total_ms,
                prompt_tokens=0,
                completion_tokens=0,
                route_track=final_route_track,
                router_confidence=router_confidence,
                cloud_consent=cloud_consent,
                gateway_decision=gateway_decision,
                fallback_reason=fallback_reason,
            )# 把拒答请求存入PG库中
            CHAT_REQUESTS_TOTAL.labels(outcome="clarify", path=query_path).inc() # 结果=拒答请求次数
            yield format_sse(
                "done",
                {
                    "trace_id": trace_id,
                    "trace_created_at": trace_created_at.isoformat(),
                    "message_id": msg_id,
                    "session_id": session_id,
                    "total_ms": total_ms,
                    "route_track": final_route_track,
                    "router_confidence": router_confidence,
                    "cloud_consent": cloud_consent,
                    "gateway_decision": gateway_decision,
                    "fallback_reason": fallback_reason,
                },
            )# 带上拒答的消息ID和耗时
            return 

        # Step 5:代码级双源安全警告（始终在 LLM Token 输出之前发出！）
        # 全书通用警告+局部警告 必须在头部输出
        pinned_warnings = self._collect_dual_source_safety_warnings(
            outcome=outcome,
            operation_tags=pq.operation_tags,
            target_models=pq.detected_models,
        )
        if pinned_warnings["expanded"] or pinned_warnings["collapsed"]:
            yield format_sse("safety_warning", pinned_warnings)

        # Step 5b: 发图或端子/跳线/接线问句 -> 自动注入当前用户权限内的原厂标准端子图谱卡（Graph-in-PG）
        wants_wiring_graph = (
            image_base64 is not None
            or bool(
                re.search(
                    r"(?:端子|跳线|接线|回路|短接|漏型|源型|AI\d|AO\d|DI\d|DO\d|CN\d|\bJ\d{1,2}\b)",
                    effective_query,
                    re.IGNORECASE,
                )
            )
        )
        if wants_wiring_graph and outcome.doc_meta_map and hasattr(self.pg, "query_wiring_graph_snapshots"):
            graph_models: List[str] = []
            for m in list(pq.detected_models or []) + [
                str(p.get("device_model") or "") for p in outcome.parents
            ]:
                ms = m.strip()
                if ms and ms.upper() not in {x.upper() for x in graph_models}:
                    graph_models.append(ms)
                if len(graph_models) >= 2:
                    break
            existing_pids = {str(p.get("parent_id") or "") for p in outcome.parents}
            allowed_doc_ids = list(outcome.doc_meta_map.keys())
            for gm in graph_models:
                try:
                    snaps = await self.pg.query_wiring_graph_snapshots(
                        allowed_doc_ids=allowed_doc_ids,
                        device_model=gm,
                        limit=1,
                    )
                except Exception as wg_exc:
                    logger.debug("Track-A wiring graph lookup skipped (%s): %s", gm, wg_exc)
                    snaps = []
                for s in snaps:
                    sid = str(s.get("parent_id") or "")
                    did = str(s.get("doc_id") or "")
                    if not sid or sid in existing_pids or did not in outcome.doc_meta_map:
                        continue
                    meta = outcome.doc_meta_map[did]
                    outcome.parents.append(
                        {
                            "parent_id": sid,
                            "doc_id": did,
                            "file_name": str(s.get("file_name") or meta.get("file_name") or ""),
                            "brand": str(s.get("brand") or meta.get("brand") or ""),
                            "doc_version": str(s.get("doc_version") or meta.get("doc_version") or ""),
                            "device_model": str(s.get("device_model") or gm),
                            "page_start": int(s.get("page_start") or 1),
                            "page_end": int(s.get("page_end") or s.get("page_start") or 1),
                            "section_path": f"电气端子与接线拓扑图谱 ({s.get('terminal_count', 0)}端子/{s.get('edge_count', 0)}接线)",
                            "content": str(s.get("content") or ""),
                            "rerank_score": 1.0,
                        }
                    )
                    existing_pids.add(sid)

        # Step 6:输出结构化引用（包含确切页码及摘录片段），并提取仅用于检索的图表说明文字。
        gen_parents, _locate_only = partition_chunks_for_rag(outcome.parents) # 可信文本 不可信文本
        citations, all_context_blocks = format_citations_and_context(outcome.parents) # 给客户看的引用列表
        if gen_parents:
            _, context_blocks = format_citations_and_context(gen_parents)
        else:
            context_blocks = all_context_blocks[:1] # 直接拿第一条作为上下文 以防万一 # 全是不可信或者vlm识图的 也要给模型上下文
        yield format_sse("citations", {"citations": citations})# 防止ai拿图进行猜测 增加幻觉

        # Step 7:构建严格受限的提示词（绝不超过 LLM_CONTEXT_LENGTH！）
        if pq.detected_models and 2 <= len(pq.detected_models) <= 3: # 当点名了2-3个型号时 就直接把这些型号传给模型 让模型知道范围
            grouped_models = list(pq.detected_models)
        elif not pq.detected_models and 2 <= len(outcome.distinct_block_models) <= 3:
            grouped_models = outcome.distinct_block_models
        else:
            grouped_models = None
        safety_hint = " ".join(w["text"] for w in pinned_warnings["expanded"][:2]) # 取前两条安全警告作为提示
        budgeted = build_budgeted_messages(
            settings=self.settings,
            query=pq.standalone_query,# 用户问题
            history=llm_safe_history, # 脱敏后的历史对话
            context_blocks=context_blocks, # 可信上下文
            grouped_models=grouped_models, # 2-3个不同型号
            safety_summary_hint=safety_hint, # 安全提示
        ) #按照硬预算去拼接Prompt 

        # Step 8:跨进程 PG 并发控制门控 + 流式生成（或降级为仅检索模式！）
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
            ) #并发排队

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
            ) as q_ms: # 抢占一个LLM推理的并发槽位 如果排队了就会调用_on_queued
                for qev in queued_events:
                    yield qev # 排队事件推给前端
                queued_ms = q_ms # 并发排队耗时

                async for delta, usage in self.llm.stream_chat( # dalta 每次流式吐出来的一小段新文字
                    messages=budgeted.messages, # 提示词
                    max_tokens=budgeted.max_output_tokens, #提示此的最大token数
                ):
                    if delta:# 内容
                        if ttft_ms is None: # 首字吐时间（TTFT）只计算第一次流式输出的时间
                            ttft_ms = int((time.monotonic() - t_start) * 1000)
                            CHAT_TTFT_SECONDS.labels(path=query_path).observe(ttft_ms / 1000.0)
                        answer_chunks.append(delta)
                        if v_mode != "strict": # 如果不是严格模式 就直接流式输出给前端
                            yield format_sse("token", {"delta": delta})
                    if usage: # 如果有使用量统计信息 就更新prompt_tokens和completion_tokens
                        if usage.get("prompt_tokens"):
                            prompt_tokens = usage["prompt_tokens"]
                        if usage.get("completion_tokens"):
                            completion_tokens = usage["completion_tokens"]
                        #流式接收和流式推出
        except (ConcurrencyQueueTimeoutError, Exception) as exc:
            # -----------------------------------------------------------------
            # 按密级秒级容灾路由（主模型 4080S 不可用/关机/超时）：
            #   1. 若无图片 + 全部召回父块满足 allow_cloud_egress=True 且密级 <= fallback_max_sensitivity
            #      (默认 L1_PUBLIC) -> 直切 cloud-llm-gateway /v1/fallback/chat (如 DeepSeek API，零泄密审计)；
            #   2. 否则（L2/L3/L4 或未授权文档或带图请求）-> 绝不外发公网！先试本地备模型 backup_llm；
            #   3. 再不可用 -> 优雅降级为「纯检索原文切片」。
            # -----------------------------------------------------------------
            logger.warning("Primary LLM unavailable or queue timeout (%s); running sensitivity-gated failover", exc)
            recovered = False
            max_fb_rank = SENSITIVITY_RANK.get(self.settings.fallback_max_sensitivity, 1)
            egress_all_ok = bool(outcome.parents) and all(
                bool((outcome.doc_meta_map.get(str(p.get("doc_id") or "")) or {}).get("allow_cloud_egress"))
                for p in outcome.parents
            )
            sens_ok = SENSITIVITY_RANK.get(outcome.max_sensitivity, 99) <= max_fb_rank
            role_ok = user.role.value.lower() in self.settings.cloud_allowed_role_set
            can_cloud_fallback = (
                image_base64 is None
                and self.gateway_client is not None
                and bool(outcome.parents)
                and sens_ok
                and egress_all_ok
                and role_ok
            )
            if not can_cloud_fallback:
                logger.info(
                    "Cloud auto-fallback skipped: has_image=%s gw=%s parents=%d sens=%s<=%s egress_all_ok=%s role_ok=%s",
                    image_base64 is not None,
                    self.gateway_client is not None,
                    len(outcome.parents),
                    outcome.max_sensitivity.value,
                    self.settings.fallback_max_sensitivity.value,
                    egress_all_ok,
                    role_ok,
                )

            # 分支 1：合规低密文档 -> 直切网关外部 API（如 DeepSeek），严格校验哈希 + 无明文审计
            if can_cloud_fallback and self.gateway_client is not None and not answer_chunks:
                fb_evidences = [
                    {
                        "parent_id": str(p["parent_id"]),
                        "doc_id": str(p["doc_id"]),
                        "content": str(p.get("raw_content_for_hash") or p["content"]),
                        "file_name": str(p.get("file_name") or ""),
                        "page_start": int(p.get("page_start") or 1),
                        "page_end": int(p.get("page_end") or p.get("page_start") or 1),
                    }
                    for p in outcome.parents
                    if p.get("parent_id") and p.get("doc_id") and p.get("content")
                ]
                if fb_evidences:
                    fb_res = await self.gateway_client.post_fallback_chat(
                        {
                            "trace_id": trace_id,
                            "user_id": user.user_id,
                            "user_role": user.role.value,
                            "cloud_consent": True,
                            "has_image": False,
                            "phase": "synthesize",
                            "user_query": query,
                            "tool_steps": [
                                {
                                    "call_id": "fb_1",
                                    "tool_name": "search_manuals",
                                    "tool_args": {"query": pq.standalone_query},
                                    "evidences": fb_evidences,
                                }
                            ],
                        }
                    )
                    gateway_decision = fb_res.decision
                    if fb_res.status == "ok" and fb_res.content:
                        recovered = True
                        fallback_reason = "PRIMARY_DOWN_CLOUD_L1_FALLBACK"
                        ttft_ms = int((time.monotonic() - t_start) * 1000)
                        prompt_tokens = fb_res.prompt_tokens or prompt_tokens
                        completion_tokens = fb_res.completion_tokens
                        answer_chunks = [fb_res.content]
                        yield format_sse(
                            "react_step",
                            {
                                "step": 0,
                                "max_steps": 0,
                                "tool": "cloud_fallback",
                                "status": "fallback",
                                "message": "主模型暂不可用，已自动切换至授权低密云端 API 兜底作答（通过安全网关核验）...",
                            },
                        )
                        if v_mode != "strict":
                            yield format_sse("token", {"delta": fb_res.content})

            # 分支 2：高密/未授权外发/云端兜底未命中 -> 尝试本地私有备用模型（全密级不出内网）
            if not recovered and self.backup_llm is not None and not answer_chunks:
                try:
                    yield format_sse(
                        "react_step",
                        {
                            "step": 0,
                            "max_steps": 0,
                            "tool": "local_backup",
                            "status": "fallback",
                            "message": "主模型暂不可用，已自动切换至本地私有备用模型作答（数据不出内网）...",
                        },
                    )
                    async for delta, usage in self.backup_llm.stream_chat(
                        messages=budgeted.messages,
                        max_tokens=budgeted.max_output_tokens,
                    ):
                        if delta:
                            if ttft_ms is None:
                                ttft_ms = int((time.monotonic() - t_start) * 1000)
                            answer_chunks.append(delta)
                            if v_mode != "strict":
                                yield format_sse("token", {"delta": delta})
                        if usage:
                            if usage.get("prompt_tokens"):
                                prompt_tokens = usage["prompt_tokens"]
                            if usage.get("completion_tokens"):
                                completion_tokens = usage["completion_tokens"]
                    if answer_chunks:
                        recovered = True
                        fallback_reason = "PRIMARY_DOWN_LOCAL_BACKUP"
                except Exception as bk_exc:
                    logger.warning("Local backup LLM also unavailable: %s", bk_exc)
                    answer_chunks = []

            # 分支 3：全部模型均不可用 -> 优雅降级为「纯检索原文切片」（绝对零泄密）
            if not recovered:
                degraded = True
                fallback_reason = fallback_reason or "PRIMARY_AND_BACKUP_DOWN_RETRIEVAL_ONLY"
                degraded_msg = (
                    "当前主模型及备用推理服务繁忙或暂不可用，系统已自动切换为【纯检索降级模式】。"
                    "请直接查阅上方置顶安全警示与下方按相关性排序的原版手册切片及页码。"
                )
                answer_chunks = [degraded_msg]  # 清空之前吐了一半的残缺内容 统一替换成降级提示
                yield format_sse("degraded", {"message": degraded_msg, "reason": type(exc).__name__})
            # # Step 8b:降级模式下仍然要输出安全警告和引用列表
        full_answer = "".join(answer_chunks).strip() # 把流式输出的所有片段拼接成完整答案

        # Step 9:生成后确定性引用与电气参数验证
        #生成后校验
        verification_warnings: List[Dict[str, Any]] = []
        if not degraded:# 如果没有降级 就进行验证
            ctx_texts = [p.get("content", "") for p in outcome.parents] # 获取上下文文本
            report = self.verifier.verify(
                answer=full_answer,
                context_texts=ctx_texts,
                num_citations=len(citations),
                strict_mode=(v_mode == "strict"),
                extra_allowed_texts=[query],
                context_meta=outcome.parents,
            ) # 验证答案是否符合上下文和安全规范（纳入本轮用户提问数值白名单与同手册多数值冲突检测）
            verification_warnings = report.warnings # 获取验证警告
            for w in verification_warnings: # 统计验证警告的种类
                VERIFIER_WARNINGS_TOTAL.labels(kind=w.get("kind", "other")).inc()
 
            if report.strict_should_downgrade: # 如果严格模式下验证失败 就降级为仅检索模式
                strict_downgraded = True
                VERIFIER_WARNINGS_TOTAL.labels(kind="strict_downgrade").inc()
                if (
                    report.value_conflicts
                    and not (report.ungrounded_params or report.ungrounded_codes or report.invalid_citations)
                ):
                    conflict_hint = "；".join(
                        w["message"] for w in report.warnings if w.get("kind") == "omitted_conflicting_value"
                    )
                    full_answer = (
                        f"【严格安全模式拦截 · 检测到同手册数值冲突】{conflict_hint}"
                        " 为保障电气操作安全，已拦截单值回答，请直接核对上方安全警示及下方原版手册引用切片。"
                    )
                else:
                    full_answer = (
                        "【严格安全模式拦截】模型生成的回复中存在未在召回说明书原文中匹配到的电气数值或非法引用，"
                        "为保障电气操作安全，已拦截生成文本。请直接查看上方安全警示及下方原版手册引用切片。"
                    )
                yield format_sse("token", {"delta": full_answer}) # 如果严格模式下验证失败 就直接输出拦截提示
            elif v_mode == "strict":
                # 严格模式通过验证 -> 输出已缓冲的验证答案
                yield format_sse("token", {"delta": full_answer})

            yield format_sse("verification", report.to_dict()) # 输出验证报告给前端

        total_ms = int((time.monotonic() - t_start) * 1000)
        flat_warnings = pinned_warnings["expanded"] + pinned_warnings["collapsed"] # 合并安全警告列表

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
            route_track=final_route_track,
            router_confidence=router_confidence,
            cloud_consent=cloud_consent,
            gateway_decision=gateway_decision,
            react_steps=react_steps,
            react_tool_calls=react_tool_calls,
            fallback_reason=fallback_reason,
        ) # 把最终的答案和相关信息存入PG库中

        final_outcome = "degraded" if degraded else "ok" # 如果降级了 就标记为degraded 否则ok
        CHAT_REQUESTS_TOTAL.labels(outcome=final_outcome, path=query_path).inc() # 统计最终结果的次数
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
                "route_track": final_route_track,
                "router_confidence": router_confidence,
                "cloud_consent": cloud_consent,
                "gateway_decision": gateway_decision,
                "react_steps": react_steps,
                "react_tool_calls": react_tool_calls,
                "fallback_reason": fallback_reason,
            },
        ) # 最终输出完成事件给前端 包含消息ID和耗时等信息
    @staticmethod
    def _collect_dual_source_safety_warnings(
        outcome: RetrievalOutcome,
        operation_tags: Sequence[str],
        target_models: Sequence[str],
    ) -> Dict[str, List[Dict[str, Any]]]:
        section_recs: List[SafetyWarningRecord] = []
        global_recs: List[SafetyWarningRecord] = []
        seen_docs = set()

        for p in outcome.parents: # 遍历检索到的父块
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
                )# 如果父块有局部安全警告文本 就创建一个SafetyWarningRecord对象 并添加到section_recs列表中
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
                    ) # 如果父块有全局安全警告 就创建一个SafetyWarningRecord对象 并添加到global_recs列表中

        return build_pinned_safety_warnings(
            section_warnings=section_recs,
            global_warnings=global_recs,
            query_operation_tags=operation_tags,
            target_models=target_models,
            max_non_danger_expanded=3,
        ) # 根据局部和全局安全警告记录 构建最终的安全警告列表 并返回一个字典 包含expanded和collapsed两个列表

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
        route_track: str = "A",
        router_confidence: Optional[float] = None,
        cloud_consent: bool = False,
        gateway_decision: str = "",
        react_steps: int = 0,
        react_tool_calls: int = 0,
        fallback_reason: str = "",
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
        ) # 把最终的答案和相关信息存入PG库中 返回消息ID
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
                "route_track": route_track,
                "router_confidence": router_confidence,
                "cloud_consent": cloud_consent,
                "gateway_decision": gateway_decision,
                "react_steps": react_steps,
                "react_tool_calls": react_tool_calls,
                "fallback_reason": fallback_reason,
            }
        ) # 把查询trace信息存入PG库中
        return msg_id

