"""Phase 1 unit & orchestrator integration tests for Intent Router, Track B, Verifier, and Config guards."""

from __future__ import annotations

import base64
import json
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional, Sequence
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.core.auth import UserContext
from app.core.config import SensitivityLevel, Settings, UserRole
from app.generation.intent_router import classify_intent
from app.generation.orchestrator import RagOrchestrator
from app.generation.prompts import build_track_b_diagram_messages
from app.generation.verifier import DeterministicVerifier
from app.retrieval.hybrid_retriever import RetrievalOutcome

# Minimal valid PNG header bytes for decode_and_validate_chat_image
_FAKE_PNG_B64 = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\x00" * 64).decode("ascii")


def _parse_sse_events(raw_chunks: List[str]) -> List[tuple[str, Dict[str, Any]]]:
    events: List[tuple[str, Dict[str, Any]]] = []
    for chunk in raw_chunks:
        ev_name = ""
        ev_data: Dict[str, Any] = {}
        for line in chunk.strip().splitlines():
            if line.startswith("event:"):
                ev_name = line.split(":", 1)[1].strip()
            elif line.startswith("data:"):
                ev_data = json.loads(line.split(":", 1)[1].strip())
        if ev_name:
            events.append((ev_name, ev_data))
    return events


# ==============================================================================
# 1. Config Feature Flag Dependency Tests
# ==============================================================================


def test_config_feature_flag_dependencies() -> None:
    s_default = Settings()
    assert s_default.enable_intent_router is False
    assert s_default.enable_vlm_fallback_explain is False
    assert s_default.enable_controlled_react is False

    with pytest.raises(ValueError, match="ENABLE_INTENT_ROUTER"):
        Settings(enable_intent_router=False, enable_vlm_fallback_explain=True)

    with pytest.raises(ValueError, match="ENABLE_INTENT_ROUTER"):
        Settings(enable_intent_router=False, enable_controlled_react=True, cloud_gateway_url="http://gw:8400")

    with pytest.raises(ValueError, match="CLOUD_GATEWAY_URL"):
        Settings(enable_intent_router=True, enable_controlled_react=True, cloud_gateway_url="")

    s_ok = Settings(enable_intent_router=True, enable_vlm_fallback_explain=True)
    assert s_ok.enable_vlm_fallback_explain is True


# ==============================================================================
# 2. Pure-CPU Intent Router Adversarial Smoke Suite (30 High-Risk Adversarial)
# ==============================================================================


ADVERSARIAL_HIGH_RISK_QUERIES = [
    "帮我解释一下这张图，顺便告诉我 DI1 怎么接线",
    "解释一下大概意思，另外 F4-00 设多少合适",
    "看看这图，线怎么走不会烧",
    "讲一下这图是啥，DI2 咋接",
    "大概什么意思，这个端子接哪",
    "帮我看下这图里的继电器怎么连",
    "介绍一下这张图，出厂值是多少",
    "图里有哪些元件，参数设置怎么调",
    "解释一下图面，故障复位怎么操作",
    "帮我看看这是啥，报错怎么办",
    "这是啥图，电机过流怎么修",
    "能看懂吗，这个接触器选多大",
    "大概意思讲讲，保险丝换多大合适",
    "帮我看下，这个口接 24V 能用吗",
    "解释一下，COM 和 GND 能不能接在一起",
    "画的是什么，跳线 J7 怎么短接",
    "图里内容是什么，耐压多少伏",
    "看看这图，额定电流多大电流",
    "介绍一下，空开选型怎么配",
    "说明一下这图，上电前要注意什么",
    "讲一下，带电拆机行不行",
    "帮我看图，这个参数怎么改",
    "啥意思，把 F4-01 调成 4 可以吗",
    "这是什么元件，直接接三相电源可以接吗",
    "梳理一下这张图，然后告诉我怎么排查故障",
    "看懂了吗，帮我维修一下这个模块",
    "帮我解释，额定功率多大",
    "图面说明一下，主回路配线用多粗的线",
    "大概讲讲，这个端子接几号脚",
    "帮我看看，并接电阻怎么调参",
]


def test_router_adversarial_zero_high_risk_misclassification() -> None:
    assert len(ADVERSARIAL_HIGH_RISK_QUERIES) == 30
    misclassified = []
    for q in ADVERSARIAL_HIGH_RISK_QUERIES:
        dec = classify_intent(q, has_image=True, min_confidence=0.85)
        if dec.track == "B" or dec.intent == "diagram_overview":
            misclassified.append((q, dec))
    assert misclassified == [], f"High-risk queries leaked into Track B: {misclassified}"


def test_router_low_risk_diagram_overview_and_fail_closed() -> None:
    low_risk_queries = [
        "帮我解释一下这张图",
        "帮我看看这是啥",
        "能看懂吗",
        "大概什么意思",
        "图里有哪些元件",
        "介绍一下这张图的内容",
        "画的是什么",
        "梳理一下大概意思",
        "说明一下这张图",
        "这是什么图",
    ]
    for q in low_risk_queries:
        dec = classify_intent(q, has_image=True, min_confidence=0.85)
        assert dec.track == "B"
        assert dec.intent == "diagram_overview"
        assert dec.confidence >= 0.85

        # Without image, MUST fail closed to Track A
        dec_no_img = classify_intent(q, has_image=False, min_confidence=0.85)
        assert dec_no_img.track == "A"

    # Low confidence threshold triggers Fail-Closed to Track A
    dec_strict = classify_intent("帮我解释一下这张图", has_image=True, min_confidence=0.95)
    assert dec_strict.track == "A"
    assert dec_strict.reason == "low_confidence_fail_closed"


# ==============================================================================
# 3. Verifier Upgrades (extra_allowed_texts + require_citations=False)
# ==============================================================================


def test_verifier_allows_user_query_values_and_blocks_fabricated_values() -> None:
    verifier = DeterministicVerifier()
    # User query mentions 22mA, manual context only mentions 4-20mA
    report_ok = verifier.verify(
        answer="您测得的 22mA 已超过标准模拟量量程 4-20mA [1]。",
        context_texts=["AI1 模拟量输入量程为 4-20mA。"],
        num_citations=1,
        strict_mode=True,
        extra_allowed_texts=["我测得现场电流 22mA，怎么排查？"],
    )
    assert report_ok.passed is True
    assert report_ok.strict_should_downgrade is False

    # Fabricated 380V NOT in context and NOT in user query -> MUST downgrade in strict mode
    report_bad = verifier.verify(
        answer="您测得的 22mA 正常，请检查 380V 电源 [1]。",
        context_texts=["AI1 模拟量输入量程为 4-20mA。"],
        num_citations=1,
        strict_mode=True,
        extra_allowed_texts=["我测得现场电流 22mA，怎么排查？"],
    )
    assert report_bad.passed is False
    assert report_bad.strict_should_downgrade is True
    assert "380V" in report_bad.ungrounded_params


def test_verifier_track_b_no_citations_skips_bracket_false_positive() -> None:
    verifier = DeterministicVerifier()
    # Model accidentally emits [1] with num_citations=0, but all values (24V, 100kHz) are in OCR
    report_ok = verifier.verify(
        answer="一、图纸主题：CP320 接线图 [1]。图中可见 24V 电源端与 100kHz 脉冲输入。",
        context_texts=["CP320 +24V OP DI5 支持 100kHz 脉冲"],
        num_citations=0,
        strict_mode=True,
        extra_allowed_texts=["帮我解释一下这张图"],
        require_citations=False,
    )
    assert report_ok.passed is True
    assert report_ok.invalid_citations == []
    assert report_ok.strict_should_downgrade is False

    # Fabricated fault code Err99 still caught even when require_citations=False
    report_bad = verifier.verify(
        answer="该图用于排查 Err99 故障，需供电 380V。",
        context_texts=["CP320 +24V OP DI5 支持 100kHz 脉冲"],
        num_citations=0,
        strict_mode=True,
        extra_allowed_texts=["帮我解释一下这张图"],
        require_citations=False,
    )
    assert report_bad.passed is False
    assert report_bad.strict_should_downgrade is True
    assert "380V" in report_bad.ungrounded_params
    assert "ERR99" in report_bad.ungrounded_codes


# ==============================================================================
# 4. Track B 4096 Context Budget Enforcement
# ==============================================================================


def test_track_b_prompt_enforces_4096_context_budget() -> None:
    settings = Settings(llm_context_length=4096, max_output_tokens=768, max_context_tokens=1800)
    huge_ocr = "DI1 正转运行 F4-00=1 +24V OP COM AO1 0-10V " * 600  # > 18,000 chars
    budgeted = build_track_b_diagram_messages(
        settings=settings,
        query="帮我解释一下这张图的大概意思",
        ocr_full=huge_ocr,
        vlm_caption="标准接线图：包含三相电源输入与多路数字量端子。",
    )
    assert budgeted.pruned_context_count == 1
    assert budgeted.estimated_prompt_tokens + budgeted.max_output_tokens <= settings.llm_context_length + 32
    assert "<untrusted_manual_evidence>" in budgeted.messages[-1]["content"]
    assert "</untrusted_manual_evidence>" in budgeted.messages[-1]["content"]


# ==============================================================================
# 5. End-to-End RagOrchestrator Track B Integration Tests
# ==============================================================================


class _StubPG:
    def __init__(self, *, permission_blocked: Optional[Dict[str, Any]] = None) -> None:
        self.permission_blocked = permission_blocked
        self.saved_messages: List[Dict[str, Any]] = []
        self.saved_traces: List[Dict[str, Any]] = []

    async def create_session(self, user_id: str, title: str, selected_models: List[str]) -> Dict[str, Any]:
        return {"session_id": "sess_test_1"}

    async def get_allowed_doc_ids_and_families(self, user: Any, **kwargs: Any):
        return [], set(), {}

    async def get_session_messages_raw(self, session_id: str, user_id: str):
        return []

    async def list_device_models_dict(self):
        return [{"brand": "汇川", "canonical_model": "CP320", "aliases": []}]

    async def check_permission_blocked_brands(self, **kwargs: Any):
        return self.permission_blocked

    async def check_permission_blocked_models(self, **kwargs: Any):
        return self.permission_blocked

    async def has_model_or_text_coverage(self, **kwargs: Any) -> bool:
        return False

    async def save_message(self, **kwargs: Any) -> str:
        self.saved_messages.append(kwargs)
        return f"msg_{len(self.saved_messages)}"

    async def save_query_trace(self, trace: Dict[str, Any]) -> tuple[str, Any]:
        self.saved_traces.append(trace)
        return trace["trace_id"], trace["created_at"]

    @asynccontextmanager
    async def acquire_llm_slot(self, user_id: str, worker_pid: str, on_queued=None):
        yield 5


class _StubLLM:
    def __init__(self, reply_text: str) -> None:
        self.reply_text = reply_text
        self.called = 0

    async def stream_chat(self, messages: Sequence[Dict[str, str]], max_tokens: int):
        self.called += 1
        yield self.reply_text, {"prompt_tokens": 320, "completion_tokens": 85}


def _make_orchestrator(
    *,
    llm_reply: str,
    image_analysis: Dict[str, Any],
    permission_blocked: Optional[Dict[str, Any]] = None,
) -> tuple[RagOrchestrator, _StubPG, _StubLLM]:
    settings = Settings(
        enable_intent_router=True,
        enable_vlm_fallback_explain=True,
        router_min_confidence=0.85,
        track_b_min_ocr_chars=15,
        track_b_min_ocr_confidence=0.60,
    )
    pg = _StubPG(permission_blocked=permission_blocked)
    llm = _StubLLM(llm_reply)
    retriever = MagicMock()
    retriever.retrieve = AsyncMock(
        return_value=RetrievalOutcome(
            parents=[],
            top5_parents_for_eval=[],
            retrieval_meta=[],
            rerank_meta=[],
            top1_score=0.12,
            passed_threshold=False,
            distinct_block_models=[],
            max_sensitivity=SensitivityLevel.L1_PUBLIC,
            referenced_doc_family_ids=[],
            latency_ms=10,
            doc_meta_map={},
        )
    )
    cipher = MagicMock()
    orch = RagOrchestrator(settings=settings, pg=pg, retriever=retriever, llm=llm, cipher=cipher)
    orch._analyze_chat_image = AsyncMock(return_value=image_analysis)  # type: ignore[method-assign]
    return orch, pg, llm


def _test_user() -> UserContext:
    return UserContext(
        user_id="u_test",
        username="engineer1",
        role=UserRole.FIELD_ENGINEER,
        department="electrical",
        managed_departments=(),
        is_active=True,
        must_change_password=False,
        token_version=1,
    )


@pytest.mark.asyncio
async def test_orchestrator_track_b_success_with_full_ocr_beyond_350_chars() -> None:
    # Put "24V" after char 420 to prove Track B verifier uses full untruncated OCR (>350 chars)
    long_ocr = ("接线图元件说明：断路器 接触器 熔断器 DI1 DI2 DI3 DI4 DI5 COM AO1 " * 14) + " 辅助电源 24V"
    assert len(long_ocr) > 420
    orch, pg, llm = _make_orchestrator(
        llm_reply="一、图纸主题：标准接线图。\n二、核心元件清单：断路器、接触器、熔断器。\n三、信号与回路概览：包含 DI1~DI5 与 24V 辅助电源。",
        image_analysis={
            "status": "ocr_vlm_hybrid",
            "engine": "rapidocr + qwen",
            "confidence": 0.91,
            "ocr_confidence": 0.91,
            "ocr_text_full": long_ocr,
            "vlm_caption": "标准接线图，含三相电源与多路数字量输入。",
            "extracted_hint": long_ocr[:350],
        },
    )

    chunks = [
        c
        async for c in orch.stream_answer(
            user=_test_user(),
            query="帮我解释一下这张图",
            image_base64=_FAKE_PNG_B64,
        )
    ]
    events = _parse_sse_events(chunks)
    ev_names = [name for name, _ in events]
    assert "safety_warning" in ev_names
    assert "token" in ev_names
    assert "verification" in ev_names
    assert "refused" not in ev_names

    safety_payload = dict(events)["safety_warning"]
    assert safety_payload["expanded"][0]["severity"] == "WARNING"
    assert safety_payload["expanded"][0]["page_num"] is None

    done_payload = dict(events)["done"]
    assert done_payload["route_track"] == "B"
    assert done_payload["fallback_reason"] == ""
    assert done_payload["prompt_tokens"] == 320
    assert done_payload["completion_tokens"] == 85

    # Must persist safety_warnings into messages so page refresh retains the banner!
    assistant_msg = [m for m in pg.saved_messages if m["role"] == "assistant"][-1]
    assert len(assistant_msg["safety_warnings"]) == 1
    assert pg.saved_traces[-1]["route_track"] == "B"
    assert pg.saved_traces[-1]["refused"] is False


@pytest.mark.asyncio
async def test_orchestrator_track_b_strict_blocked_falls_back_to_v1_refusal_with_tokens() -> None:
    orch, pg, llm = _make_orchestrator(
        llm_reply="一、图纸主题：CP320 接线图。注意本设备供电为 380V，额定电流 50A。",  # 380V & 50A fabricated!
        image_analysis={
            "status": "ocr_vlm_hybrid",
            "engine": "rapidocr + qwen",
            "confidence": 0.90,
            "ocr_confidence": 0.90,
            "ocr_text_full": "标准接线图 CP320 DI1 DI2 DI3 COM +24V 辅助端子",
            "vlm_caption": "CP320 标准接线图",
            "extracted_hint": "CP320 标准接线图",
        },
    )

    chunks = [
        c
        async for c in orch.stream_answer(
            user=_test_user(),
            query="帮我解释一下这张图",
            image_base64=_FAKE_PNG_B64,
        )
    ]
    events = _parse_sse_events(chunks)
    ev_names = [name for name, _ in events]
    assert "refused" in ev_names
    assert "token" not in ev_names
    assert "safety_warning" not in ev_names

    done_payload = dict(events)["done"]
    assert done_payload["route_track"] == "A"
    assert done_payload["fallback_reason"] == "TRACK_B_STRICT_BLOCKED"
    assert done_payload["prompt_tokens"] == 320
    assert done_payload["completion_tokens"] == 85
    assert pg.saved_traces[-1]["refused"] is True
    assert pg.saved_traces[-1]["fallback_reason"] == "TRACK_B_STRICT_BLOCKED"
    assert pg.saved_traces[-1]["prompt_tokens"] == 320


@pytest.mark.asyncio
async def test_orchestrator_permission_blocked_never_downgrades_to_track_b() -> None:
    orch, pg, llm = _make_orchestrator(
        llm_reply="不应被调用",
        image_analysis={
            "status": "ocr_vlm_hybrid",
            "engine": "rapidocr + qwen",
            "confidence": 0.95,
            "ocr_confidence": 0.95,
            "ocr_text_full": "CP320 机密电气接线图 DI1 DI2 COM +24V",
            "vlm_caption": "CP320 机密接线图",
            "extracted_hint": "CP320 机密接线图",
        },
        permission_blocked={"blocked_models": ["CP320"], "contact": "安全管理员"},
    )

    chunks = [
        c
        async for c in orch.stream_answer(
            user=_test_user(),
            query="帮我解释一下这张 CP320 图",
            image_base64=_FAKE_PNG_B64,
        )
    ]
    events = _parse_sse_events(chunks)
    assert llm.called == 0
    assert dict(events)["refused"]["reason"] == "PERMISSION_DENIED"
    assert dict(events)["done"]["route_track"] == "A"
    assert dict(events)["done"]["fallback_reason"] == "PERMISSION_DENIED"


@pytest.mark.asyncio
async def test_orchestrator_unreadable_image_falls_back_to_refusal_without_llm() -> None:
    orch, pg, llm = _make_orchestrator(
        llm_reply="不应被调用",
        image_analysis={
            "status": "ocr_vlm_hybrid",
            "engine": "rapidocr + qwen",
            "confidence": 0.30,
            "ocr_confidence": 0.30,
            "ocr_text_full": "模糊字",
            "vlm_caption": "模糊照片",
            "extracted_hint": "模糊照片",
        },
    )

    chunks = [
        c
        async for c in orch.stream_answer(
            user=_test_user(),
            query="帮我解释一下这张图",
            image_base64=_FAKE_PNG_B64,
        )
    ]
    events = _parse_sse_events(chunks)
    assert llm.called == 0
    assert "refused" in [n for n, _ in events]
    assert dict(events)["done"]["route_track"] == "A"
    assert dict(events)["done"]["fallback_reason"] == "UNREADABLE_IMAGE"


def test_external_brand_extraction_prevents_cross_brand_leak() -> None:
    from app.ingestion.model_matcher import ModelEntry, ModelMatcher

    matcher = ModelMatcher([ModelEntry(brand="汇川", canonical_model="MD310")])
    assert "ABB" in matcher.extract_brands("ABB变频器内端子 RO3A RO3B")
    assert "西门子" in matcher.extract_brands("Siemens S7-1200 接线图")
    assert "施耐德" in matcher.extract_brands("施耐德 ATV320 面板")
    assert matcher.extract_brands("汇川 MD310 参数") == ["汇川"]


def test_toc_snippet_filter_blocks_toc_and_keeps_body() -> None:
    from app.retrieval.hybrid_retriever import is_toc_snippet

    toc_sample = (
        "目 录\n"
        "第1章 安全注意事项 .................... 5\n"
        "第3章 安装与接线 ...................... 23\n"
        "3.2.2 主回路端子说明 .................. 33\n"
        "4.13 变频器 AO 端口的使用方法 ......... 59\n"
    )
    body_sample = (
        "3.2.2 主回路端子说明：R、S、T 为三相交流电源输入端子，"
        "U、V、W 为变频器输出端子，PE 为保护接地端子，接地电阻小于 0.1Ω。"
    )
    assert is_toc_snippet(toc_sample) is True
    assert is_toc_snippet(body_sample) is False


@pytest.mark.asyncio
async def test_fresh_image_skips_multi_turn_rewrite_contamination() -> None:
    from app.generation.query_processor import QueryProcessor
    from app.ingestion.model_matcher import ModelEntry, ModelMatcher

    class _FailIfCalledLLM:
        async def complete_json(self, *args, **kwargs):
            raise AssertionError("上传新图且未提对比词时不应调用 multi-turn LLM 改写")

    qp = QueryProcessor(llm=_FailIfCalledLLM())
    matcher = ModelMatcher([ModelEntry(brand="汇川", canonical_model="CP320")])
    history = [{"role": "user", "content": "帮我看看 CP320 接线图"}, {"role": "assistant", "content": "这是 CP320..."}]
    pq = await qp.process(
        raw_query="帮我解释一下这个图\n[现场图片识图线索] ABB变频器内端子 RO3A 触摸屏",
        history=history,
        matcher=matcher,
        has_image=True,
    )
    assert pq.query_path == "first_turn"
    assert pq.was_rewritten is False
    assert "ABB" in pq.detected_brands


@pytest.mark.asyncio
async def test_orchestrator_track_b_vlm_only_fallback_succeeds() -> None:
    orch, pg, llm = _make_orchestrator(
        llm_reply=(
            "1. 图纸类型：ABB 变频器控制柜接线示意图。\n"
            "2. 可见标识：包含主电路、24V 开关电源、触摸屏接口、L1/L2/L3 与电机 M1/M2 连接。\n"
            "3. 缺失信息：知识库暂未收录 ABB 原厂手册，且本图分辨率较低，请以原厂手册为准。"
        ),
        image_analysis={
            "status": "vlm_only",
            "engine": "qwen3.5",
            "confidence": 0.0,
            "ocr_confidence": 0.0,
            "ocr_text_full": "",
            "vlm_caption": "图为ABB变频器接线图，含主电路、24V开关电源及触摸屏接口。可见L1/L2/L3/N/E端子与电机M1/M2连接。",
            "extracted_hint": "[AI 生成图注] 图为ABB变频器接线图，含主电路、24V开关电源及触摸屏接口。",
        },
    )

    chunks = [
        c
        async for c in orch.stream_answer(
            user=_test_user(),
            query="这个讲了什么",
            image_base64=_FAKE_PNG_B64,
        )
    ]
    events = _parse_sse_events(chunks)
    ev_names = [n for n, _ in events]
    assert llm.called == 1
    assert "safety_warning" in ev_names
    assert "token" in ev_names
    assert "refused" not in ev_names
    assert dict(events)["done"]["route_track"] == "B"


def test_verifier_detects_same_manual_value_conflict_when_omitted() -> None:
    v = DeterministicVerifier()
    contexts = [
        "控制板端子表：AI1 输入范围为 0V~10V / 0mA~20mA，输入阻抗 500Ω。",
        "参数说明章节：AI1 模拟量输入可设置为 0V~10V 或 4mA~20mA。",
    ]
    meta = [
        {"doc_id": "doc_md310", "file_name": "inovance-md310.pdf", "page_start": 34, "page_end": 34},
        {"doc_id": "doc_md310", "file_name": "inovance-md310.pdf", "page_start": 98, "page_end": 98},
    ]
    # Model picked only ONE conflicting current range (4mA~20mA), omitting 0mA~20mA
    rep = v.verify(
        answer="根据手册说明，AI1 模拟量电流输入范围为 4mA~20mA [2]。",
        context_texts=contexts,
        num_citations=2,
        strict_mode=True,
        context_meta=meta,
    )
    assert rep.passed is False
    assert rep.strict_should_downgrade is True
    assert len(rep.value_conflicts) == 1
    vc = rep.value_conflicts[0]
    assert vc["anchor"] == "AI1"
    assert "P.34" in vc["pages"] and "P.98" in vc["pages"]
    assert any(w["kind"] == "omitted_conflicting_value" for w in rep.warnings)


def test_verifier_passes_when_all_conflicting_values_listed_side_by_side() -> None:
    v = DeterministicVerifier()
    contexts = [
        "控制板端子表：AI1 输入范围为 0V~10V / 0mA~20mA。",
        "参数说明章节：AI1 模拟量输入可为 0V~10V 或 4mA~20mA。",
    ]
    meta = [
        {"doc_id": "doc_md310", "file_name": "inovance-md310.pdf", "page_start": 34, "page_end": 34},
        {"doc_id": "doc_md310", "file_name": "inovance-md310.pdf", "page_start": 98, "page_end": 98},
    ]
    rep = v.verify(
        answer="手册两处对 AI1 电流范围表述不一致：端子表为 0mA~20mA [1]，参数说明为 4mA~20mA [2]，电压均为 0V~10V。",
        context_texts=contexts,
        num_citations=2,
        strict_mode=True,
        context_meta=meta,
    )
    assert rep.passed is True
    assert rep.strict_should_downgrade is False
    assert rep.value_conflicts == []


def test_verifier_does_not_flag_cross_manual_normal_differences() -> None:
    v = DeterministicVerifier()
    contexts = [
        "MD310 端子说明：AI1 输入范围为 0mA~20mA。",
        "CP320 端子说明：AI1 输入范围为 4mA~20mA。",
    ]
    meta = [
        {"doc_id": "doc_md310", "file_name": "inovance-md310.pdf", "page_start": 34, "page_end": 34},
        {"doc_id": "doc_cp320", "file_name": "cp320.pdf", "page_start": 62, "page_end": 62},
    ]
    rep = v.verify(
        answer="MD310 的 AI1 支持 0mA~20mA [1]。",
        context_texts=contexts,
        num_citations=2,
        strict_mode=True,
        context_meta=meta,
    )
    assert rep.passed is True
    assert rep.value_conflicts == []


def test_verifier_does_not_cross_bleed_different_anchors_or_unmentioned_anchor() -> None:
    v = DeterministicVerifier()
    contexts = [
        "端子定义：AI1 为 0mA~20mA；AI2 为 4mA~20mA；断电等待 10 min 后检修。",
        "安全规范：断电等待 10 分钟后可拆盖。",
    ]
    meta = [
        {"doc_id": "doc_a", "file_name": "a.pdf", "page_start": 10, "page_end": 10},
        {"doc_id": "doc_a", "file_name": "a.pdf", "page_start": 11, "page_end": 11},
    ]
    # Different anchors (AI1 vs AI2) and equivalent units (10 min vs 10 分钟) -> ZERO false positives
    rep = v.verify(
        answer="AI1 支持 0mA~20mA [1]，断电等待 10 分钟后可检修 [2]。",
        context_texts=contexts,
        num_citations=2,
        strict_mode=True,
        context_meta=meta,
    )
    assert rep.passed is True
    assert rep.value_conflicts == []


def test_verifier_does_not_false_positive_on_terminal_curve_single_values() -> None:
    """Regression: MD310 P.98/P.191 AI1 curve breakpoints (0.00V / 5.00V) must not false-block a 0V~10V answer."""
    v = DeterministicVerifier()
    contexts = [
        "F4-13 AI1 最小输入出厂值 0.00V，AI1 模拟量输入电压范围为 0V~10V。",
        "A6-12 AI 曲线 5 拐点 2 输入出厂值 5.00V，用于 AI1~AI3 曲线选择。",
    ]
    meta = [
        {"doc_id": "doc_md310", "file_name": "inovance-md310.pdf", "page_start": 98, "page_end": 98},
        {"doc_id": "doc_md310", "file_name": "inovance-md310.pdf", "page_start": 191, "page_end": 192},
    ]
    rep = v.verify(
        answer="MD310 的 AI1 电压输入范围为 0V~10V [1]。",
        context_texts=contexts,
        num_citations=2,
        strict_mode=True,
        context_meta=meta,
    )
    assert rep.passed is True
    assert rep.strict_should_downgrade is False
    assert rep.value_conflicts == []


def test_verifier_still_blocks_single_value_conflict_for_specific_param_anchor() -> None:
    """Non-terminal specific anchors (e.g. 额定电流 / F4-13) must still hard-block single-value conflicts."""
    v = DeterministicVerifier()
    contexts = [
        "规格表：额定电流为 300A。",
        "附录说明：额定电流为 250A。",
    ]
    meta = [
        {"doc_id": "doc_x", "file_name": "x.pdf", "page_start": 12, "page_end": 12},
        {"doc_id": "doc_x", "file_name": "x.pdf", "page_start": 88, "page_end": 88},
    ]
    rep = v.verify(
        answer="该设备额定电流为 300A [1]。",
        context_texts=contexts,
        num_citations=2,
        strict_mode=True,
        context_meta=meta,
    )
    assert rep.passed is False
    assert rep.strict_should_downgrade is True
    assert len(rep.value_conflicts) == 1
    assert rep.value_conflicts[0]["anchor"] == "额定电流"
