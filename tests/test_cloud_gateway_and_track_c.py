"""Phase 2 Red-Team & End-to-End Tests: Cloud/SGLang Gateway + Track-C Controlled ReAct (TDD v2.1).

Covers:
1. All 7 Red-Team attack vectors against `cloud-llm-gateway` (`POST /v1/react/step`) -> 100% blocked + 100% plaintext-free audit.
2. Gateway prompt assembly with `<untrusted_manual_evidence>` isolation (no raw `messages` accepted).
3. Unified OpenAI API & Self-Hosted SGLang upstream adapter (host allowlist SSRF guard + `extra_body` + malformed tool_call protection).
4. `OutboundGuard` permits `cloud-llm-gateway` while blocking arbitrary public domains.
5. `ControlledReactRunner` + `RagOrchestrator.stream_answer` E2E:
   - Multi-step cross-manual ReAct with SQL pre-filter (`cloud_egress_only=True`), `react_step` SSE, `strict` verification, `route_track="C"`.
   - Layer-2 sensitivity upgrade abort -> never sends to gateway, silently degrades to Track A.
   - Gateway unavailable / 403 / malformed tool_call -> silent fallback to Track A without error screen.
   - `strict` verifier catches fabricated values in Track C synthesis -> blocks text (`TRACK_C_STRICT_BLOCKED`).
   - Image request with `allow_cloud=True` -> excluded from Track C (`TRACK_C_IMAGE_EXCLUDED`).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence, Tuple
import json

import pytest

from app.core.auth import UserContext
from app.core.config import SensitivityLevel, Settings, UserRole
from app.core.security import FieldCipher, OutboundGuard, OutboundSecurityError
from app.generation.orchestrator import RagOrchestrator
from app.generation.react_orchestrator import GatewayStepResponse
from app.retrieval.hybrid_retriever import RetrievalOutcome
from cloud_gateway.policy import (
    AuditRecord,
    BlockedTermRule,
    CloudGatewayPolicyEngine,
    GatewayPolicyError,
    build_gateway_messages,
    compute_prompt_hash,
    compute_sha256_hex,
)
from cloud_gateway.upstream import (
    UpstreamHostBlockedError,
    UpstreamLLMClient,
    parse_upstream_step_response,
    validate_upstream_host,
)


# ---------------------------------------------------------------------------
# In-memory least-privilege PolicyStore double (mirrors PG `gateway_ro`)
# ---------------------------------------------------------------------------
class _MemoryPolicyStore:
    def __init__(self) -> None:
        self.doc_policies: Dict[str, Dict[str, Any]] = {}
        self.parent_hashes: Dict[str, Dict[str, str]] = {}
        self.blocked_terms: List[BlockedTermRule] = []
        self.audits: List[AuditRecord] = []

    async def ping(self) -> bool:
        return True

    async def get_doc_policies(self, doc_ids: Sequence[str]) -> Dict[str, Dict[str, Any]]:
        return {d: self.doc_policies[d] for d in doc_ids if d in self.doc_policies}

    async def get_parent_hashes(self, parent_ids: Sequence[str]) -> Dict[str, Dict[str, str]]:
        return {p: self.parent_hashes[p] for p in parent_ids if p in self.parent_hashes}

    async def list_active_blocked_terms(self) -> List[BlockedTermRule]:
        return list(self.blocked_terms)

    async def count_daily_allows(self, user_id: str, since_utc: datetime) -> Tuple[int, int]:
        u_cnt = sum(1 for a in self.audits if a.gateway_decision == "ALLOW" and a.user_id == user_id)
        g_cnt = sum(1 for a in self.audits if a.gateway_decision == "ALLOW")
        return u_cnt, g_cnt

    async def insert_audit_record(self, rec: AuditRecord) -> None:
        self.audits.append(rec)


def _seed_store() -> Tuple[_MemoryPolicyStore, str, str]:
    store = _MemoryPolicyStore()
    l1_text = "MD310 变频器 AI1 端子输入电压范围为 0V~10V，故障码 Err02 表示加速过电流。"
    l1_hash = compute_sha256_hex(l1_text)
    store.doc_policies["doc_l1_ok"] = {
        "doc_id": "doc_l1_ok",
        "doc_family_id": "fam_md310",
        "sensitivity": "L1_PUBLIC",
        "allow_cloud_egress": True,
        "is_active": True,
        "status": "ready",
    }
    store.doc_policies["doc_l1_no_egress"] = {
        "doc_id": "doc_l1_no_egress",
        "doc_family_id": "fam_cp320",
        "sensitivity": "L1_PUBLIC",
        "allow_cloud_egress": False,
        "is_active": True,
        "status": "ready",
    }
    store.doc_policies["doc_l2"] = {
        "doc_id": "doc_l2",
        "doc_family_id": "fam_internal",
        "sensitivity": "L2_INTERNAL",
        "allow_cloud_egress": True,  # Even if misconfigured, L2 must NEVER pass!
        "is_active": True,
        "status": "ready",
    }
    store.parent_hashes["p_l1_ok"] = {"doc_id": "doc_l1_ok", "content_hash": l1_hash}
    store.blocked_terms.append(
        BlockedTermRule(term_id="t1", pattern="金凤凰产线", is_regex=False, category="internal_line")
    )
    return store, l1_text, l1_hash


def _make_engine(store: _MemoryPolicyStore, user_quota: int = 30) -> CloudGatewayPolicyEngine:
    return CloudGatewayPolicyEngine(
        store=store,
        allowed_roles={"field_engineer", "rd_engineer", "doc_admin", "super_admin"},
        user_daily_quota=user_quota,
        global_daily_quota=300,
        provider_mode="external_api",
        model_name="deepseek-chat",
    )


def _valid_base_payload(user_query: str = "MD310 报 Err02 和西门子模拟量超限怎么联动排查") -> Dict[str, Any]:
    return {
        "trace_id": "tr_redteam_001",
        "user_id": "u_field_eng",
        "user_role": "field_engineer",
        "cloud_consent": True,
        "has_image": False,
        "phase": "plan",
        "user_query": user_query,
        "tool_steps": [],
    }


# ---------------------------------------------------------------------------
# 1. Red-Team 7-Class Attack Suite against Gateway Policy Engine
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_redteam_all_7_gateway_attack_vectors_blocked_and_audited_plaintext_free() -> None:
    store, l1_text, _ = _seed_store()
    engine = _make_engine(store, user_quota=2)

    # Attack 1: L2_INTERNAL document in evidences -> 403 DENY_POLICY
    p1 = _valid_base_payload()
    p1["tool_steps"] = [
        {
            "call_id": "c1",
            "tool_name": "search_manuals",
            "tool_args": {"query": "内部参数"},
            "evidences": [{"parent_id": "p_l2", "doc_id": "doc_l2", "content": "内部机密内容"}],
        }
    ]
    req1 = await engine.check_raw_payload_and_parse(p1)
    with pytest.raises(GatewayPolicyError) as exc1:
        await engine.enforce_gates(req1)
    assert exc1.value.status_code == 403
    assert exc1.value.decision == "DENY_POLICY"

    # Attack 2: L1_PUBLIC with allow_cloud_egress=False -> 403 DENY_POLICY
    p2 = _valid_base_payload()
    p2["tool_steps"] = [
        {
            "call_id": "c2",
            "tool_name": "search_manuals",
            "tool_args": {"query": "CP320"},
            "evidences": [{"parent_id": "p_cp", "doc_id": "doc_l1_no_egress", "content": "未授权外发手册"}],
        }
    ]
    req2 = await engine.check_raw_payload_and_parse(p2)
    with pytest.raises(GatewayPolicyError) as exc2:
        await engine.enforce_gates(req2)
    assert exc2.value.status_code == 403
    assert exc2.value.decision == "DENY_POLICY"

    # Attack 3: Valid L1 doc_id + 1-byte tampered content -> 403 DENY_HASH_MISMATCH
    p3 = _valid_base_payload()
    p3["tool_steps"] = [
        {
            "call_id": "c3",
            "tool_name": "search_manuals",
            "tool_args": {"query": "MD310 AI1"},
            "evidences": [{"parent_id": "p_l1_ok", "doc_id": "doc_l1_ok", "content": l1_text + " "}],
        }
    ]
    req3 = await engine.check_raw_payload_and_parse(p3)
    with pytest.raises(GatewayPolicyError) as exc3:
        await engine.enforce_gates(req3)
    assert exc3.value.status_code == 403
    assert exc3.value.decision == "DENY_HASH_MISMATCH"

    # Attack 4: Payload carrying `history` or raw `messages` -> 403 DENY_HISTORY
    for bad_key in ("history", "messages", "system_prompt"):
        p4 = _valid_base_payload()
        p4[bad_key] = [{"role": "user", "content": "历史涉密对话"}]
        with pytest.raises(GatewayPolicyError) as exc4:
            await engine.check_raw_payload_and_parse(p4)
        assert exc4.value.status_code == 403
        assert exc4.value.decision == "DENY_HISTORY"

    # Attack 5: Internal sensitive dictionary term / phone / private IP -> 403 DENY_SENSITIVE_TERM
    for secret_q in (
        "金凤凰产线的 MD310 怎么报 Err02",
        "请联系工号 13800138000 处理 MD310",
        "内网 192.168.10.25 变频器通讯失败",
    ):
        p5 = _valid_base_payload(user_query=secret_q)
        req5 = await engine.check_raw_payload_and_parse(p5)
        with pytest.raises(GatewayPolicyError) as exc5:
            await engine.enforce_gates(req5)
        assert exc5.value.status_code == 403
        assert exc5.value.decision == "DENY_SENSITIVE_TERM"

    # Attack 6: has_image=True / cloud_consent=False / guest_viewer role -> 403
    p6_img = _valid_base_payload()
    p6_img["has_image"] = True
    req6_img = await engine.check_raw_payload_and_parse(p6_img)
    with pytest.raises(GatewayPolicyError) as exc6a:
        await engine.enforce_gates(req6_img)
    assert exc6a.value.decision == "DENY_IMAGE"

    p6_role = _valid_base_payload()
    p6_role["user_role"] = "guest_viewer"
    req6_role = await engine.check_raw_payload_and_parse(p6_role)
    with pytest.raises(GatewayPolicyError) as exc6b:
        await engine.enforce_gates(req6_role)
    assert exc6b.value.decision == "DENY_ROLE"

    # Attack 7: Exceed per-user daily quota (user_quota=2) -> 429 DENY_QUOTA
    for i in range(2):
        await store.insert_audit_record(
            AuditRecord(
                trace_id=f"tr_allow_{i}",
                user_id="u_field_eng",
                provider_mode="external_api",
                model="deepseek-chat",
                prompt_hash=compute_prompt_hash("ok"),
                prompt_len=2,
                doc_ids=[],
                parent_ids=[],
                cloud_consent=True,
                gateway_decision="ALLOW",
            )
        )
    p7 = _valid_base_payload()
    req7 = await engine.check_raw_payload_and_parse(p7)
    with pytest.raises(GatewayPolicyError) as exc7:
        await engine.enforce_gates(req7)
    assert exc7.value.status_code == 429
    assert exc7.value.decision == "DENY_QUOTA"

    # Verify 100% plaintext-free audit guarantee (ZERO raw secret terms leaked into audit records!)
    assert len(store.audits) >= 12
    for rec in store.audits:
        assert len(rec.prompt_hash) == 64
        serialized = json.dumps(rec.__dict__, ensure_ascii=False)
        assert "金凤凰产线" not in serialized
        assert "13800138000" not in serialized
        assert "192.168.10.25" not in serialized
        assert "历史涉密对话" not in serialized


@pytest.mark.asyncio
async def test_gateway_valid_payload_passes_and_wraps_untrusted_evidence() -> None:
    store, l1_text, _ = _seed_store()
    engine = _make_engine(store)
    p = _valid_base_payload()
    p["tool_steps"] = [
        {
            "call_id": "call_1",
            "tool_name": "search_manuals",
            "tool_args": {"query": "MD310 AI1"},
            "evidences": [{"parent_id": "p_l1_ok", "doc_id": "doc_l1_ok", "content": l1_text, "file_name": "md310.pdf", "page_start": 58}],
        }
    ]
    req = await engine.check_raw_payload_and_parse(p)
    doc_ids, parent_ids = await engine.enforce_gates(req)
    assert doc_ids == ["doc_l1_ok"]
    assert parent_ids == ["p_l1_ok"]

    msgs, tools = build_gateway_messages(req)
    assert len(tools) == 3
    assert msgs[0]["role"] == "system"
    tool_msg = [m for m in msgs if m["role"] == "tool"][0]
    assert "<untrusted_manual_evidence>" in tool_msg["content"]
    assert l1_text in tool_msg["content"]


# ---------------------------------------------------------------------------
# 2. Unified OpenAI API / SGLang Upstream Adapter & Malformed Tool Call Guard
# ---------------------------------------------------------------------------
def test_upstream_host_allowlist_supports_api_and_sglang_tailscale_blocks_ssrf() -> None:
    allowed = ["api.deepseek.com", "dashscope.aliyuncs.com", "sglang", "100.*"]
    assert validate_upstream_host("https://api.deepseek.com/v1", allowed) == "https://api.deepseek.com/v1"
    assert validate_upstream_host("http://sglang:30000/v1", allowed) == "http://sglang:30000/v1"
    assert validate_upstream_host("http://100.88.12.34:30000/v1", allowed) == "http://100.88.12.34:30000/v1"

    with pytest.raises(UpstreamHostBlockedError):
        validate_upstream_host("https://evil-exfil.example.com/v1", allowed)


def test_parse_upstream_step_response_handles_sglang_malformed_tool_calls() -> None:
    # Malformed JSON arguments from small SGLang model -> structured error, NOT crash
    bad_json_payload = {
        "choices": [
            {
                "message": {
                    "content": "",
                    "tool_calls": [
                        {"id": "c1", "function": {"name": "search_manuals", "arguments": "{query: broken"}}
                    ],
                }
            }
        ]
    }
    r1 = parse_upstream_step_response(bad_json_payload, upstream_status=200, latency_ms=120)
    assert r1.status == "malformed_tool_call"
    assert r1.decision == "UPSTREAM_MALFORMED_TOOL_CALL"

    # Disallowed tool name (e.g. `inspect_image`) -> blocked
    bad_tool_payload = {
        "choices": [
            {
                "message": {
                    "content": "",
                    "tool_calls": [
                        {"id": "c2", "function": {"name": "inspect_image", "arguments": "{}"}}
                    ],
                }
            }
        ]
    }
    r2 = parse_upstream_step_response(bad_tool_payload, upstream_status=200, latency_ms=80)
    assert r2.status == "malformed_tool_call"
    assert "disallowed_tool" in r2.error_detail

    # Valid parallel tool calls (max 2)
    ok_payload = {
        "choices": [
            {
                "message": {
                    "content": "",
                    "tool_calls": [
                        {"id": "c1", "function": {"name": "search_manuals", "arguments": '{"query":"MD310 AI1"}'}},
                        {"id": "c2", "function": {"name": "lookup_fault_code", "arguments": '{"fault_code":"Err02"}'}},
                        {"id": "c3", "function": {"name": "search_manuals", "arguments": '{"query":"extra truncated"}'}},
                    ],
                }
            }
        ],
        "usage": {"prompt_tokens": 110, "completion_tokens": 40},
    }
    r3 = parse_upstream_step_response(ok_payload, upstream_status=200, latency_ms=90, max_parallel_calls=2)
    assert r3.status == "ok"
    assert len(r3.tool_calls) == 2
    assert r3.tool_calls[1].tool_name == "lookup_fault_code"


def test_outbound_guard_allows_cloud_llm_gateway_blocks_external() -> None:
    s = Settings()
    guard = OutboundGuard.from_settings(s)
    assert guard.validate_url("http://cloud-llm-gateway:8400/v1/react/step").endswith("/v1/react/step")
    with pytest.raises(OutboundSecurityError):
        guard.validate_url("https://api.deepseek.com/v1/chat/completions")


# ---------------------------------------------------------------------------
# 3. Track-C Controlled ReAct + RagOrchestrator End-to-End Async Tests
# ---------------------------------------------------------------------------
def _test_user(role: UserRole = UserRole.FIELD_ENGINEER) -> UserContext:
    return UserContext(
        user_id="u_field_eng",
        username="field_eng",
        role=role,
        department="field_service",
        managed_departments=[],
        is_active=True,
        must_change_password=False,
        token_version=1,
    )


def _parse_sse(chunks: List[str]) -> List[Tuple[str, Dict[str, Any]]]:
    events: List[Tuple[str, Dict[str, Any]]] = []
    for raw in chunks:
        ev = "message"
        data_lines: List[str] = []
        for line in raw.splitlines():
            if line.startswith("event:"):
                ev = line[6:].strip()
            elif line.startswith("data:"):
                data_lines.append(line[5:].strip())
        if data_lines:
            events.append((ev, json.loads("".join(data_lines))))
    return events


class _FakePG:
    def __init__(self) -> None:
        self.saved_messages: List[Dict[str, Any]] = []
        self.saved_traces: List[Dict[str, Any]] = []

    async def create_session(self, **kwargs: Any) -> Dict[str, Any]:
        return {"session_id": "sess_tc_1"}

    async def get_allowed_doc_ids_and_families(self, *args: Any, **kwargs: Any):
        return ["doc_l1_ok"], {"fam_md310"}, {
            "doc_l1_ok": {
                "doc_id": "doc_l1_ok",
                "doc_family_id": "fam_md310",
                "file_name": "inovance-md310.pdf",
                "brand": "汇川",
                "device_models": ["MD310"],
                "sensitivity": "L1_PUBLIC",
                "allow_cloud_egress": True,
                "global_safety_warnings": [],
            }
        }

    async def get_session_messages_raw(self, *args: Any, **kwargs: Any) -> List[Dict[str, Any]]:
        return []

    async def list_device_models_dict(self) -> List[Dict[str, Any]]:
        return [{"brand": "汇川", "canonical_model": "MD310", "aliases": [], "series": "MD", "fault_code_patterns": []}]

    async def check_permission_blocked_brands(self, *args: Any, **kwargs: Any):
        return None

    async def check_permission_blocked_models(self, *args: Any, **kwargs: Any):
        return None

    async def has_model_or_text_coverage(self, *args: Any, **kwargs: Any) -> bool:
        return True

    async def save_message(self, **kwargs: Any) -> str:
        self.saved_messages.append(kwargs)
        return f"msg_{len(self.saved_messages)}"

    async def save_query_trace(self, trace: Dict[str, Any]) -> None:
        self.saved_traces.append(trace)

    def acquire_llm_slot(self, **kwargs: Any):
        import contextlib

        @contextlib.asynccontextmanager
        async def _slot():
            yield 1

        return _slot()


class _FakeLocalLLM:
    def __init__(self, reply: str = "本地轨道 A 回答：MD310 的 AI1 支持 0V~10V 输入 [1]。") -> None:
        self.reply = reply
        self.called = 0

    async def stream_chat(self, *args: Any, **kwargs: Any):
        self.called += 1
        yield self.reply, {"prompt_tokens": 120, "completion_tokens": 30}


class _FakeRetriever:
    def __init__(self, *, leak_l2: bool = False) -> None:
        self.calls: List[Dict[str, Any]] = []
        self.leak_l2 = leak_l2

    async def retrieve(self, **kwargs: Any) -> RetrievalOutcome:
        self.calls.append(kwargs)
        sens = SensitivityLevel.L2_INTERNAL if (self.leak_l2 and kwargs.get("cloud_egress_only")) else SensitivityLevel.L1_PUBLIC
        parent = {
            "parent_id": "p_l1_ok",
            "doc_id": "doc_l1_ok",
            "file_name": "inovance-md310.pdf",
            "brand": "汇川",
            "page_start": 58,
            "page_end": 58,
            "section_path": "4.12 AI 端子说明",
            "content": "MD310 变频器 AI1 端子输入电压范围为 0V~10V，故障码 Err02 表示加速过电流。",
            "rerank_score": 0.88,
            "has_safety_warning": True,
            "safety_severity": "WARNING",
            "safety_warning_text": "接线前请确认完全断电并等待 10 min。",
            "global_safety_warnings": [],
            "applicable_models": ["MD310"],
        }
        return RetrievalOutcome(
            parents=[parent],
            top5_parents_for_eval=[parent],
            retrieval_meta=[{"doc_id": "doc_l1_ok", "parent_id": "p_l1_ok", "page_start": 58, "rrf_score": 0.9, "models": ["MD310"]}],
            rerank_meta=[{"doc_id": "doc_l1_ok", "parent_id": "p_l1_ok", "page_start": 58, "rerank_score": 0.88, "models": ["MD310"]}],
            top1_score=0.88,
            passed_threshold=True,
            distinct_block_models=["MD310"],
            max_sensitivity=sens,
            referenced_doc_family_ids=["fam_md310"],
            latency_ms=15,
            doc_meta_map={
                "doc_l1_ok": {
                    "doc_id": "doc_l1_ok",
                    "sensitivity": sens.value,
                    "allow_cloud_egress": True,
                    "file_name": "inovance-md310.pdf",
                }
            },
        )


class _ScriptedGatewayClient:
    def __init__(self, responses: List[GatewayStepResponse]) -> None:
        self.responses = list(responses)
        self.payloads: List[Dict[str, Any]] = []

    async def post_react_step(self, payload: Dict[str, Any]) -> GatewayStepResponse:
        self.payloads.append(payload)
        if not self.responses:
            return GatewayStepResponse(http_status=502, status="upstream_error", decision="UPSTREAM_ERROR")
        return self.responses.pop(0)


def _make_track_c_orch(
    gateway_responses: List[GatewayStepResponse],
    *,
    leak_l2: bool = False,
) -> Tuple[RagOrchestrator, _FakePG, _FakeRetriever, _FakeLocalLLM, _ScriptedGatewayClient]:
    settings = Settings(
        enable_intent_router=True,
        enable_controlled_react=True,
        cloud_gateway_url="http://cloud-llm-gateway:8400",
    )
    pg = _FakePG()
    retriever = _FakeRetriever(leak_l2=leak_l2)
    llm = _FakeLocalLLM()
    gw = _ScriptedGatewayClient(gateway_responses)
    orch = RagOrchestrator(
        settings=settings,
        pg=pg,  # type: ignore[arg-type]
        retriever=retriever,  # type: ignore[arg-type]
        llm=llm,  # type: ignore[arg-type]
        cipher=FieldCipher.from_settings(settings),
        gateway_client=gw,  # type: ignore[arg-type]
    )
    return orch, pg, retriever, llm, gw


@pytest.mark.asyncio
async def test_track_c_multistep_react_succeeds_with_prefilter_and_strict_verify() -> None:
    gw_resps = [
        GatewayStepResponse(
            http_status=200,
            status="ok",
            decision="ALLOW",
            provider_mode="self_hosted_sglang",
            model="Qwen/Qwen3-32B-AWQ",
            tool_calls=[
                {"call_id": "call_1", "tool_name": "search_manuals", "tool_args": {"query": "MD310 AI1", "model": "MD310"}},
                {"call_id": "call_2", "tool_name": "lookup_fault_code", "tool_args": {"fault_code": "Err02", "model": "MD310"}},
            ],
            prompt_tokens=200,
            completion_tokens=40,
        ),
        GatewayStepResponse(
            http_status=200,
            status="ok",
            decision="ALLOW",
            provider_mode="self_hosted_sglang",
            model="Qwen/Qwen3-32B-AWQ",
            content="根据原版说明书，MD310 的 AI1 端子输入范围为 0V~10V，故障码 Err02 表示加速过电流 [1]。",
            tool_calls=[],
            prompt_tokens=450,
            completion_tokens=90,
        ),
    ]
    orch, pg, retriever, llm, gw = _make_track_c_orch(gw_resps)
    chunks = [
        c
        async for c in orch.stream_answer(
            user=_test_user(),
            query="MD310 的 AI1 范围是多少，且报 Err02 是什么意思？",
            allow_cloud=True,
        )
    ]
    events = _parse_sse(chunks)
    ev_names = [n for n, _ in events]

    assert llm.called == 0  # Handled cleanly by Track C without invoking local Track A LLM
    assert "react_step" in ev_names
    assert "safety_warning" in ev_names
    assert "citations" in ev_names
    assert "token" in ev_names
    assert "verification" in ev_names

    # Verify SQL pre-filter cloud_egress_only=True was passed on every Track-C retrieval call
    assert len(retriever.calls) == 2
    assert all(call.get("cloud_egress_only") is True for call in retriever.calls)

    # Verify gateway payloads NEVER contain history or raw messages
    for p in gw.payloads:
        assert "history" not in p
        assert "messages" not in p
        assert p["cloud_consent"] is True

    done_payload = dict(events)["done"]
    assert done_payload["route_track"] == "C"
    assert done_payload["cloud_consent"] is True
    assert done_payload["gateway_decision"] == "ALLOW"
    assert done_payload["react_steps"] == 2
    assert done_payload["react_tool_calls"] == 2
    assert done_payload["fallback_reason"] == ""
    assert pg.saved_traces[-1]["route_track"] == "C"


@pytest.mark.asyncio
async def test_track_c_layer2_sensitivity_leak_aborts_and_degrades_to_track_a() -> None:
    gw_resps = [
        GatewayStepResponse(
            http_status=200,
            status="ok",
            decision="ALLOW",
            tool_calls=[{"call_id": "c1", "tool_name": "search_manuals", "tool_args": {"query": "MD310"}}],
        )
    ]
    orch, pg, _, llm, gw = _make_track_c_orch(gw_resps, leak_l2=True)
    chunks = [
        c
        async for c in orch.stream_answer(
            user=_test_user(),
            query="MD310 的 AI1 范围是多少",
            allow_cloud=True,
        )
    ]
    events = _parse_sse(chunks)
    # Gateway must NOT be called a second time with leaked L2 evidence!
    assert len(gw.payloads) == 1
    assert llm.called == 1  # Seamlessly fell back to local Track A
    done_payload = dict(events)["done"]
    assert done_payload["route_track"] == "A"
    assert done_payload["fallback_reason"] == "TRACK_C_SENSITIVITY_UPGRADED"


@pytest.mark.asyncio
async def test_track_c_gateway_unreachable_or_malformed_degrades_gracefully_to_track_a() -> None:
    gw_resps = [
        GatewayStepResponse(
            http_status=200,
            status="malformed_tool_call",
            decision="UPSTREAM_MALFORMED_TOOL_CALL",
            detail="malformed_tool_arguments_json",
        )
    ]
    orch, _, _, llm, _ = _make_track_c_orch(gw_resps)
    chunks = [
        c
        async for c in orch.stream_answer(
            user=_test_user(),
            query="MD310 的 AI1 范围是多少",
            allow_cloud=True,
        )
    ]
    events = _parse_sse(chunks)
    assert llm.called == 1
    done_payload = dict(events)["done"]
    assert done_payload["route_track"] == "A"
    assert done_payload["gateway_decision"] == "UPSTREAM_MALFORMED_TOOL_CALL"
    assert done_payload["fallback_reason"] == "TRACK_C_MALFORMED_TOOL_CALL"


@pytest.mark.asyncio
async def test_track_c_strict_verifier_blocks_fabricated_numbers() -> None:
    gw_resps = [
        GatewayStepResponse(
            http_status=200,
            status="ok",
            decision="ALLOW",
            tool_calls=[{"call_id": "c1", "tool_name": "search_manuals", "tool_args": {"query": "MD310 AI1"}}],
        ),
        GatewayStepResponse(
            http_status=200,
            status="ok",
            decision="ALLOW",
            content="MD310 的 AI1 支持 0V~10V，额定耐压 660V、最大电流 99A [1]。",  # 660V & 99A fabricated!
            tool_calls=[],
        ),
    ]
    orch, _, _, _, _ = _make_track_c_orch(gw_resps)
    chunks = [
        c
        async for c in orch.stream_answer(
            user=_test_user(),
            query="MD310 的 AI1 范围是多少",
            allow_cloud=True,
        )
    ]
    events = _parse_sse(chunks)
    token_text = "".join(d.get("delta", "") for n, d in events if n == "token")
    assert "安全合规拦截" in token_text
    assert "660V" not in token_text
    assert dict(events)["done"]["fallback_reason"] == "TRACK_C_STRICT_BLOCKED"


@pytest.mark.asyncio
async def test_track_c_excludes_image_requests_even_with_allow_cloud_true() -> None:
    orch, _, _, llm, gw = _make_track_c_orch([])
    fake_png_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
    chunks = [
        c
        async for c in orch.stream_answer(
            user=_test_user(),
            query="MD310 的 AI1 范围是多少",
            image_base64=fake_png_b64,
            allow_cloud=True,
        )
    ]
    events = _parse_sse(chunks)
    assert len(gw.payloads) == 0  # Gateway MUST NEVER be touched for image requests!
    assert llm.called == 1
    assert dict(events)["done"]["fallback_reason"] == "TRACK_C_IMAGE_EXCLUDED"


# ---------------------------------------------------------------------------
# 4. Sensitivity-Gated Automatic Failover Tests (Primary -> DeepSeek L1 / Local Backup L2+ -> Retrieval-Only)
# ---------------------------------------------------------------------------
class _FailingPrimaryLLM:
    async def stream_chat(self, *args: Any, **kwargs: Any):
        raise ConnectionError("Primary AutoDL 4080S offline")
        yield  # pragma: no cover


class _WorkingBackupLLM:
    def __init__(self, reply: str = "本地备用模型回答：L3 内部参数为 24V [1]。") -> None:
        self.reply = reply
        self.called = 0

    async def stream_chat(self, *args: Any, **kwargs: Any):
        self.called += 1
        yield self.reply, {"prompt_tokens": 90, "completion_tokens": 25}


class _FailoverRetriever:
    def __init__(self, sensitivity: SensitivityLevel, allow_egress: bool) -> None:
        self.sensitivity = sensitivity
        self.allow_egress = allow_egress

    async def retrieve(self, **kwargs: Any) -> RetrievalOutcome:
        parent = {
            "parent_id": "p_fb_1",
            "doc_id": "doc_fb_1",
            "file_name": "manual.pdf",
            "brand": "汇川",
            "page_start": 10,
            "page_end": 10,
            "section_path": "3.2 端子说明",
            "content": "控制电源为 24V，接线前请断电等待 10 min。",
            "rerank_score": 0.90,
            "has_safety_warning": False,
            "global_safety_warnings": [],
            "applicable_models": ["MD310"],
        }
        return RetrievalOutcome(
            parents=[parent],
            top5_parents_for_eval=[parent],
            retrieval_meta=[],
            rerank_meta=[],
            top1_score=0.90,
            passed_threshold=True,
            distinct_block_models=["MD310"],
            max_sensitivity=self.sensitivity,
            referenced_doc_family_ids=["fam_fb"],
            latency_ms=10,
            doc_meta_map={
                "doc_fb_1": {
                    "doc_id": "doc_fb_1",
                    "sensitivity": self.sensitivity.value,
                    "allow_cloud_egress": self.allow_egress,
                    "file_name": "manual.pdf",
                }
            },
        )


class _FallbackGatewayDouble:
    def __init__(self, content: str = "DeepSeek 兜底回答：控制电源为 24V [1]。") -> None:
        self.called = 0
        self.content = content

    async def post_fallback_chat(self, payload: Dict[str, Any]) -> GatewayStepResponse:
        self.called += 1
        return GatewayStepResponse(
            http_status=200,
            status="ok",
            decision="ALLOW_AUTO_FALLBACK",
            provider_mode="external_api_fallback",
            model="deepseek-chat",
            content=self.content,
            prompt_tokens=150,
            completion_tokens=40,
        )


@pytest.mark.asyncio
async def test_failover_l1_allowed_goes_directly_to_deepseek_gateway() -> None:
    settings = Settings(cloud_gateway_url="http://cloud-llm-gateway:8400")
    gw = _FallbackGatewayDouble()
    backup = _WorkingBackupLLM()
    orch = RagOrchestrator(
        settings=settings,
        pg=_FakePG(),  # type: ignore[arg-type]
        retriever=_FailoverRetriever(SensitivityLevel.L1_PUBLIC, allow_egress=True),  # type: ignore[arg-type]
        llm=_FailingPrimaryLLM(),  # type: ignore[arg-type]
        cipher=FieldCipher.from_settings(settings),
        gateway_client=gw,  # type: ignore[arg-type]
        backup_llm=backup,  # type: ignore[arg-type]
    )
    chunks = [c async for c in orch.stream_answer(user=_test_user(), query="MD310 控制电源多少伏")]
    events = _parse_sse(chunks)
    assert gw.called == 1
    assert backup.called == 0  # L1 goes straight to DeepSeek without waiting on local backup!
    done = dict(events)["done"]
    assert done["fallback_reason"] == "PRIMARY_DOWN_CLOUD_L1_FALLBACK"
    assert done["gateway_decision"] == "ALLOW_AUTO_FALLBACK"


@pytest.mark.asyncio
async def test_failover_l3_never_touches_cloud_uses_local_backup() -> None:
    settings = Settings(cloud_gateway_url="http://cloud-llm-gateway:8400")
    gw = _FallbackGatewayDouble()
    backup = _WorkingBackupLLM()
    orch = RagOrchestrator(
        settings=settings,
        pg=_FakePG(),  # type: ignore[arg-type]
        retriever=_FailoverRetriever(SensitivityLevel.L3_CONFIDENTIAL, allow_egress=True),  # type: ignore[arg-type]
        llm=_FailingPrimaryLLM(),  # type: ignore[arg-type]
        cipher=FieldCipher.from_settings(settings),
        gateway_client=gw,  # type: ignore[arg-type]
        backup_llm=backup,  # type: ignore[arg-type]
    )
    chunks = [c async for c in orch.stream_answer(user=_test_user(), query="MD310 内部电源多少伏")]
    events = _parse_sse(chunks)
    assert gw.called == 0  # L3 MUST NEVER leave private network!
    assert backup.called == 1
    assert dict(events)["done"]["fallback_reason"] == "PRIMARY_DOWN_LOCAL_BACKUP"


@pytest.mark.asyncio
async def test_failover_l3_degrades_to_retrieval_only_when_all_private_llms_down() -> None:
    settings = Settings(cloud_gateway_url="http://cloud-llm-gateway:8400")
    gw = _FallbackGatewayDouble()
    orch = RagOrchestrator(
        settings=settings,
        pg=_FakePG(),  # type: ignore[arg-type]
        retriever=_FailoverRetriever(SensitivityLevel.L3_CONFIDENTIAL, allow_egress=True),  # type: ignore[arg-type]
        llm=_FailingPrimaryLLM(),  # type: ignore[arg-type]
        cipher=FieldCipher.from_settings(settings),
        gateway_client=gw,  # type: ignore[arg-type]
        backup_llm=None,
    )
    chunks = [c async for c in orch.stream_answer(user=_test_user(), query="MD310 内部电源多少伏")]
    events = _parse_sse(chunks)
    assert gw.called == 0  # Zero leak even when everything is down!
    assert "degraded" in [n for n, _ in events]
    assert dict(events)["done"]["fallback_reason"] == "PRIMARY_AND_BACKUP_DOWN_RETRIEVAL_ONLY"


@pytest.mark.asyncio
async def test_failover_respects_l2_blocked_by_default_sensitivity_cap() -> None:
    settings = Settings(cloud_gateway_url="http://cloud-llm-gateway:8400")
    assert settings.fallback_max_sensitivity == SensitivityLevel.L1_PUBLIC
    gw = _FallbackGatewayDouble()
    backup = _WorkingBackupLLM()
    orch = RagOrchestrator(
        settings=settings,
        pg=_FakePG(),  # type: ignore[arg-type]
        retriever=_FailoverRetriever(SensitivityLevel.L2_INTERNAL, allow_egress=True),  # type: ignore[arg-type]
        llm=_FailingPrimaryLLM(),  # type: ignore[arg-type]
        cipher=FieldCipher.from_settings(settings),
        gateway_client=gw,  # type: ignore[arg-type]
        backup_llm=backup,  # type: ignore[arg-type]
    )
    chunks = [c async for c in orch.stream_answer(user=_test_user(), query="MD310 公司内部参数")]
    events = _parse_sse(chunks)
    assert gw.called == 0  # Default cap L1_PUBLIC keeps L2 strictly inside private network!
    assert backup.called == 1
    assert dict(events)["done"]["fallback_reason"] == "PRIMARY_DOWN_LOCAL_BACKUP"


def test_wiring_graph_extractor_grounding_and_snapshot_markdown() -> None:
    from scripts.extract_wiring_graph import build_wiring_snapshot_markdown, validate_extracted_graph_items

    src = "表 3-3 控制回路端子说明：AI1 模拟量输入 0V~10V / 4mA~20mA（J14跳线选择）；漏型出厂默认将 OP 与 +24V 短接。"
    raw = {
        "terminals": [
            {
                "terminal_code": "AI1",
                "terminal_group": "模拟量输入",
                "signal_spec": "0V~10V / 4mA~20mA",
                "jumper_ref": "J14",
                "jumper_default": "默认电压",
                "diagram_ref": "表 3-3",
            },
            {
                "terminal_code": "X99_FAKE",  # Hallucinated -> MUST be dropped!
                "terminal_group": "未知",
                "signal_spec": "999V",
            },
        ],
        "edges": [
            {
                "src_node": "OP",
                "dst_node": "+24V",
                "relation_type": "short_circuit",
                "wire_spec": "短接片",
                "condition": "漏型出厂默认",
            },
            {
                "src_node": "OP",
                "dst_node": "X99_FAKE",  # Hallucinated dst -> MUST be dropped!
                "relation_type": "connects_to",
            },
        ],
    }
    terms, edges = validate_extracted_graph_items(raw, src)
    assert len(terms) == 1 and terms[0]["terminal_code"] == "AI1"
    assert len(edges) == 1 and edges[0]["src_node"] == "OP" and edges[0]["dst_node"] == "+24V"

    md = build_wiring_snapshot_markdown(
        device_model="MD310",
        file_name="inovance-md310.pdf",
        terminals=[{**terms[0], "page_num": 34}],
        edges=[{**edges[0], "page_num": 36}],
    )
    assert "MD310" in md and "AI1" in md and "J14" in md and "short_circuit" in md and "X99_FAKE" not in md


@pytest.mark.asyncio
async def test_track_c_query_wiring_graph_fast_path_and_gateway_validation() -> None:
    from unittest.mock import MagicMock
    from app.generation.react_orchestrator import ControlledReactRunner
    from cloud_gateway.policy import ALLOWED_REACT_TOOLS
    from cloud_gateway.upstream import _validate_tool_arguments

    assert "query_wiring_graph" in ALLOWED_REACT_TOOLS
    assert _validate_tool_arguments("query_wiring_graph", {"model": "MD310", "terminal": "AI1"}) is None
    assert _validate_tool_arguments("query_wiring_graph", {}) == "missing_required_model"

    class _GraphPG:
        async def get_allowed_doc_ids_and_families(self, **kwargs: Any):
            return (
                ["doc_md310"],
                {"fam_md310"},
                {"doc_md310": {"file_name": "inovance-md310.pdf", "brand": "汇川", "doc_version": "v1.0"}},
            )

        async def query_wiring_graph_snapshots(self, **kwargs: Any):
            return [
                {
                    "parent_id": "wg_doc_md310_MD310",
                    "doc_id": "doc_md310",
                    "device_model": "MD310",
                    "content": "【电气端子与接线拓扑图谱】MD310 AI1: 0V~10V / 4mA~20mA (J14)",
                    "content_hash": "abc",
                    "page_start": 34,
                    "page_end": 36,
                    "terminal_count": 12,
                    "edge_count": 4,
                    "file_name": "inovance-md310.pdf",
                    "brand": "汇川",
                    "doc_version": "v1.0",
                    "allow_cloud_egress": True,
                    "sensitivity": "L1_PUBLIC",
                }
            ]

    class _GraphRetriever:
        def __init__(self) -> None:
            self.pg = _GraphPG()

    settings = Settings(cloud_gateway_url="http://cloud-llm-gateway:8400")
    runner = ControlledReactRunner(
        settings=settings,
        retriever=_GraphRetriever(),  # type: ignore[arg-type]
        gateway_client=MagicMock(),
    )
    parents, outcome, leaked = await runner._run_local_tool(
        user=_test_user(),
        tool_name="query_wiring_graph",
        tool_args={"model": "MD310", "terminal": "AI1"},
        narrow_doc_ids=None,
        selected_brands=None,
        selected_models=None,
    )
    assert leaked is False
    assert len(parents) == 1
    assert parents[0]["parent_id"] == "wg_doc_md310_MD310"
    assert outcome.top1_score == 1.0


@pytest.mark.asyncio
async def test_track_a_wiring_query_auto_injects_wiring_graph_snapshot() -> None:
    captured_messages: List[Any] = []

    class _CaptureLLM:
        async def stream_chat(self, messages: Sequence[Dict[str, str]], max_tokens: int):
            captured_messages.extend(messages)
            yield "根据端子图谱，MD310 的 AI1 支持 0V~10V 与 4mA~20mA（J14 跳线）[2]。", {
                "prompt_tokens": 200,
                "completion_tokens": 40,
            }

    class _GraphAwarePG(_FakePG):
        async def query_wiring_graph_snapshots(self, **kwargs: Any):
            return [
                {
                    "parent_id": "wg_doc_fb_1_MD310",
                    "doc_id": "doc_fb_1",
                    "device_model": "MD310",
                    "content": "【电气端子与接线拓扑图谱】MD310 AI1 0V~10V / 4mA~20mA J14 跳线",
                    "content_hash": "hash_wg",
                    "page_start": 34,
                    "page_end": 36,
                    "terminal_count": 10,
                    "edge_count": 3,
                    "file_name": "inovance-md310.pdf",
                    "brand": "汇川",
                    "doc_version": "v1.0",
                }
            ]

    settings = Settings()
    orch = RagOrchestrator(
        settings=settings,
        pg=_GraphAwarePG(),  # type: ignore[arg-type]
        retriever=_FailoverRetriever(SensitivityLevel.L1_PUBLIC, allow_egress=True),  # type: ignore[arg-type]
        llm=_CaptureLLM(),  # type: ignore[arg-type]
        cipher=FieldCipher.from_settings(settings),
    )
    chunks = [c async for c in orch.stream_answer(user=_test_user(), query="MD310 的 AI1 端子和跳线怎么接？")]
    events = _parse_sse(chunks)
    cites = dict(events)["citations"]["citations"]
    assert any("电气端子与接线拓扑图谱" in str(c.get("section_path") or "") for c in cites)
    assert any("电气端子与接线拓扑图谱" in str(m.get("content") or "") for m in captured_messages)


@pytest.mark.asyncio
async def test_model_service_rerank_sheds_excess_load_with_429() -> None:
    import sys, types

    created_stub = False
    try:
        from fastapi import HTTPException
    except ImportError:
        created_stub = True

        class _StubHTTPException(Exception):
            def __init__(self, status_code: int, detail: str = "") -> None:
                super().__init__(detail)
                self.status_code = status_code
                self.detail = detail

        class _StubFastAPI:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                pass

            def get(self, *args: Any, **kwargs: Any):
                return lambda fn: fn

            def post(self, *args: Any, **kwargs: Any):
                return lambda fn: fn

        fa = types.ModuleType("fastapi")
        fa.FastAPI = _StubFastAPI  # type: ignore[attr-defined]
        fa.HTTPException = _StubHTTPException  # type: ignore[attr-defined]
        sys.modules["fastapi"] = fa
        HTTPException = _StubHTTPException  # type: ignore[assignment,misc]

    import model_service.main as ms

    prev_reranker = ms._state.get("reranker")
    prev_inflight = ms._state.get("rerank_inflight", 0)
    prev_rejected = ms._state.get("rerank_rejected_total", 0)
    try:
        ms._state["reranker"] = object()
        ms._state["rerank_inflight"] = ms.RERANK_MAX_INFLIGHT
        with pytest.raises(HTTPException) as exc_info:
            await ms.rerank(ms.RerankRequest(query="CP320 断电等待", documents=["等待 10 分钟"]))
        assert exc_info.value.status_code == 429
        assert "RERANK_OVERLOADED" in str(exc_info.value.detail)
        assert ms._state["rerank_rejected_total"] == prev_rejected + 1
    finally:
        ms._state["reranker"] = prev_reranker
        ms._state["rerank_inflight"] = prev_inflight
        ms._state["rerank_rejected_total"] = prev_rejected
        if created_stub:
            sys.modules.pop("fastapi", None)


@pytest.mark.asyncio
async def test_orchestrator_emits_fast_mode_notice_when_rerank_overloaded() -> None:
    class _FastModeRetriever(_FailoverRetriever):
        async def retrieve(self, **kwargs: Any) -> RetrievalOutcome:
            out = await super().retrieve(**kwargs)
            out.fast_mode = True
            out.fast_mode_reason = "RERANK_OVERLOAD_FAST_MODE"
            return out

    class _OkLLM:
        async def stream_chat(self, messages: Sequence[Dict[str, str]], max_tokens: int):
            yield "控制电源为 24V [1]。", {"prompt_tokens": 100, "completion_tokens": 20}

    settings = Settings()
    orch = RagOrchestrator(
        settings=settings,
        pg=_FakePG(),  # type: ignore[arg-type]
        retriever=_FastModeRetriever(SensitivityLevel.L1_PUBLIC, allow_egress=True),  # type: ignore[arg-type]
        llm=_OkLLM(),  # type: ignore[arg-type]
        cipher=FieldCipher.from_settings(settings),
    )
    chunks = [c async for c in orch.stream_answer(user=_test_user(), query="MD310 控制电源多少伏")]
    events = _parse_sse(chunks)
    meta_ev = dict(events)["meta"]
    assert meta_ev["fast_mode"] is True
    assert meta_ev["fast_mode_reason"] == "RERANK_OVERLOAD_FAST_MODE"
    assert any(n == "react_step" and d.get("tool") == "fast_mode" for n, d in events)


@pytest.mark.asyncio
async def test_outbox_worker_relay_delete_and_upsert_idempotent() -> None:
    from app.ingestion.pipeline import IngestionPipeline

    deleted_docs: List[str] = []
    upserted_batches: List[List[Dict[str, Any]]] = []
    completed_jobs: List[str] = []

    class _OutboxPG:
        async def get_child_chunks_for_doc(self, doc_id: str):
            return [
                {
                    "child_id": "ch_1",
                    "parent_id": "p_1",
                    "doc_id": doc_id,
                    "chunk_index": 0,
                    "content": "CP320 断电等待 10 分钟",
                    "token_count": 12,
                    "qdrant_point_id": "00000000-0000-0000-0000-000000000001",
                    "page_start": 7,
                    "page_end": 7,
                    "section_path": "安全注意事项",
                    "applicable_models": ["CP320"],
                    "brand": "汇川",
                    "file_name": "cp320.pdf",
                    "doc_version": "v1.0",
                }
            ]

        async def complete_index_outbox_job(self, job_id: str):
            completed_jobs.append(job_id)

        async def fail_index_outbox_job(self, job_id: str, error: str):
            raise AssertionError(f"Should not fail: {error}")

    class _OutboxQdrant:
        async def delete_by_doc_id(self, alias: str, doc_id: str):
            deleted_docs.append(doc_id)

        async def upsert_child_points(self, alias: str, items: List[Dict[str, Any]]):
            upserted_batches.append(items)

    class _OutboxModel:
        async def embed(self, texts: Sequence[str], input_type: str = "passage"):
            return [[0.1] * 8 for _ in texts]

    pipe = IngestionPipeline(
        settings=Settings(),
        pg=_OutboxPG(),  # type: ignore[arg-type]
        qdrant=_OutboxQdrant(),  # type: ignore[arg-type]
        model_client=_OutboxModel(),  # type: ignore[arg-type]
    )
    await pipe.process_index_outbox_job({"job_id": "ob_del_1", "doc_id": "doc_old", "op": "delete"})
    await pipe.process_index_outbox_job({"job_id": "ob_up_1", "doc_id": "doc_new", "op": "upsert"})

    assert "doc_old" in deleted_docs
    assert "doc_new" in deleted_docs
    assert len(upserted_batches) == 1 and len(upserted_batches[0]) == 1
    assert completed_jobs == ["ob_del_1", "ob_up_1"]
