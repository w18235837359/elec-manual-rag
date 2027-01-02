"""Track-C Controlled ReAct Runner & Isolated Cloud/SGLang Gateway Client (PRD v2.6 / TDD v2.1).

Design invariants:
1. Communicates ONLY with `cloud-llm-gateway` via `POST /v1/react/step` using strictly structured payloads
   (NEVER sends raw `messages`, `history`, `system_prompt`, or `image_base64`).
2. Only exposes 2 read-only local retrieval tools: `search_manuals` and `lookup_fault_code` (`inspect_image` barred).
3. Enforces two layers of egress defense:
   - Layer 1 (SQL pre-filter): passes `cloud_egress_only=True` into `HybridRetriever.retrieve()`.
   - Layer 2 (defense-in-depth): re-verifies every retrieved parent's `sensitivity == L1_PUBLIC` and
     `allow_cloud_egress == True`; any unexpected leakage immediately aborts Track C without sending to gateway.
4. Enforces strict budgets: `max_steps=3`, `max_parallel_calls=2`, `max_tool_calls=5`,
   per-tool timeout `8s`, evidence phase hard timeout `18s`.
5. Never truncates individual parent chunk text (preserves SHA-256 `content_hash` integrity); controls budget
   purely by adding/removing whole parent chunks.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence, Set, Tuple

import httpx

from app.core.auth import UserContext
from app.core.config import SensitivityLevel, Settings
from app.core.security import OutboundGuard
from app.retrieval.hybrid_retriever import HybridRetriever, RetrievalOutcome

logger = logging.getLogger(__name__)

ProgressCallback = Callable[[Dict[str, Any]], Awaitable[None]]


@dataclass
class GatewayStepResponse:
    http_status: int
    status: str  # ok | denied | malformed_tool_call | upstream_error | connection_error
    decision: str
    detail: str = ""
    provider_mode: str = ""
    model: str = ""
    content: str = ""
    tool_calls: List[Dict[str, Any]] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0


@dataclass
class ReactRunResult:
    succeeded: bool
    answer: str = ""
    evidences: List[Dict[str, Any]] = field(default_factory=list)
    retrieval_meta: List[Dict[str, Any]] = field(default_factory=list)
    rerank_meta: List[Dict[str, Any]] = field(default_factory=list)
    doc_meta_map: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    referenced_doc_family_ids: List[str] = field(default_factory=list)
    top1_score: float = 0.0
    react_steps: int = 0
    react_tool_calls: int = 0
    gateway_decision: str = ""
    fallback_reason: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    provider_mode: str = ""
    model: str = ""


class CloudGatewayClient:
    """Intranet HTTP client from `rag-app` to isolated `cloud-llm-gateway` (guarded by OutboundGuard)."""

    def __init__(self, settings: Settings, guard: OutboundGuard) -> None:
        self.settings = settings
        self.guard = guard
        self.base_url = (settings.cloud_gateway_url or "").strip().rstrip("/")
        if self.base_url:
            self.guard.validate_url(self.base_url)
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(settings.react_gateway_timeout_sec, connect=5.0),
            trust_env=False,
        )

    async def close(self) -> None:
        await self._client.aclose()

    def _headers(self) -> Dict[str, str]:
        headers = {"Content-Type": "application/json"}
        secret = (self.settings.cloud_gateway_shared_secret or "").strip()
        if secret:
            headers["Authorization"] = f"Bearer {secret}"
        return headers

    async def health(self) -> Dict[str, Any]:
        if not self.base_url:
            return {"status": "unconfigured", "reachable": False}
        url = self.guard.validate_url(f"{self.base_url}/health")
        try:
            resp = await self._client.get(url, timeout=4.0)
            data = resp.json() if resp.status_code < 500 else {}
            return {
                "reachable": resp.status_code == 200,
                "status": data.get("status", "degraded"),
                "provider_mode": data.get("provider_mode", ""),
                "model": data.get("model", ""),
                "upstream": data.get("upstream", {}),
            }
        except Exception as exc:
            return {"reachable": False, "status": "unreachable", "error": type(exc).__name__}

    async def post_react_step(self, payload: Dict[str, Any]) -> GatewayStepResponse:
        if not self.base_url:
            return GatewayStepResponse(
                http_status=0,
                status="connection_error",
                decision="GATEWAY_UNCONFIGURED",
                detail="cloud_gateway_url_empty",
            )
        url = self.guard.validate_url(f"{self.base_url}/v1/react/step")
        try:
            resp = await self._client.post(url, headers=self._headers(), json=payload)
            try:
                data = resp.json()
            except Exception:
                data = {}
            usage = data.get("usage") or {}
            status_val = str(data.get("status") or ("ok" if resp.status_code == 200 else "denied"))
            decision_val = str(data.get("decision") or f"HTTP_{resp.status_code}")
            return GatewayStepResponse(
                http_status=resp.status_code,
                status=status_val,
                decision=decision_val,
                detail=str(data.get("detail") or data.get("message") or ""),
                provider_mode=str(data.get("provider_mode") or ""),
                model=str(data.get("model") or ""),
                content=str(data.get("content") or "").strip(),
                tool_calls=list(data.get("tool_calls") or []),
                prompt_tokens=int(usage.get("prompt_tokens") or 0),
                completion_tokens=int(usage.get("completion_tokens") or 0),
            )
        except Exception as exc:
            logger.warning("Failed calling cloud-llm-gateway (%s): %s", type(exc).__name__, exc)
            return GatewayStepResponse(
                http_status=0,
                status="connection_error",
                decision="GATEWAY_UNREACHABLE",
                detail=type(exc).__name__,
            )

    async def post_fallback_chat(self, payload: Dict[str, Any]) -> GatewayStepResponse:
        """Call gateway's isolated automatic failover endpoint (`POST /v1/fallback/chat`)."""
        if not self.base_url:
            return GatewayStepResponse(
                http_status=0,
                status="connection_error",
                decision="GATEWAY_UNCONFIGURED",
                detail="cloud_gateway_url_empty",
            )
        url = self.guard.validate_url(f"{self.base_url}/v1/fallback/chat")
        try:
            resp = await self._client.post(url, headers=self._headers(), json=payload)
            try:
                data = resp.json()
            except Exception:
                data = {}
            usage = data.get("usage") or {}
            return GatewayStepResponse(
                http_status=resp.status_code,
                status=str(data.get("status") or ("ok" if resp.status_code == 200 else "denied")),
                decision=str(data.get("decision") or f"HTTP_{resp.status_code}"),
                detail=str(data.get("detail") or data.get("message") or ""),
                provider_mode=str(data.get("provider_mode") or ""),
                model=str(data.get("model") or ""),
                content=str(data.get("content") or "").strip(),
                prompt_tokens=int(usage.get("prompt_tokens") or 0),
                completion_tokens=int(usage.get("completion_tokens") or 0),
            )
        except Exception as exc:
            logger.warning("Failed calling gateway fallback (%s): %s", type(exc).__name__, exc)
            return GatewayStepResponse(
                http_status=0,
                status="connection_error",
                decision="GATEWAY_UNREACHABLE",
                detail=type(exc).__name__,
            )


class ControlledReactRunner:
    """Executes bounded multi-step Track-C ReAct evidence gathering and gateway synthesis."""

    MAX_EVIDENCES_PER_TOOL_CALL = 2
    MAX_TOTAL_UNIQUE_EVIDENCES = 10

    def __init__(
        self,
        settings: Settings,
        retriever: HybridRetriever,
        gateway_client: CloudGatewayClient,
    ) -> None:
        self.settings = settings
        self.retriever = retriever
        self.gateway = gateway_client

    async def _run_local_tool(
        self,
        *,
        user: UserContext,
        tool_name: str,
        tool_args: Dict[str, Any],
        narrow_doc_ids: Optional[Sequence[str]],
        selected_brands: Optional[Sequence[str]],
        selected_models: Optional[Sequence[str]],
    ) -> Tuple[List[Dict[str, Any]], RetrievalOutcome, bool]:
        """Run one read-only local retrieval tool with SQL pre-filter + Layer-2 sensitivity guard.

        Returns (valid_full_parents, outcome, sensitivity_upgraded_flag).
        """
        if tool_name == "search_manuals":
            q_str = str(tool_args.get("query") or "").strip()
            brand_arg = str(tool_args.get("brand") or "").strip()
            model_arg = str(tool_args.get("model") or "").strip()
            brands = [brand_arg] if brand_arg else (list(selected_brands) if selected_brands else None)
            models = [model_arg] if model_arg else (list(selected_models) if selected_models else None)
        elif tool_name == "lookup_fault_code":
            fc = str(tool_args.get("fault_code") or "").strip()
            model_arg = str(tool_args.get("model") or "").strip()
            q_str = f"{model_arg} 故障码 {fc} 原因 排查 解决方法".strip()
            brands = list(selected_brands) if selected_brands else None
            models = [model_arg] if model_arg else (list(selected_models) if selected_models else None)
        elif tool_name == "query_wiring_graph":
            model_arg = str(tool_args.get("model") or "").strip()
            term_arg = str(tool_args.get("terminal") or "").strip()
            brands = list(selected_brands) if selected_brands else None
            # Fast-path: deterministic PG wiring graph snapshot lookup (0ms rerank, SHA-256 verifiable)
            pg_repo = getattr(self.retriever, "pg", None)
            if pg_repo is not None and hasattr(pg_repo, "query_wiring_graph_snapshots"):
                allowed_ids, allowed_fams, doc_meta_map = await pg_repo.get_allowed_doc_ids_and_families(
                    user=user,
                    narrow_doc_ids=narrow_doc_ids,
                    narrow_brands=brands,
                    cloud_egress_only=True,
                )
                snaps = await pg_repo.query_wiring_graph_snapshots(
                    allowed_doc_ids=allowed_ids,
                    device_model=model_arg,
                    terminal=term_arg or None,
                    limit=2,
                )
                if snaps:
                    graph_parents: List[Dict[str, Any]] = []
                    for s in snaps:
                        did = str(s.get("doc_id") or "")
                        meta = doc_meta_map.get(did) or {}
                        if str(s.get("sensitivity") or "") != SensitivityLevel.L1_PUBLIC.value or not bool(
                            s.get("allow_cloud_egress")
                        ):
                            empty_leak = RetrievalOutcome(
                                parents=[],
                                top5_parents_for_eval=[],
                                retrieval_meta=[],
                                rerank_meta=[],
                                top1_score=0.0,
                                passed_threshold=False,
                                distinct_block_models=[],
                                max_sensitivity=SensitivityLevel.L3_CONFIDENTIAL,
                                referenced_doc_family_ids=[],
                                latency_ms=0,
                                doc_meta_map=doc_meta_map,
                            )
                            return [], empty_leak, True
                        graph_parents.append(
                            {
                                "parent_id": str(s["parent_id"]),
                                "doc_id": did,
                                "file_name": str(s.get("file_name") or meta.get("file_name") or ""),
                                "brand": str(s.get("brand") or meta.get("brand") or ""),
                                "doc_version": str(s.get("doc_version") or meta.get("doc_version") or ""),
                                "device_model": str(s.get("device_model") or model_arg),
                                "page_start": int(s.get("page_start") or 1),
                                "page_end": int(s.get("page_end") or s.get("page_start") or 1),
                                "section_path": f"电气端子与接线拓扑图谱 ({s.get('terminal_count', 0)}端子/{s.get('edge_count', 0)}接线)",
                                "content": str(s["content"]),
                                "rerank_score": 1.0,
                            }
                        )
                    graph_outcome = RetrievalOutcome(
                        parents=graph_parents,
                        top5_parents_for_eval=graph_parents,
                        retrieval_meta=[],
                        rerank_meta=[],
                        top1_score=1.0,
                        passed_threshold=True,
                        distinct_block_models=[model_arg] if model_arg else [],
                        max_sensitivity=SensitivityLevel.L1_PUBLIC,
                        referenced_doc_family_ids=list(allowed_fams),
                        latency_ms=1,
                        doc_meta_map=doc_meta_map,
                    )
                    logger.info(
                        "Track-C tool=query_wiring_graph model=%s terminal=%s -> graph_snapshots=%d",
                        model_arg,
                        term_arg,
                        len(graph_parents),
                    )
                    return graph_parents, graph_outcome, False
            # Fallback to normal terminal/wiring text retrieval if graph not yet extracted for this model
            q_str = f"{model_arg} {term_arg} 端子说明 跳线 控制回路 主回路 接线".strip()
            models = [model_arg] if model_arg else (list(selected_models) if selected_models else None)
        else:
            empty_outcome = RetrievalOutcome(
                parents=[],
                top5_parents_for_eval=[],
                retrieval_meta=[],
                rerank_meta=[],
                top1_score=0.0,
                passed_threshold=False,
                distinct_block_models=[],
                max_sensitivity=SensitivityLevel.L1_PUBLIC,
                referenced_doc_family_ids=[],
                latency_ms=0,
                doc_meta_map={},
            )
            return [], empty_outcome, False

        outcome: RetrievalOutcome = await asyncio.wait_for(
            self.retriever.retrieve(
                user=user,
                query=q_str,
                filter_models=models,
                narrow_doc_ids=narrow_doc_ids,
                narrow_brands=brands,
                cloud_egress_only=True,  # Layer 1: SQL pre-filter L1_PUBLIC + allow_cloud_egress=TRUE
            ),
            timeout=self.settings.react_tool_timeout_sec,
        )

        # 若 LLM 自填的 brand/model 别名与库内元数据不完全一致导致硬过滤 0 命中，
        # 保留 cloud_egress_only=True 与用户 RBAC 不变，将型号/品牌词拼入检索句自动软重捞一次。
        if not outcome.parents and (models or brands) and not selected_models and not selected_brands:
            prefix = " ".join([*(brands or []), *(models or [])]).strip()
            relaxed_q = f"{prefix} {q_str}".strip() if prefix and prefix not in q_str else q_str
            outcome = await asyncio.wait_for(
                self.retriever.retrieve(
                    user=user,
                    query=relaxed_q,
                    filter_models=None,
                    narrow_doc_ids=narrow_doc_ids,
                    narrow_brands=None,
                    cloud_egress_only=True,
                ),
                timeout=self.settings.react_tool_timeout_sec,
            )

        logger.info(
            "Track-C tool=%s args=%s -> parents=%d top1=%.4f passed=%s",
            tool_name,
            tool_args,
            len(outcome.top5_parents_for_eval or outcome.parents),
            float(outcome.top1_score or 0.0),
            outcome.passed_threshold,
        )

        # Layer 2 (defense-in-depth): verify zero non-L1 or non-egress document leaked into results
        if outcome.max_sensitivity != SensitivityLevel.L1_PUBLIC:
            return [], outcome, True

        # Use full, UNTRUNCATED parents from `top5_parents_for_eval` (fallback `parents`) to preserve SHA-256 hash
        candidates = outcome.top5_parents_for_eval or outcome.parents
        valid_parents: List[Dict[str, Any]] = []
        min_score = self.settings.min_rerank_score

        for p in candidates:
            doc_id = str(p.get("doc_id") or "")
            meta = outcome.doc_meta_map.get(doc_id) or {}
            sens = str(meta.get("sensitivity") or p.get("sensitivity") or "")
            egress_ok = meta.get("allow_cloud_egress")
            if sens and sens != SensitivityLevel.L1_PUBLIC.value:
                return [], outcome, True
            if egress_ok is False:
                return [], outcome, True
            # Effective evidence threshold (PRD v2.6: rerank_score >= MIN_RERANK_SCORE)
            score = float(p.get("rerank_score") or 0.0)
            if not outcome.passed_threshold and score < min_score:
                continue
            if score < min_score and len(valid_parents) > 0:
                continue
            if p.get("truncated_for_multi_model"):
                # Never send truncated chunks to gateway because content_hash would mismatch
                continue
            if not p.get("content") or not p.get("parent_id"):
                continue
            valid_parents.append(p)
            if len(valid_parents) >= self.MAX_EVIDENCES_PER_TOOL_CALL:
                break

        return valid_parents, outcome, False

    async def run(
        self,
        *,
        user: UserContext,
        trace_id: str,
        user_query: str,
        narrow_doc_ids: Optional[Sequence[str]] = None,
        selected_brands: Optional[Sequence[str]] = None,
        selected_models: Optional[Sequence[str]] = None,
        on_progress: Optional[ProgressCallback] = None,
    ) -> ReactRunResult:
        t0 = time.monotonic()
        max_steps = self.settings.react_max_steps
        max_parallel = self.settings.react_max_parallel_calls
        max_tool_calls = self.settings.react_max_tool_calls
        evidence_timeout = self.settings.react_evidence_timeout_sec

        tool_steps_payload: List[Dict[str, Any]] = []
        unique_evidences: List[Dict[str, Any]] = []
        seen_parent_ids: Set[str] = set()
        agg_retrieval_meta: List[Dict[str, Any]] = []
        agg_rerank_meta: List[Dict[str, Any]] = []
        agg_doc_meta: Dict[str, Dict[str, Any]] = {}
        agg_family_ids: List[str] = []
        best_score = 0.0

        steps_executed = 0
        tool_calls_executed = 0
        total_prompt_tokens = 0
        total_completion_tokens = 0
        last_decision = ""
        last_provider_mode = ""
        last_model = ""

        async def _emit(data: Dict[str, Any]) -> None:
            if on_progress is not None:
                await on_progress(data)

        def _build_gateway_payload(phase: str) -> Dict[str, Any]:
            return {
                "trace_id": trace_id,
                "user_id": user.user_id,
                "user_role": user.role.value,
                "cloud_consent": True,
                "has_image": False,
                "phase": phase,
                "user_query": user_query,
                "tool_steps": tool_steps_payload,
            }

        def _make_fail(fallback_reason: str, decision: str = "") -> ReactRunResult:
            return ReactRunResult(
                succeeded=False,
                evidences=unique_evidences,
                retrieval_meta=agg_retrieval_meta,
                rerank_meta=agg_rerank_meta,
                doc_meta_map=agg_doc_meta,
                referenced_doc_family_ids=agg_family_ids,
                top1_score=best_score,
                react_steps=steps_executed,
                react_tool_calls=tool_calls_executed,
                gateway_decision=decision or last_decision,
                fallback_reason=fallback_reason,
                prompt_tokens=total_prompt_tokens,
                completion_tokens=total_completion_tokens,
                provider_mode=last_provider_mode,
                model=last_model,
            )

        # Bounded ReAct planning loop (max_steps rounds, max_tool_calls executions, 18s evidence budget)
        timed_out_evidence = False
        for step_idx in range(1, max_steps + 1):
            elapsed = time.monotonic() - t0
            if elapsed >= evidence_timeout:
                timed_out_evidence = True
                break

            steps_executed = step_idx
            await _emit(
                {
                    "step": step_idx,
                    "max_steps": max_steps,
                    "tool": "planner",
                    "status": "running",
                    "message": f"正在规划跨手册取证步骤（第 {step_idx}/{max_steps} 轮）...",
                }
            )

            gw_resp = await self.gateway.post_react_step(_build_gateway_payload("plan"))
            last_decision = gw_resp.decision
            last_provider_mode = gw_resp.provider_mode or last_provider_mode
            last_model = gw_resp.model or last_model
            total_prompt_tokens += gw_resp.prompt_tokens
            total_completion_tokens += gw_resp.completion_tokens

            if gw_resp.status != "ok":
                reason = (
                    "TRACK_C_MALFORMED_TOOL_CALL"
                    if gw_resp.status == "malformed_tool_call"
                    else "TRACK_C_GATEWAY_FALLBACK"
                )
                return _make_fail(reason, gw_resp.decision)

            # Model decided it has enough evidence and returned final answer directly
            if not gw_resp.tool_calls:
                if gw_resp.content and unique_evidences:
                    return ReactRunResult(
                        succeeded=True,
                        answer=gw_resp.content,
                        evidences=unique_evidences,
                        retrieval_meta=agg_retrieval_meta,
                        rerank_meta=agg_rerank_meta,
                        doc_meta_map=agg_doc_meta,
                        referenced_doc_family_ids=agg_family_ids,
                        top1_score=best_score,
                        react_steps=steps_executed,
                        react_tool_calls=tool_calls_executed,
                        gateway_decision=last_decision,
                        fallback_reason="",
                        prompt_tokens=total_prompt_tokens,
                        completion_tokens=total_completion_tokens,
                        provider_mode=last_provider_mode,
                        model=last_model,
                    )
                # Model answered without ever calling a tool (zero grounded manual evidence!) -> fall back to A
                return _make_fail("TRACK_C_NO_EVIDENCE", last_decision)

            remaining_calls = max_tool_calls - tool_calls_executed
            if remaining_calls <= 0:
                break
            batch_calls = gw_resp.tool_calls[: min(max_parallel, remaining_calls)]

            await _emit(
                {
                    "step": step_idx,
                    "max_steps": max_steps,
                    "tool": ",".join(str(c.get("tool_name") or "") for c in batch_calls),
                    "status": "running",
                    "message": f"正在本地安全检索已授权公开手册（第 {step_idx}/{max_steps} 轮，执行 {len(batch_calls)} 次工具）...",
                }
            )

            # Execute up to 2 local read-only retrieval calls in parallel within remaining evidence budget
            async def _exec_one(tc: Dict[str, Any]) -> Tuple[Dict[str, Any], List[Dict[str, Any]], Optional[RetrievalOutcome], bool, bool]:
                t_name = str(tc.get("tool_name") or "")
                t_args = tc.get("tool_args") if isinstance(tc.get("tool_args"), dict) else {}
                try:
                    evs, out, sens_up = await self._run_local_tool(
                        user=user,
                        tool_name=t_name,
                        tool_args=t_args,
                        narrow_doc_ids=narrow_doc_ids,
                        selected_brands=selected_brands,
                        selected_models=selected_models,
                    )
                    return tc, evs, out, sens_up, False
                except asyncio.TimeoutError:
                    return tc, [], None, False, True
                except Exception as exc:
                    logger.warning("Track C tool '%s' error: %s", t_name, exc)
                    return tc, [], None, False, False

            results = await asyncio.gather(*(_exec_one(tc) for tc in batch_calls))
            tool_calls_executed += len(batch_calls)

            for tc, evs, out, sens_up, was_timeout in results:
                if sens_up:
                    # Layer-2 defense-in-depth triggered: abort immediately, never send collected evidence
                    return _make_fail("TRACK_C_SENSITIVITY_UPGRADED", "LOCAL_SENSITIVITY_ABORT")
                if was_timeout:
                    timed_out_evidence = True
                if out is not None:
                    agg_retrieval_meta.extend(out.retrieval_meta[:4])
                    agg_rerank_meta.extend(out.rerank_meta[:4])
                    agg_doc_meta.update(out.doc_meta_map)
                    for fid in out.referenced_doc_family_ids:
                        if fid not in agg_family_ids:
                            agg_family_ids.append(fid)
                    best_score = max(best_score, float(out.top1_score or 0.0))

                step_ev_items: List[Dict[str, Any]] = []
                for p in evs:
                    pid = str(p["parent_id"])
                    if pid not in seen_parent_ids and len(unique_evidences) < self.MAX_TOTAL_UNIQUE_EVIDENCES:
                        seen_parent_ids.add(pid)
                        unique_evidences.append(p)
                    if pid in seen_parent_ids:
                        step_ev_items.append(
                            {
                                "parent_id": pid,
                                "doc_id": str(p["doc_id"]),
                                "content": str(p["content"]),
                                "file_name": str(p.get("file_name") or ""),
                                "page_start": int(p.get("page_start") or 1),
                                "page_end": int(p.get("page_end") or p.get("page_start") or 1),
                            }
                        )

                tool_steps_payload.append(
                    {
                        "call_id": str(tc.get("call_id") or f"call_{tool_calls_executed}"),
                        "tool_name": str(tc.get("tool_name") or "search_manuals"),
                        "tool_args": tc.get("tool_args") if isinstance(tc.get("tool_args"), dict) else {},
                        "evidences": step_ev_items,
                    }
                )

            if tool_calls_executed >= max_tool_calls or (time.monotonic() - t0) >= evidence_timeout:
                timed_out_evidence = (time.monotonic() - t0) >= evidence_timeout
                break

        # Evidence gathering ended (step cap / tool cap / 18s budget):
        # PRD v2.6: >= 1 valid L1 evidence -> synthesize; 0 evidence -> degrade to Track A
        if not unique_evidences:
            reason = "TRACK_C_TIMEOUT_NO_EVIDENCE" if timed_out_evidence else "TRACK_C_NO_EVIDENCE"
            return _make_fail(reason, last_decision)

        await _emit(
            {
                "step": steps_executed,
                "max_steps": max_steps,
                "tool": "synthesize",
                "status": "running",
                "message": f"已收集 {len(unique_evidences)} 条授权手册证据，正在生成最终综合解答并执行确定性校验...",
            }
        )

        synth_resp = await self.gateway.post_react_step(_build_gateway_payload("synthesize"))
        last_decision = synth_resp.decision
        last_provider_mode = synth_resp.provider_mode or last_provider_mode
        last_model = synth_resp.model or last_model
        total_prompt_tokens += synth_resp.prompt_tokens
        total_completion_tokens += synth_resp.completion_tokens

        if synth_resp.status != "ok" or not synth_resp.content:
            return _make_fail("TRACK_C_GATEWAY_FALLBACK", synth_resp.decision)

        return ReactRunResult(
            succeeded=True,
            answer=synth_resp.content,
            evidences=unique_evidences,
            retrieval_meta=agg_retrieval_meta,
            rerank_meta=agg_rerank_meta,
            doc_meta_map=agg_doc_meta,
            referenced_doc_family_ids=agg_family_ids,
            top1_score=best_score,
            react_steps=steps_executed,
            react_tool_calls=tool_calls_executed,
            gateway_decision=last_decision,
            fallback_reason="",
            prompt_tokens=total_prompt_tokens,
            completion_tokens=total_completion_tokens,
            provider_mode=last_provider_mode,
            model=last_model,
        )
