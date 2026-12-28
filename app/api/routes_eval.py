"""V2.0 Data Flywheel API: promote L1-L3 feedback to encrypted PG eval_cases & sec_admin metadata review."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field

from app.api.deps import get_client_ip, get_pg_dep, require_roles
from app.core.auth import AuthError, UserContext
from app.core.config import SENSITIVITY_RANK, SensitivityLevel, UserRole
from app.storage.postgres import PostgresRepository
from eval.dedup import best_effort_redact_feedback, find_near_duplicate
from eval.metrics import (
    CaseEvalResult,
    aggregate_metrics,
    compute_page_recall_and_mrr,
    evaluate_verifier_suite,
)

router = APIRouter(tags=["Data Flywheel & Eval Cases"])
_SAMPLE_DATASET_PATH = Path(__file__).resolve().parents[2] / "eval" / "dataset.sample.json"


class PromoteFeedbackRequest(BaseModel):
    expected_pages: List[int] = Field(default_factory=list)
    expected_points: List[str] = Field(default_factory=list)
    content_reviewed_by: Optional[str] = None  # Required for L3 peer content review


class ReviewEvalCaseRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    review_note: str = Field(default="", max_length=300)


class RunEvalRequest(BaseModel):
    source: Literal["sample", "regression", "holdout"] = "sample"
    mode: Literal["prod_hybrid_rerank", "fixed_baseline_dense_only"] = "prod_hybrid_rerank"


@router.post("/feedback/{feedback_id}/promote-to-eval", status_code=201)
async def promote_feedback_to_regression(
    feedback_id: str,
    body: PromoteFeedbackRequest,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.DOC_ADMIN, UserRole.SUPER_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    """Promote a L1-L3 feedback item into PG `eval_cases` (regression split only, strictly rejects L4)."""
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT f.feedback_id, f.trace_id, f.trace_created_at, f.comment,
                       t.max_sensitivity, t.raw_query, t.referenced_doc_family_ids,
                       t.encrypted_sensitive_payload, t.enc_key_version
                FROM feedback f
                JOIN query_traces t ON t.trace_id = f.trace_id AND t.created_at = f.trace_created_at
                WHERE f.feedback_id = %s
                """,
                (feedback_id,),
            )
            row = await cur.fetchone()
            if not row:
                raise AuthError("反馈记录不存在。", 404, "NOT_FOUND")

            sens = SensitivityLevel(row["max_sensitivity"])
            if sens == SensitivityLevel.L4_RESTRICTED:
                raise AuthError("V2.0 评测库严禁收录 L4 绝密级样本。", 403, "L4_EVAL_FORBIDDEN")

            raw_question = row["raw_query"] or ""
            if sens == SensitivityLevel.L3_CONFIDENTIAL and not raw_question and row["encrypted_sensitive_payload"]:
                blob = pg.cipher.decrypt(
                    row["enc_key_version"],
                    bytes(row["encrypted_sensitive_payload"]),
                    aad=f"trace:{row['trace_id']}",
                )
                raw_question = json.loads(blob.decode("utf-8")).get("raw_query", "")

            clean_q = best_effort_redact_feedback(raw_question)
            if not clean_q:
                raise AuthError("无法提取有效的提问文本。", 400, "EMPTY_QUESTION")

            # Bidirectional dedup: check against existing holdout cases to prevent leakage!
            await cur.execute(
                "SELECT question_plain FROM eval_cases WHERE dataset_split = 'holdout' AND question_plain IS NOT NULL"
            )
            holdout_texts = [r["question_plain"] for r in await cur.fetchall()]
            dup = find_near_duplicate(clean_q, holdout_texts)
            if dup is not None:
                raise AuthError(
                    f"双向防泄漏拦截：该样本与冻结验收集高度重复（{dup[1]}={dup[2]}），禁止进入回归集。",
                    409,
                    "HOLDOUT_DUPLICATE_BLOCKED",
                )

            case_id = f"eval_{uuid.uuid4().hex[:12]}"
            q_plain: Optional[str] = clean_q
            exp_points = body.expected_points
            enc_ver: Optional[str] = None
            enc_blob: Optional[bytes] = None
            if sens == SensitivityLevel.L3_CONFIDENTIAL:
                payload = json.dumps(
                    {"question": clean_q, "expected_points": body.expected_points},
                    ensure_ascii=False,
                ).encode("utf-8")
                enc_ver, enc_blob = pg.cipher.encrypt(payload, aad=f"eval_case:{case_id}")
                q_plain = None
                exp_points = None

            from psycopg.types.json import Jsonb

            await cur.execute(
                """
                INSERT INTO eval_cases (
                    case_id, dataset_split, source_feedback_id, sensitivity, doc_family_ids,
                    question_plain, expected_pages, expected_points, enc_key_version,
                    encrypted_payload, content_reviewed_by, review_status, created_by
                ) VALUES (%s, 'regression', %s, %s, %s, %s, %s, %s, %s, %s, %s, 'pending', %s)
                """,
                (
                    case_id,
                    feedback_id,
                    sens.value,
                    row["referenced_doc_family_ids"] or [],
                    q_plain,
                    Jsonb(body.expected_pages),
                    Jsonb(exp_points) if exp_points is not None else None,
                    enc_ver,
                    enc_blob,
                    body.content_reviewed_by,
                    actor.user_id,
                ),
            )
        await conn.commit()

    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="EVAL_CASE_PROMOTED",
        target_type="eval_case",
        target_id=case_id,
        after_state={"split": "regression", "sensitivity": sens.value, "source_feedback_id": feedback_id},
        client_ip=get_client_ip(request),
    )
    return {"case_id": case_id, "dataset_split": "regression", "sensitivity": sens.value, "review_status": "pending"}


@router.post("/eval/cases/{case_id}/review")
async def review_eval_case_metadata(
    case_id: str,
    body: ReviewEvalCaseRequest,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SEC_ADMIN, UserRole.SUPER_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    """sec_admin reviews metadata & sensitivity compliance (never decrypts L3 content)."""
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                UPDATE eval_cases
                SET review_status = %s, review_note = %s, reviewed_by = %s
                WHERE case_id = %s
                RETURNING case_id, dataset_split, sensitivity, review_status
                """,
                (body.decision, body.review_note, actor.user_id, case_id),
            )
            updated = await cur.fetchone()
            if not updated:
                raise AuthError("评测用例不存在。", 404, "NOT_FOUND")
        await conn.commit()

    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="EVAL_CASE_REVIEWED",
        target_type="eval_case",
        target_id=case_id,
        after_state={"decision": body.decision, "review_note": body.review_note},
        client_ip=get_client_ip(request),
    )
    return dict(updated)


@router.get("/eval/cases")
async def list_eval_cases(
    split: Optional[Literal["regression", "holdout"]] = Query(default=None),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    actor: UserContext = Depends(
        require_roles(UserRole.DOC_ADMIN, UserRole.SEC_ADMIN, UserRole.AUDITOR, UserRole.SUPER_ADMIN)
    ),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    offset = (page - 1) * page_size
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            if split:
                await cur.execute(
                    """
                    SELECT case_id, dataset_split, holdout_version, source_feedback_id,
                           sensitivity, doc_family_ids, question_plain, expected_pages,
                           review_status, review_note, created_by, reviewed_by, created_at
                    FROM eval_cases WHERE dataset_split = %s
                    ORDER BY created_at DESC LIMIT %s OFFSET %s
                    """,
                    (split, page_size, offset),
                )
            else:
                await cur.execute(
                    """
                    SELECT case_id, dataset_split, holdout_version, source_feedback_id,
                           sensitivity, doc_family_ids, question_plain, expected_pages,
                           review_status, review_note, created_by, reviewed_by, created_at
                    FROM eval_cases
                    ORDER BY created_at DESC LIMIT %s OFFSET %s
                    """,
                    (page_size, offset),
                )
            rows = [dict(r) for r in await cur.fetchall()]
    # Redact L2/L3 question text for auditor & sec_admin per three-officer separation
    if actor.role in (UserRole.AUDITOR, UserRole.SEC_ADMIN):
        for r in rows:
            if r["sensitivity"] != SensitivityLevel.L1_PUBLIC.value:
                r["question_plain"] = f"[{r['sensitivity']} 已脱敏/加密]"
    return {"page": page, "page_size": page_size, "items": rows}


def _load_sample_dataset() -> Dict[str, Any]:
    if not _SAMPLE_DATASET_PATH.is_file():
        return {"cases": [], "verifier_adversarial_cases": []}
    return json.loads(_SAMPLE_DATASET_PATH.read_text(encoding="utf-8"))


@router.get("/eval/runs")
async def list_eval_runs(
    limit: int = Query(20, ge=1, le=100),
    actor: UserContext = Depends(
        require_roles(UserRole.DOC_ADMIN, UserRole.SEC_ADMIN, UserRole.AUDITOR, UserRole.SUPER_ADMIN)
    ),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    """Return historical RAG recall/accuracy evaluation runs from PG `eval_runs`."""
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT r.run_id, r.hardware_profile, r.mode, r.collection_name,
                       r.max_sensitivity, r.config_snapshot, r.summary_metrics,
                       r.passed_acceptance, r.case_details, r.created_by,
                       u.username AS created_by_username, r.created_at
                FROM eval_runs r
                LEFT JOIN users u ON u.user_id = r.created_by
                ORDER BY r.created_at DESC
                LIMIT %s
                """,
                (limit,),
            )
            rows = [dict(r) for r in await cur.fetchall()]

    # Redact case queries in L2/L3 runs for auditor & sec_admin per three-officer separation
    if actor.role in (UserRole.AUDITOR, UserRole.SEC_ADMIN):
        for r in rows:
            if r.get("max_sensitivity") != SensitivityLevel.L1_PUBLIC.value:
                details = r.get("case_details") or []
                redacted_details = []
                for item in details:
                    cp = dict(item)
                    if cp.get("query"):
                        cp["query"] = f"[{r['max_sensitivity']} 已脱敏]"
                    redacted_details.append(cp)
                r["case_details"] = redacted_details

    return {"items": rows}


@router.post("/eval/runs/execute", status_code=201)
async def execute_eval_run(
    body: RunEvalRequest,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.DOC_ADMIN, UserRole.SUPER_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    """Run online recall/accuracy evaluation against selected dataset split and save to PG `eval_runs`."""
    settings = request.app.state.settings
    retriever = request.app.state.retriever
    sample_data = _load_sample_dataset()
    verifier_cases = list(sample_data.get("verifier_adversarial_cases") or [])

    eval_cases_list: List[Dict[str, Any]] = []
    max_sens = SensitivityLevel.L1_PUBLIC

    if body.source == "sample":
        eval_cases_list = list(sample_data.get("cases") or [])
        if not eval_cases_list:
            raise AuthError("内置演示评测集 eval/dataset.sample.json 不存在或为空。", 400, "EMPTY_EVAL_DATASET")
    else:
        assert pg.pool is not None
        async with pg.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT case_id, sensitivity, doc_family_ids, question_plain,
                           expected_pages, enc_key_version, encrypted_payload
                    FROM eval_cases
                    WHERE dataset_split = %s AND review_status = 'approved'
                    ORDER BY created_at DESC
                    LIMIT 100
                    """,
                    (body.source,),
                )
                db_rows = [dict(r) for r in await cur.fetchall()]

        for r in db_rows:
            sens = SensitivityLevel(r["sensitivity"])
            if sens == SensitivityLevel.L4_RESTRICTED:
                continue
            if SENSITIVITY_RANK[sens] > SENSITIVITY_RANK[max_sens]:
                max_sens = sens
            q_text = (r.get("question_plain") or "").strip()
            if not q_text and r.get("encrypted_payload") and r.get("enc_key_version"):
                blob = pg.cipher.decrypt(
                    r["enc_key_version"],
                    bytes(r["encrypted_payload"]),
                    aad=f"eval_case:{r['case_id']}",
                )
                q_text = str(json.loads(blob.decode("utf-8")).get("question") or "").strip()
            if not q_text:
                continue

            fams = list(r.get("doc_family_ids") or [])
            raw_pages = list(r.get("expected_pages") or [])
            exp_pages: List[Dict[str, Any]] = []
            for p in raw_pages:
                if isinstance(p, dict) and "doc_family_id" in p and "page_num" in p:
                    exp_pages.append(p)
                elif isinstance(p, int) and fams:
                    for fid in fams:
                        exp_pages.append({"doc_family_id": fid, "page_num": p})

            eval_cases_list.append(
                {
                    "case_id": r["case_id"],
                    "category": body.source,
                    "query": q_text,
                    "expected_models": [],
                    "expected_pages": exp_pages,
                    "requires_safety_warning": False,
                    "should_refuse": False,
                }
            )

        if not eval_cases_list:
            raise AuthError(
                f"当前分层（{body.source}）暂无已通过 sec_admin 审核（approved）的评测样本，请先切换为“内置演示集”或完成样本审核。",
                400,
                "EMPTY_EVAL_CASES",
            )

    is_baseline = body.mode == "fixed_baseline_dense_only"
    collection_alias = settings.qdrant_baseline_alias if is_baseline else settings.qdrant_prod_alias
    dense_only = is_baseline
    enable_rerank = not is_baseline
    baseline_fallback_to_prod = False

    # Check PostgreSQL truth: only query the isolated baseline collection when there is at least
    # one active & ready `fixed_baseline` document; otherwise run a fair same-collection ablation
    # on `qdrant_prod_alias` with dense_only=True & enable_rerank=False.
    if is_baseline:
        baseline_doc_count = 0
        try:
            assert pg.pool is not None
            async with pg.pool.connection() as conn:
                async with conn.cursor() as cur:
                    await cur.execute(
                        """
                        SELECT COUNT(*) AS cnt
                        FROM documents
                        WHERE is_active = TRUE AND status = 'ready' AND chunking_strategy = 'fixed_baseline'
                        """
                    )
                    cnt_row = await cur.fetchone()
                    baseline_doc_count = int((cnt_row or {}).get("cnt", 0) or 0)
        except Exception:
            baseline_doc_count = 0

        if baseline_doc_count == 0:
            collection_alias = settings.qdrant_prod_alias
            baseline_fallback_to_prod = True

    case_results: List[CaseEvalResult] = []
    case_details: List[Dict[str, Any]] = []

    for case in eval_cases_list:
        outcome = await retriever.retrieve(
            user=actor,
            query=case["query"],
            filter_models=case.get("expected_models") or None,
            collection_alias=collection_alias,
            dense_only=dense_only,
            enable_rerank=enable_rerank,
        )
        if SENSITIVITY_RANK[outcome.max_sensitivity] > SENSITIVITY_RANK[max_sens]:
            max_sens = outcome.max_sensitivity

        should_refuse = bool(case.get("should_refuse", False))
        refused = not outcome.passed_threshold or not outcome.parents

        r5_hit, mrr5 = (None, None)
        r3_hit = None
        if case.get("expected_pages"):
            r5_hit, mrr5 = compute_page_recall_and_mrr(
                outcome.top5_parents_for_eval, case["expected_pages"], k=5
            )
            r3_hit, _ = compute_page_recall_and_mrr(
                outcome.parents, case["expected_pages"], k=3
            )

        model_ok = None
        if case.get("expected_models"):
            exp_set = {m.upper() for m in case["expected_models"]}
            got_set = {m.upper() for m in outcome.distinct_block_models}
            model_ok = exp_set.issubset(got_set) if got_set else False

        safety_ok = None
        if case.get("requires_safety_warning"):
            has_sec = any(p.get("has_safety_warning") for p in outcome.parents)
            has_glob = any(p.get("global_safety_warnings") for p in outcome.parents)
            safety_ok = has_sec or has_glob

        case_results.append(
            CaseEvalResult(
                case_id=case["case_id"],
                category=case.get("category", body.source),
                should_refuse=should_refuse,
                refused=refused,
                recall_at_5_hit=r5_hit,
                context_recall_at_3_hit=r3_hit,
                mrr_at_5=mrr5,
                model_match_ok=model_ok,
                safety_warning_ok=safety_ok,
                citation_valid_ok=True,
                faithfulness_score=None,
            )
        )
        case_details.append(
            {
                "case_id": case["case_id"],
                "category": case.get("category", body.source),
                "query": case["query"][:160],
                "should_refuse": should_refuse,
                "refused": refused,
                "top1_score": round(float(outcome.top1_score), 4),
                "latency_ms": outcome.latency_ms,
                "recall_at_5_hit": r5_hit,
                "context_recall_at_3_hit": r3_hit,
                "mrr_at_5": round(float(mrr5), 4) if mrr5 is not None else None,
                "model_match_ok": model_ok,
                "safety_warning_ok": safety_ok,
                "returned_pages": [
                    f"{p.get('doc_family_id', '')}:P.{p.get('page_start', 1)}"
                    for p in outcome.parents[:3]
                ],
            }
        )

    v_tpr, v_fpr = evaluate_verifier_suite(verifier_cases)
    summary = aggregate_metrics(case_results, verifier_tpr=v_tpr, verifier_fpr=v_fpr)
    summary_dict = summary.to_dict()
    summary_dict["case_count"] = len(case_results)
    summary_dict["verifier_case_count"] = len(verifier_cases)

    run_id = f"run_{uuid.uuid4().hex[:12]}"
    config_snapshot = {
        "source": body.source,
        "mode": body.mode,
        "dense_only": dense_only,
        "enable_rerank": enable_rerank,
        "baseline_fallback_to_prod": baseline_fallback_to_prod,
        "min_rerank_score": settings.min_rerank_score,
        "top_k_parents": settings.top_k_parents,
        "case_count": len(case_results),
    }

    from psycopg.types.json import Jsonb

    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                INSERT INTO eval_runs (
                    run_id, hardware_profile, mode, collection_name, max_sensitivity,
                    config_snapshot, summary_metrics, passed_acceptance, case_details, created_by
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING created_at
                """,
                (
                    run_id,
                    settings.hardware_profile,
                    body.mode,
                    collection_alias,
                    max_sens.value,
                    Jsonb(config_snapshot),
                    Jsonb(summary_dict),
                    summary.passed_acceptance,
                    Jsonb(case_details),
                    actor.user_id,
                ),
            )
            created_row = await cur.fetchone()
        await conn.commit()

    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="EVAL_RUN_EXECUTED",
        target_type="eval_run",
        target_id=run_id,
        after_state={
            "source": body.source,
            "mode": body.mode,
            "collection": collection_alias,
            "passed_acceptance": summary.passed_acceptance,
            "recall_at_5": summary.recall_at_5,
            "mrr_at_5": summary.mrr_at_5,
        },
        client_ip=get_client_ip(request),
    )

    return {
        "run_id": run_id,
        "hardware_profile": settings.hardware_profile,
        "mode": body.mode,
        "collection_name": collection_alias,
        "max_sensitivity": max_sens.value,
        "config_snapshot": config_snapshot,
        "summary_metrics": summary_dict,
        "passed_acceptance": summary.passed_acceptance,
        "case_details": case_details,
        "created_by": actor.user_id,
        "created_by_username": actor.username,
        "created_at": created_row["created_at"] if created_row else None,
    }
