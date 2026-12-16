"""V2.0 Data Flywheel API: promote L1-L3 feedback to encrypted PG eval_cases & sec_admin metadata review."""

from __future__ import annotations

import json
import uuid
from typing import List, Literal, Optional

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field

from app.api.deps import get_client_ip, get_pg_dep, require_roles
from app.core.auth import AuthError, UserContext
from app.core.config import SensitivityLevel, UserRole
from app.storage.postgres import PostgresRepository
from eval.dedup import best_effort_redact_feedback, find_near_duplicate

router = APIRouter(tags=["Data Flywheel & Eval Cases"])


class PromoteFeedbackRequest(BaseModel):
    expected_pages: List[int] = Field(default_factory=list)
    expected_points: List[str] = Field(default_factory=list)
    content_reviewed_by: Optional[str] = None  # Required for L3 peer content review


class ReviewEvalCaseRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    review_note: str = Field(default="", max_length=300)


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
