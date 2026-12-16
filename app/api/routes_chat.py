"""Chat sessions, permission-revalidated encrypted history, SSE streaming Q&A, and user feedback."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import StreamingResponse

from app.api.deps import get_current_user, get_pg_dep, require_roles
from app.api.schemas import ChatStreamRequest, CreateSessionRequest, FeedbackCreateRequest
from app.core.auth import (
    AuthError,
    UserContext,
    assert_can_query_business_rag,
    filter_history_messages_by_access,
)
from app.core.config import ENCRYPTED_SENSITIVITIES, SensitivityLevel, UserRole
from app.storage.postgres import PostgresRepository

router = APIRouter(tags=["Chat & Feedback"])


@router.get("/sessions")
async def list_sessions(
    user: UserContext = Depends(get_current_user),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    assert_can_query_business_rag(user)
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                "SELECT * FROM sessions WHERE user_id = %s ORDER BY updated_at DESC LIMIT 50",
                (user.user_id,),
            )
            items = [dict(r) for r in await cur.fetchall()]
    return {"items": items}


@router.post("/sessions", status_code=201)
async def create_session(
    body: CreateSessionRequest,
    user: UserContext = Depends(get_current_user),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    assert_can_query_business_rag(user)
    return await pg.create_session(user.user_id, body.title, body.selected_models)


@router.delete("/sessions/{session_id}")
async def delete_session(
    session_id: str,
    user: UserContext = Depends(get_current_user),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    assert_can_query_business_rag(user)
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                "DELETE FROM sessions WHERE session_id = %s AND user_id = %s",
                (session_id, user.user_id),
            )
        await conn.commit()
    return {"status": "deleted", "session_id": session_id}


@router.get("/sessions/{session_id}/messages")
async def get_session_messages(
    session_id: str,
    request: Request,
    user: UserContext = Depends(get_current_user),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    assert_can_query_business_rag(user)
    _, allowed_family_ids, _ = await pg.get_allowed_doc_ids_and_families(user)
    raw_msgs = await pg.get_session_messages_raw(session_id, user.user_id)
    ui_msgs, _ = filter_history_messages_by_access(raw_msgs, allowed_family_ids, request.app.state.cipher)
    return {"session_id": session_id, "items": ui_msgs}


@router.post("/chat/stream")
async def chat_stream(
    body: ChatStreamRequest,
    request: Request,
    user: UserContext = Depends(get_current_user),
):
    """SSE streaming endpoint with explicit X-Accel-Buffering: no for Nginx."""
    assert_can_query_business_rag(user)
    orchestrator = request.app.state.orchestrator
    generator = orchestrator.stream_answer(
        user=user,
        query=body.query,
        session_id=body.session_id,
        selected_brands=body.selected_brands,
        selected_models=body.selected_models,
        narrow_doc_ids=body.narrow_doc_ids or None,
        verification_mode=body.verification_mode,
        image_base64=body.image_base64,
    )
    return StreamingResponse(
        generator,
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",  # Prevents Nginx from buffering SSE chunks!
        },
    )


@router.post("/feedback", status_code=201)
async def submit_feedback(
    body: FeedbackCreateRequest,
    user: UserContext = Depends(get_current_user),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    assert_can_query_business_rag(user)
    fid = f"fb_{uuid.uuid4().hex[:12]}"
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            # Verify message exists and belongs to the submitting user's session
            await cur.execute(
                """
                SELECT m.message_id
                FROM messages m
                JOIN sessions s ON s.session_id = m.session_id
                WHERE m.message_id = %s AND s.user_id = %s
                """,
                (body.message_id, user.user_id),
            )
            if not await cur.fetchone():
                raise AuthError("目标消息不存在或无权提交反馈。", 404, "MESSAGE_NOT_FOUND")
            await cur.execute(
                """
                INSERT INTO feedback (feedback_id, message_id, trace_id, trace_created_at, user_id, rating, issue_tags, comment)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (fid, body.message_id, body.trace_id, body.trace_created_at, user.user_id, body.rating, body.issue_tags, body.comment),
            )
        await conn.commit()
    return {"feedback_id": fid, "status": "recorded"}


def _summarize_returned_pages(
    citations: list | None,
    rerank_meta: list | None,
    refused: bool,
) -> tuple[str, int]:
    """Build concise manual/page summary (e.g. 'CP320 P.53、P.52') for admin feedback maintenance."""
    if refused:
        return "未返回（已拒答）", 0

    by_model: dict[str, list[str]] = {}
    total_pages = 0

    if citations:
        for c in citations:
            models = c.get("applicable_models") or []
            label_key = models[0] if models else (c.get("file_name") or "手册")[:16]
            pg = c.get("page_label") or f"P.{c.get('page_start', 1)}"
            pages = by_model.setdefault(label_key, [])
            if pg not in pages:
                pages.append(pg)
                total_pages += 1
    elif rerank_meta:
        # Fallback for L3/L4 encrypted messages using safe non-content rerank_meta
        for h in rerank_meta[:6]:
            models = h.get("models") or []
            label_key = models[0] if models else "受控手册"
            pg = f"P.{h.get('page_start', 1)}"
            pages = by_model.setdefault(label_key, [])
            if pg not in pages and total_pages < 4:
                pages.append(pg)
                total_pages += 1

    if not by_model:
        return "无引用页", 0

    parts = [f"{k} {'、'.join(v)}" for k, v in by_model.items()]
    return " | ".join(parts), total_pages


@router.get("/feedback")
async def list_feedback(
    page: int = Query(1, ge=1),
    page_size: int = Query(30, ge=1, le=100),
    user: UserContext = Depends(
        require_roles(UserRole.SUPER_ADMIN, UserRole.DOC_ADMIN, UserRole.SEC_ADMIN, UserRole.AUDITOR)
    ),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    """Restricted to governance/admin roles only (NEVER exposed to L1/L2 regular users)."""
    offset = (page - 1) * page_size
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT f.feedback_id, f.message_id, f.trace_id, f.trace_created_at,
                       f.user_id, u.username, f.rating, f.issue_tags, f.comment, f.created_at,
                       COALESCE(m.max_sensitivity, qt.max_sensitivity, 'L1_PUBLIC') AS max_sensitivity,
                       m.citations AS msg_citations,
                       qt.raw_query,
                       qt.redacted_summary,
                       qt.rerank_meta,
                       COALESCE(qt.refused, FALSE) AS refused
                FROM feedback f
                LEFT JOIN users u ON u.user_id = f.user_id
                LEFT JOIN messages m ON m.message_id = f.message_id
                LEFT JOIN query_traces qt
                  ON qt.trace_id = f.trace_id AND qt.created_at = f.trace_created_at
                ORDER BY f.created_at DESC LIMIT %s OFFSET %s
                """,
                (page_size, offset),
            )
            rows = [dict(r) for r in await cur.fetchall()]

    items = []
    for row in rows:
        sens = SensitivityLevel(row.get("max_sensitivity", SensitivityLevel.L1_PUBLIC.value))
        must_redact = sens == SensitivityLevel.L4_RESTRICTED or (
            sens in ENCRYPTED_SENSITIVITIES and user.role in (UserRole.AUDITOR, UserRole.SEC_ADMIN)
        )

        # Concise question preview for root/doc_admin maintenance
        if must_redact:
            q_preview = "[L3/L4 高密提问已脱敏]"
            if row.get("comment"):
                row["comment"] = "[L3/L4 高密反馈说明已按三员保密策略脱敏]"
        else:
            raw_q = (row.get("raw_query") or row.get("redacted_summary") or "").strip()
            if raw_q.startswith("[L3/L4已脱敏]"):
                raw_q = raw_q.replace("[L3/L4已脱敏]", "", 1).strip()
            q_preview = (raw_q[:48] + "…") if len(raw_q) > 48 else (raw_q or "-")

        pages_summary, page_cnt = _summarize_returned_pages(
            citations=row.get("msg_citations"),
            rerank_meta=row.get("rerank_meta"),
            refused=bool(row.get("refused")),
        )
        if sens == SensitivityLevel.L4_RESTRICTED:
            pages_summary = "[L4 绝密页码已隐藏]"
            page_cnt = 0

        items.append(
            {
                "feedback_id": row["feedback_id"],
                "message_id": row["message_id"],
                "trace_id": row["trace_id"],
                "trace_created_at": row["trace_created_at"],
                "user_id": row["user_id"],
                "username": row["username"],
                "max_sensitivity": sens.value,
                "question_preview": q_preview,
                "returned_pages": pages_summary,
                "returned_page_count": page_cnt,
                "rating": row["rating"],
                "issue_tags": row["issue_tags"] or [],
                "comment": row["comment"] or "",
                "created_at": row["created_at"],
            }
        )
    return {"page": page, "page_size": page_size, "items": items}
