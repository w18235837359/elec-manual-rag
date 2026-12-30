"""Model dictionary, permission-isolated Traces, auditor read-only logs, eval runs, health & reindex."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse

from app.api.deps import get_client_ip, get_current_user, get_pg_dep, get_settings_dep, require_roles
from app.api.schemas import CloudBlockedTermUpsertRequest, ModelDictUpsertRequest, ReindexRequest
from app.core.auth import AuthError, UserContext
from app.core.config import ENCRYPTED_SENSITIVITIES, SensitivityLevel, Settings, UserRole
from app.storage.postgres import PostgresRepository

router = APIRouter(tags=["Admin, Traces & Dictionary"])


# --- Minimal Public Health (NEVER leaks internal component topology or stack traces) ---
@router.get("/health")
async def minimal_health(request: Request):
    try:
        pg_ok = await request.app.state.pg.ping()
        qdrant_ok = await request.app.state.qdrant.ping()
        if pg_ok and qdrant_ok:
            return {"status": "ok"}
    except Exception:
        pass
    return JSONResponse(status_code=503, content={"status": "degraded"})


@router.get("/admin/health/detail")
async def detailed_health(
    request: Request,
    _: UserContext = Depends(require_roles(UserRole.SYS_ADMIN)),
):
    pg_ok = False
    qdrant_ok = False
    model_svc = None
    llm_ok = False
    try:
        pg_ok = await request.app.state.pg.ping()
    except Exception:
        pass
    try:
        qdrant_ok = await request.app.state.qdrant.ping()
    except Exception:
        pass
    try:
        model_svc = await request.app.state.model_client.health()
    except Exception:
        pass
    try:
        llm_ok = await request.app.state.llm.health()
    except Exception:
        pass
    return {
        "postgres": pg_ok,
        "qdrant": qdrant_ok,
        "model_service": model_svc,
        "llm": llm_ok,
        "hardware_profile": request.app.state.settings.hardware_profile,
    }


# --- Device Model Dictionary ---
@router.get("/models-dict")
async def list_models_dict(
    user: UserContext = Depends(get_current_user),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    rows = await pg.list_device_models_dict()
    # Data minimization: do not expose internal fault_code_patterns regexes to regular querying users!
    if user.role not in (UserRole.SUPER_ADMIN, UserRole.DOC_ADMIN, UserRole.SYS_ADMIN, UserRole.SEC_ADMIN):
        rows = [
            {
                "id": r["id"],
                "brand": r["brand"],
                "canonical_model": r["canonical_model"],
                "aliases": r.get("aliases") or [],
                "series": r.get("series") or "",
            }
            for r in rows
        ]
    return {"items": rows}


@router.post("/models-dict", status_code=201)
async def upsert_model_dict(
    body: ModelDictUpsertRequest,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SUPER_ADMIN, UserRole.DOC_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    mid = f"m_{uuid.uuid4().hex[:10]}"
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                INSERT INTO device_model_dict (id, brand, canonical_model, aliases, series, fault_code_patterns, updated_by)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (brand, canonical_model)
                DO UPDATE SET aliases = EXCLUDED.aliases, series = EXCLUDED.series,
                              fault_code_patterns = EXCLUDED.fault_code_patterns,
                              updated_by = EXCLUDED.updated_by, updated_at = NOW()
                RETURNING *
                """,
                (mid, body.brand, body.canonical_model, body.aliases, body.series, body.fault_code_patterns, actor.user_id),
            )
            saved = await cur.fetchone()
        await conn.commit()

    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="MODEL_DICT_UPSERT",
        target_type="device_model",
        target_id=f"{body.brand}:{body.canonical_model}",
        after_state=body.model_dump(),
        client_ip=get_client_ip(request),
    )
    return dict(saved)


@router.delete("/models-dict/{model_id}")
async def delete_model_dict(
    model_id: str,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SUPER_ADMIN, UserRole.DOC_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute("DELETE FROM device_model_dict WHERE id = %s", (model_id,))
        await conn.commit()
    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="MODEL_DICT_DELETED",
        target_type="device_model",
        target_id=model_id,
        client_ip=get_client_ip(request),
    )
    return {"status": "deleted", "id": model_id}


# --- Query Traces (Strictly Role-Isolated; Auditor gets Redacted Metadata + Self-Audited!) ---
@router.get("/traces")
async def list_traces(
    request: Request,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    user: UserContext = Depends(get_current_user),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    offset = (page - 1) * page_size
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            if user.role == UserRole.AUDITOR:
                await cur.execute(
                    """
                    SELECT trace_id, created_at, user_id, max_sensitivity, query_path,
                           route_track, router_confidence, cloud_consent, gateway_decision, fallback_reason,
                           detected_models, crag_retried, degraded_retrieval_only,
                           ambiguous_clarification, refused, verification_warnings,
                           ttft_ms, total_ms, prompt_tokens, completion_tokens, redacted_summary
                    FROM query_traces ORDER BY created_at DESC LIMIT %s OFFSET %s
                    """,
                    (page_size, offset),
                )
                items = [dict(r) for r in await cur.fetchall()]
                await pg.append_audit_log(
                    actor_user_id=user.user_id,
                    actor_role=user.role.value,
                    action="AUDITOR_VIEWED_TRACES",
                    target_type="query_traces",
                    target_id=f"page:{page}",
                    client_ip=get_client_ip(request),
                )
            else:
                await cur.execute(
                    """
                    SELECT trace_id, created_at, max_sensitivity, query_path,
                           route_track, router_confidence, fallback_reason,
                           detected_models, crag_retried, degraded_retrieval_only,
                           refused, verification_warnings, ttft_ms, total_ms, redacted_summary
                    FROM query_traces
                    WHERE user_id = %s
                    ORDER BY created_at DESC LIMIT %s OFFSET %s
                    """,
                    (user.user_id, page_size, offset),
                )
                items = [dict(r) for r in await cur.fetchall()]
    return {"page": page, "page_size": page_size, "items": items}


@router.get("/traces/{trace_id}")
async def get_trace_detail(
    trace_id: str,
    request: Request,
    user: UserContext = Depends(get_current_user),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                "SELECT * FROM query_traces WHERE trace_id = %s ORDER BY created_at DESC LIMIT 1",
                (trace_id,),
            )
            row = await cur.fetchone()
    if not row:
        raise AuthError("Trace 不存在。", 404, "NOT_FOUND")
    row_dict = dict(row)

    is_owner = row_dict["user_id"] == user.user_id
    if not is_owner and user.role not in (UserRole.AUDITOR, UserRole.SUPER_ADMIN):
        raise AuthError("无权查看其他用户的查询 Trace。", 403, "FORBIDDEN")

    enc_blob = row_dict.pop("encrypted_sensitive_payload", None)
    enc_ver = row_dict.pop("enc_key_version", None)

    if user.role == UserRole.AUDITOR:
        # Auditor NEVER decrypts L3/L4 sensitive content and every read is self-audited!
        if SensitivityLevel(row_dict["max_sensitivity"]) in ENCRYPTED_SENSITIVITIES:
            row_dict["raw_query"] = None
            row_dict["answer"] = None
            row_dict["citations"] = []
        await pg.append_audit_log(
            actor_user_id=user.user_id,
            actor_role=user.role.value,
            action="AUDITOR_VIEWED_TRACE_DETAIL",
            target_type="query_trace",
            target_id=trace_id,
            client_ip=get_client_ip(request),
        )
        return row_dict

    # Owner viewing own trace: decrypt L3/L4 ONLY if owner STILL holds permission to referenced families!
    if enc_blob and enc_ver:
        _, allowed_families, _ = await pg.get_allowed_doc_ids_and_families(user)
        ref_fams = set(row_dict.get("referenced_doc_family_ids") or [])
        if ref_fams.issubset(allowed_families):
            dec = request.app.state.cipher.decrypt_json(enc_ver, bytes(enc_blob), aad=f"query_traces:{trace_id}")
            row_dict.update(dec)
        else:
            row_dict["raw_query"] = "内容因权限变更不可见"
            row_dict["answer"] = "内容因权限变更不可见"
            row_dict["citations"] = []
    return row_dict


# --- Read-Only Tamper-Evident Admin Audit Logs (Auditor Only + Self-Audited) ---
@router.get("/audit-logs")
async def list_audit_logs(
    request: Request,
    page: int = Query(1, ge=1),
    page_size: int = Query(30, ge=1, le=200),
    actor: UserContext = Depends(require_roles(UserRole.AUDITOR)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    offset = (page - 1) * page_size
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT audit_id, created_at, actor_user_id, actor_role, action,
                       target_type, target_id, before_state, after_state, client_ip, prev_hash, row_hash
                FROM admin_audit_logs ORDER BY created_at DESC LIMIT %s OFFSET %s
                """,
                (page_size, offset),
            )
            items = [dict(r) for r in await cur.fetchall()]
    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="AUDITOR_VIEWED_AUDIT_LOGS",
        target_type="admin_audit_logs",
        target_id=f"page:{page}",
        client_ip=get_client_ip(request),
    )
    return {"page": page, "page_size": page_size, "items": items}


# --- Evaluation Runs (Scoped to technical/admin roles; strips L3/L4 case_details unless permitted) ---
@router.get("/eval/runs")
async def list_eval_runs(
    user: UserContext = Depends(
        require_roles(UserRole.RD_ENGINEER, UserRole.DOC_ADMIN, UserRole.SYS_ADMIN, UserRole.SEC_ADMIN)
    ),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT run_id, hardware_profile, mode, collection_name, max_sensitivity,
                       config_snapshot, summary_metrics, passed_acceptance, case_details, created_at
                FROM eval_runs ORDER BY created_at DESC LIMIT 30
                """
            )
            rows = [dict(r) for r in await cur.fetchall()]

    # Hide potentially sensitive case_details if run contained L3/L4 manuals and user lacks clearance
    for r in rows:
        sens = SensitivityLevel(r.get("max_sensitivity", SensitivityLevel.L1_PUBLIC.value))
        if sens in ENCRYPTED_SENSITIVITIES and sens not in user.default_sensitivities:
            r["case_details"] = []
            r["details_redacted"] = True
    return {"items": rows}


# --- Zero-Downtime Blue/Green Reindex from PG child_chunks (sys_admin) ---
@router.post("/admin/reindex", status_code=202)
async def trigger_blue_green_reindex(
    body: ReindexRequest,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SYS_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    await request.app.state.qdrant.ensure_collection_and_alias(
        alias_name=body.target_alias,
        physical_collection_name=body.new_physical_collection,
    )
    assert pg.pool is not None
    queued = 0
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT doc_id FROM documents WHERE status = 'ready' AND is_active = TRUE")
            doc_ids = [r["doc_id"] for r in await cur.fetchall()]
            for did in doc_ids:
                jid = f"reidx_{uuid.uuid4().hex[:12]}"
                await cur.execute(
                    """
                    INSERT INTO ingestion_jobs (job_id, doc_id, job_type, target_collection, status, stage)
                    VALUES (%s, %s, 'reindex', %s, 'pending', 'queued')
                    """,
                    (jid, did, body.new_physical_collection),
                )
                queued += 1
        await conn.commit()

    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="REINDEX_TRIGGERED",
        target_type="qdrant_collection",
        target_id=body.new_physical_collection,
        after_state={"target_alias": body.target_alias, "queued_docs": queued},
        client_ip=get_client_ip(request),
    )
    return {
        "status": "queued",
        "new_physical_collection": body.new_physical_collection,
        "queued_docs": queued,
    }


# --- V2.4 Cloud Gateway Internal Blocked Terms (sec_admin) & Plaintext-Free Audit (auditor/sec_admin) ---
@router.get("/admin/cloud-blocked-terms")
async def list_cloud_blocked_terms(
    _: UserContext = Depends(require_roles(UserRole.SEC_ADMIN, UserRole.AUDITOR, UserRole.SUPER_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    items = await pg.list_cloud_blocked_terms(active_only=False)
    return {"items": items}


@router.post("/admin/cloud-blocked-terms", status_code=201)
async def upsert_cloud_blocked_term(
    body: CloudBlockedTermUpsertRequest,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SEC_ADMIN, UserRole.SUPER_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    import re as _re

    if body.is_regex:
        try:
            _re.compile(body.pattern)
        except _re.error as exc:
            raise AuthError(f"正则表达式语法无效：{exc}", 400, "INVALID_REGEX") from exc

    tid = (body.term_id or "").strip() or f"term_{uuid.uuid4().hex[:10]}"
    row = await pg.upsert_cloud_blocked_term(
        term_id=tid,
        pattern=body.pattern.strip(),
        is_regex=body.is_regex,
        category=body.category.strip() or "internal_keyword",
        description=body.description.strip(),
        is_active=body.is_active,
        updated_by=actor.user_id,
    )
    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="CLOUD_BLOCKED_TERM_UPSERTED",
        target_type="cloud_blocked_terms",
        target_id=tid,
        after_state={"category": row["category"], "is_regex": row["is_regex"], "is_active": row["is_active"]},
        client_ip=get_client_ip(request),
    )
    return row


@router.delete("/admin/cloud-blocked-terms/{term_id}")
async def delete_cloud_blocked_term(
    term_id: str,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SEC_ADMIN, UserRole.SUPER_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    deleted = await pg.delete_cloud_blocked_term(term_id)
    if not deleted:
        raise AuthError("目标敏感词条不存在。", 404, "NOT_FOUND")
    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="CLOUD_BLOCKED_TERM_DELETED",
        target_type="cloud_blocked_terms",
        target_id=term_id,
        client_ip=get_client_ip(request),
    )
    return {"status": "deleted", "term_id": term_id}


@router.get("/admin/cloud-egress-audit")
async def list_cloud_egress_audit(
    request: Request,
    page: int = Query(1, ge=1),
    page_size: int = Query(30, ge=1, le=200),
    decision: Optional[str] = Query(default=None),
    trace_id: Optional[str] = Query(default=None),
    actor: UserContext = Depends(require_roles(UserRole.AUDITOR, UserRole.SEC_ADMIN, UserRole.SUPER_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    """无明文云端外发审计日志查询（符合三员分立，仅含 prompt_hash / 决策 / doc_ids）。"""
    items = await pg.list_cloud_egress_audit(
        page=page,
        page_size=page_size,
        decision=decision,
        trace_id=trace_id,
    )
    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="VIEWED_CLOUD_EGRESS_AUDIT",
        target_type="cloud_egress_audit",
        target_id=f"page:{page}",
        client_ip=get_client_ip(request),
    )
    return {"page": page, "page_size": page_size, "items": items}
