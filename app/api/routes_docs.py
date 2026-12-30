"""上传 防呆 """

from __future__ import annotations

import os
import uuid
from pathlib import Path
from typing import List, Optional

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile

from app.api.deps import get_client_ip, get_current_user, get_pg_dep, get_settings_dep, require_roles
from app.api.schemas import (
    BatchImportRequest,
    CreateFamilyRequest,
    EmergencyPurgeRequest,
    UpdateDocCloudEgressRequest,
    UpdateFamilySensitivityRequest,
)
from app.core.auth import (
    AuthError,
    UserContext,
    assert_can_manage_documents,
    assert_can_query_business_rag,
)
from app.core.config import SENSITIVITY_RANK, SensitivityLevel, Settings, TOKENIZER_VERSION, UserRole
from app.core.security import validate_pdf_upload
from app.storage.postgres import PostgresRepository

router = APIRouter(tags=["Documents"])


@router.get("/documents/families")
async def list_document_families(
    _: UserContext = Depends(
        require_roles(UserRole.SUPER_ADMIN, UserRole.DOC_ADMIN, UserRole.SEC_ADMIN, UserRole.AUDITOR)
    ),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT f.doc_family_id, f.brand, f.family_name, f.sensitivity,
                       f.allowed_departments, f.owner_user_id, u.username AS owner_username,
                       f.created_at
                FROM document_families f
                LEFT JOIN users u ON u.user_id = f.owner_user_id
                ORDER BY f.sensitivity DESC, f.brand ASC, f.doc_family_id ASC
                """
            )
            items = [dict(r) for r in await cur.fetchall()]
    return {"items": items}


@router.post("/documents/families", status_code=201)
async def create_document_family(
    body: CreateFamilyRequest,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SUPER_ADMIN, UserRole.DOC_ADMIN, UserRole.SEC_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    if body.sensitivity == SensitivityLevel.L4_RESTRICTED and actor.role != UserRole.SEC_ADMIN:
        raise AuthError("仅安全保密管理员（sec_admin）可登记建档 L4 绝密级文档族。", 403, "FORBIDDEN")
    if actor.role == UserRole.DOC_ADMIN:
        assert_can_manage_documents(actor, body.sensitivity, body.allowed_departments, None)
    invalid_depts = await pg.find_invalid_departments(body.allowed_departments)
    if invalid_depts:
        raise AuthError(
            f"防呆拦截：受控部门包含未登记的部门编码：{', '.join(invalid_depts)}，请先在部门管理中创建。",
            400,
            "INVALID_DEPARTMENT",
        )

    await pg.upsert_document_family(
        doc_family_id=body.doc_family_id,
        brand=body.brand,
        family_name=body.family_name,
        sensitivity=body.sensitivity,
        allowed_departments=body.allowed_departments,
        owner_user_id=body.owner_user_id,
        created_by=actor.user_id,
    )
    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="DOC_FAMILY_CREATED",
        target_type="doc_family",
        target_id=body.doc_family_id,
        after_state=body.model_dump(mode="json"),
        client_ip=get_client_ip(request),
    )
    return {"doc_family_id": body.doc_family_id, "sensitivity": body.sensitivity.value}


@router.post("/documents/upload", status_code=202)
async def upload_document(
    request: Request,
    file: UploadFile = File(...),
    doc_family_id: str = Form(...),
    brand: str = Form(...),
    doc_version: str = Form("v1.0"),
    device_models: str = Form(""),  # comma-separated
    sensitivity: SensitivityLevel = Form(SensitivityLevel.L1_PUBLIC),
    allowed_departments: str = Form(""),  # comma-separated
    chunking_strategy: Optional[str] = Form(None),
    parser_engine: Optional[str] = Form(None),
    actor: UserContext = Depends(require_roles(UserRole.SUPER_ADMIN, UserRole.DOC_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
    settings: Settings = Depends(get_settings_dep),
):
    models_list = [m.strip() for m in device_models.split(",") if m.strip()]
    depts_list = [d.strip() for d in allowed_departments.split(",") if d.strip()]
    invalid_depts = await pg.find_invalid_departments(depts_list)
    if invalid_depts:
        raise AuthError(
            f"防呆拦截：受控部门包含未登记的部门编码：{', '.join(invalid_depts)}，请从已创建部门列表中选择。",
            400,
            "INVALID_DEPARTMENT",
        )

    existing_family = await pg.get_document_family(doc_family_id)
    existing_sens = SensitivityLevel(existing_family["sensitivity"]) if existing_family else None

    # Enforce managed_departments AND block sensitivity downgrade via new version upload!
    assert_can_manage_documents(
        user=actor,
        target_sensitivity=sensitivity,
        target_departments=depts_list or (existing_family["allowed_departments"] if existing_family else []),
        existing_family_sensitivity=existing_sens,
    )

    content = await file.read()
    try:
        content_hash = validate_pdf_upload(file.filename or "", content, max_size_mb=settings.max_upload_size_mb)
    except ValueError as exc:
        raise AuthError(str(exc), 400, "INVALID_PDF") from exc

    if existing_family is None:
        await pg.upsert_document_family(
            doc_family_id=doc_family_id,
            brand=brand,
            family_name=f"{brand} {doc_family_id}",
            sensitivity=sensitivity,
            allowed_departments=depts_list,
            owner_user_id=None,
            created_by=actor.user_id,
        )
    elif SENSITIVITY_RANK[sensitivity] > SENSITIVITY_RANK[existing_sens]:  # type: ignore[index]
        # Upgrading sensitivity on new version elevates family sensitivity safely
        assert pg.pool is not None
        async with pg.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "UPDATE document_families SET sensitivity = %s, updated_at = NOW() WHERE doc_family_id = %s",
                    (sensitivity.value, doc_family_id),
                )
            await conn.commit()

    doc_id = f"doc_{uuid.uuid4().hex[:12]}"
    upload_dir = Path(settings.upload_storage_dir)
    upload_dir.mkdir(parents=True, exist_ok=True)
    safe_path = upload_dir / f"{doc_id}.pdf"
    safe_path.write_bytes(content)

    strategy = chunking_strategy or settings.default_chunking_strategy
    target_collection = (
        settings.qdrant_baseline_alias if strategy == "fixed_baseline" else settings.qdrant_prod_alias
    )
    job_id = await pg.create_document_and_job(
        doc_id=doc_id,
        doc_family_id=doc_family_id,
        file_name=file.filename or f"{doc_id}.pdf",
        content_hash=content_hash,
        brand=brand,
        device_models=models_list,
        doc_version=doc_version,
        parser_used=parser_engine or settings.pdf_parser_engine,
        chunking_strategy=strategy,
        tokenizer_version=TOKENIZER_VERSION,
        file_path=str(safe_path),
        uploaded_by=actor.user_id,
        target_collection=target_collection,
    )

    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="DOCUMENT_UPLOADED",
        target_type="document",
        target_id=doc_id,
        after_state={
            "doc_family_id": doc_family_id,
            "file_name": file.filename,
            "doc_version": doc_version,
            "sensitivity": (existing_sens or sensitivity).value,
            "job_id": job_id,
        },
        client_ip=get_client_ip(request),
    )
    return {"doc_id": doc_id, "job_id": job_id, "status": "queued", "target_collection": target_collection}


@router.post("/documents/batch-import", status_code=202)
async def batch_import_from_staging(
    body: BatchImportRequest,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SUPER_ADMIN, UserRole.DOC_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
    settings: Settings = Depends(get_settings_dep),
):
    """Queue PDFs staged on host read-only SMB mount (/mnt/manuals_staging) for nightly migration."""
    assert_can_manage_documents(actor, body.sensitivity, body.allowed_departments, None)
    invalid_depts = await pg.find_invalid_departments(body.allowed_departments)
    if invalid_depts:
        raise AuthError(
            f"防呆拦截：受控部门包含未登记的部门编码：{', '.join(invalid_depts)}，请先在部门管理中创建。",
            400,
            "INVALID_DEPARTMENT",
        )

    staging_root = Path(settings.staging_mount_dir).resolve()
    target_dir = (staging_root / body.relative_dir).resolve()
    if not str(target_dir).startswith(str(staging_root)) or not target_dir.is_dir():
        raise AuthError("非法的存量导入目录路径。", 400, "INVALID_STAGING_DIR")

    queued_jobs: List[dict] = []
    upload_dir = Path(settings.upload_storage_dir)
    upload_dir.mkdir(parents=True, exist_ok=True)

    for pdf_file in sorted(target_dir.glob("*.pdf")):
        raw = pdf_file.read_bytes()
        try:
            c_hash = validate_pdf_upload(pdf_file.name, raw, max_size_mb=settings.max_upload_size_mb)
        except ValueError:
            continue
        fam_id = f"{body.doc_family_prefix}_{pdf_file.stem[:40]}"
        await pg.upsert_document_family(
            doc_family_id=fam_id,
            brand=body.brand,
            family_name=pdf_file.stem,
            sensitivity=body.sensitivity,
            allowed_departments=body.allowed_departments,
            owner_user_id=None,
            created_by=actor.user_id,
        )
        doc_id = f"doc_{uuid.uuid4().hex[:12]}"
        dest = upload_dir / f"{doc_id}.pdf"
        dest.write_bytes(raw)
        try:
            jid = await pg.create_document_and_job(
                doc_id=doc_id,
                doc_family_id=fam_id,
                file_name=pdf_file.name,
                content_hash=c_hash,
                brand=body.brand,
                device_models=body.device_models,
                doc_version=body.doc_version,
                parser_used=settings.pdf_parser_engine,
                chunking_strategy=settings.default_chunking_strategy,
                tokenizer_version=TOKENIZER_VERSION,
                file_path=str(dest),
                uploaded_by=actor.user_id,
                target_collection=settings.qdrant_prod_alias,
            )
            queued_jobs.append({"doc_id": doc_id, "job_id": jid, "file_name": pdf_file.name})
        except Exception:
            dest.unlink(missing_ok=True)

    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="DOCUMENT_BATCH_IMPORT",
        target_type="staging",
        target_id=body.relative_dir or "/",
        after_state={"queued_count": len(queued_jobs)},
        client_ip=get_client_ip(request),
    )
    return {"queued_count": len(queued_jobs), "jobs": queued_jobs}


@router.get("/documents")
async def list_documents(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    include_inactive: bool = Query(False),
    user: UserContext = Depends(get_current_user),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    assert_can_query_business_rag(user)
    allowed_doc_ids, allowed_family_ids, _ = await pg.get_allowed_doc_ids_and_families(user)

    offset = (page - 1) * page_size
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            if include_inactive and user.role in (UserRole.DOC_ADMIN, UserRole.SUPER_ADMIN):
                await cur.execute(
                    """
                    SELECT d.doc_id, d.doc_family_id, d.file_name, d.brand, d.device_models,
                           d.doc_version, d.is_active, d.status, d.page_count, d.chunk_count,
                           d.chunking_strategy, d.created_at, f.sensitivity, f.allowed_departments
                    FROM documents d
                    JOIN document_families f ON f.doc_family_id = d.doc_family_id
                    WHERE d.status <> 'purged'
                    ORDER BY d.created_at DESC LIMIT %s OFFSET %s
                    """,
                    (page_size, offset),
                )
                items = [dict(r) for r in await cur.fetchall()]
                return {"page": page, "page_size": page_size, "items": items}

            if not allowed_doc_ids:
                return {"page": page, "page_size": page_size, "total": 0, "items": []}

            await cur.execute(
                """
                SELECT d.doc_id, d.doc_family_id, d.file_name, d.brand, d.device_models,
                       d.doc_version, d.is_active, d.status, d.page_count, d.chunk_count,
                       d.chunking_strategy, d.created_at, f.sensitivity
                FROM documents d
                JOIN document_families f ON f.doc_family_id = d.doc_family_id
                WHERE d.doc_id = ANY(%s::TEXT[])
                ORDER BY d.created_at DESC LIMIT %s OFFSET %s
                """,
                (allowed_doc_ids, page_size, offset),
            )
            items = [dict(r) for r in await cur.fetchall()]
    return {"page": page, "page_size": page_size, "total": len(allowed_doc_ids), "items": items}


@router.get("/documents/{doc_id}/versions")
async def get_document_versions(
    doc_id: str,
    _: UserContext = Depends(require_roles(UserRole.SUPER_ADMIN, UserRole.DOC_ADMIN, UserRole.SEC_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT doc_family_id FROM documents WHERE doc_id = %s", (doc_id,))
            row = await cur.fetchone()
            if not row:
                raise AuthError("文档不存在。", 404, "NOT_FOUND")
            await cur.execute(
                """
                SELECT d.doc_id, d.doc_version, d.file_name, d.is_active, d.status,
                       d.chunk_count, d.created_at, f.sensitivity
                FROM documents d
                JOIN document_families f ON f.doc_family_id = d.doc_family_id
                WHERE d.doc_family_id = %s
                ORDER BY d.created_at DESC
                """,
                (row["doc_family_id"],),
            )
            versions = [dict(r) for r in await cur.fetchall()]
    return {"doc_family_id": row["doc_family_id"], "versions": versions}


@router.post("/documents/{doc_id}/rollback")
async def rollback_document(
    doc_id: str,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SUPER_ADMIN, UserRole.DOC_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    """Rollback active version pointer inside PG; sensitivity strictly remains at family level!"""
    try:
        updated = await pg.rollback_document_version(doc_id)
    except ValueError as exc:
        raise AuthError(str(exc), 400, "ROLLBACK_FAILED") from exc

    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="DOCUMENT_VERSION_ROLLBACK",
        target_type="document",
        target_id=doc_id,
        after_state={"doc_family_id": updated["doc_family_id"], "doc_version": updated["doc_version"]},
        client_ip=get_client_ip(request),
    )
    return {"status": "rolled_back", "doc_id": doc_id, "doc_version": updated["doc_version"]}


@router.patch("/documents/families/{family_id}/sensitivity")
async def change_family_sensitivity(
    family_id: str,
    body: UpdateFamilySensitivityRequest,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SEC_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    """Only sec_admin may change document family sensitivity; takes effect instantaneously via PG."""
    fam = await pg.get_document_family(family_id)
    if not fam:
        raise AuthError("文档族不存在。", 404, "NOT_FOUND")
    new_depts = body.allowed_departments if body.allowed_departments is not None else fam["allowed_departments"]

    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                UPDATE document_families
                SET sensitivity = %s, allowed_departments = %s, updated_at = NOW()
                WHERE doc_family_id = %s
                """,
                (body.sensitivity.value, new_depts, family_id),
            )
        await conn.commit()

    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="FAMILY_SENSITIVITY_CHANGED",
        target_type="doc_family",
        target_id=family_id,
        before_state={"sensitivity": fam["sensitivity"], "allowed_departments": fam["allowed_departments"]},
        after_state={"sensitivity": body.sensitivity.value, "allowed_departments": new_depts, "reason": body.reason},
        client_ip=get_client_ip(request),
    )
    return {"doc_family_id": family_id, "sensitivity": body.sensitivity.value, "allowed_departments": new_depts}


@router.delete("/documents/{doc_id}")
async def soft_delete_document(
    doc_id: str,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SUPER_ADMIN, UserRole.DOC_ADMIN, UserRole.SEC_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
    settings: Settings = Depends(get_settings_dep),
):
    """Tombstone soft delete: hides immediately & removes Qdrant points, retains PDF 180 days for audit."""
    try:
        row = await pg.soft_delete_document(doc_id)
    except ValueError as exc:
        raise AuthError(str(exc), 404, "NOT_FOUND") from exc

    qdrant = request.app.state.qdrant
    await qdrant.delete_by_doc_id(settings.qdrant_prod_alias, doc_id)

    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="DOCUMENT_SOFT_DELETED",
        target_type="document",
        target_id=doc_id,
        after_state={"purge_after": str(row["purge_after"])},
        client_ip=get_client_ip(request),
    )
    return {"status": "soft_deleted", "doc_id": doc_id, "purge_after": row["purge_after"]}


@router.post("/admin/documents/{doc_id}/emergency-purge", status_code=202)
async def request_emergency_purge(
    doc_id: str,
    body: EmergencyPurgeRequest,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SEC_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    """Initiate dual-sec_admin emergency physical purge (e.g., accidental L4 uploaded as L1)."""
    req_id = f"ep_{uuid.uuid4().hex[:12]}"
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            # Immediately hide from online search while awaiting second sec_admin countersignature
            await cur.execute(
                "UPDATE documents SET is_active = FALSE, status = 'soft_deleted', updated_at = NOW() WHERE doc_id = %s",
                (doc_id,),
            )
            await cur.execute(
                """
                INSERT INTO emergency_purge_requests (request_id, doc_id, requested_by, reason, status)
                VALUES (%s, %s, %s, %s, 'pending')
                """,
                (req_id, doc_id, actor.user_id, body.reason),
            )
        await conn.commit()

    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="EMERGENCY_PURGE_REQUESTED",
        target_type="document",
        target_id=doc_id,
        after_state={"request_id": req_id, "reason": body.reason},
        client_ip=get_client_ip(request),
    )
    return {"request_id": req_id, "status": "pending_second_sec_admin"}


@router.post("/admin/documents/emergency-purge/{req_id}/approve")
async def execute_emergency_purge(
    req_id: str,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SEC_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
    settings: Settings = Depends(get_settings_dep),
):
    """Second sec_admin executes immediate physical erasure of PDF, chunks, and Qdrant vectors."""
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT * FROM emergency_purge_requests WHERE request_id = %s", (req_id,))
            req = await cur.fetchone()
            if not req or req["status"] != "pending":
                raise AuthError("紧急清除审批单不存在或已执行。", 404, "NOT_FOUND")
            if req["requested_by"] == actor.user_id:
                raise AuthError("紧急物理清除必须由另一名安全保密管理员复核。", 403, "DUPLICATE_APPROVER")
            await cur.execute("SELECT file_path FROM documents WHERE doc_id = %s", (req["doc_id"],))
            doc = await cur.fetchone()
            await cur.execute("DELETE FROM parent_chunks WHERE doc_id = %s", (req["doc_id"],))
            await cur.execute(
                "UPDATE documents SET status = 'purged', is_active = FALSE, updated_at = NOW() WHERE doc_id = %s",
                (req["doc_id"],),
            )
            await cur.execute(
                "UPDATE emergency_purge_requests SET status = 'executed', approved_by = %s, executed_at = NOW() WHERE request_id = %s",
                (actor.user_id, req_id),
            )
        await conn.commit()

    await request.app.state.qdrant.delete_by_doc_id(settings.qdrant_prod_alias, req["doc_id"])
    if doc and doc.get("file_path") and Path(doc["file_path"]).exists():
        os.remove(doc["file_path"])

    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="EMERGENCY_PURGE_EXECUTED",
        target_type="document",
        target_id=req["doc_id"],
        after_state={"request_id": req_id},
        client_ip=get_client_ip(request),
    )
    return {"status": "purged", "doc_id": req["doc_id"]}


@router.get("/jobs/{job_id}")
async def get_ingestion_job(
    job_id: str,
    _: UserContext = Depends(require_roles(UserRole.SUPER_ADMIN, UserRole.DOC_ADMIN, UserRole.SYS_ADMIN, UserRole.SEC_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT * FROM ingestion_jobs WHERE job_id = %s", (job_id,))
            job = await cur.fetchone()
    if not job:
        raise AuthError("入库任务不存在。", 404, "NOT_FOUND")
    return dict(job)


@router.patch("/documents/{doc_id}/cloud-egress")
async def update_document_cloud_egress(
    doc_id: str,
    body: UpdateDocCloudEgressRequest,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SEC_ADMIN, UserRole.SUPER_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    """仅 sec_admin / super_admin 可切换单本 L1_PUBLIC 文档的外发授权标记（三员分立安全策略变更）。"""
    try:
        res = await pg.set_document_cloud_egress(doc_id=doc_id, allow=body.allow_cloud_egress)
    except KeyError as exc:
        raise AuthError("目标文档不存在。", 404, "DOC_NOT_FOUND") from exc
    except ValueError as exc:
        raise AuthError(str(exc), 400, "NON_L1_CLOUD_EGRESS_FORBIDDEN") from exc

    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="DOC_CLOUD_EGRESS_UPDATED",
        target_type="document",
        target_id=doc_id,
        before_state={"allow_cloud_egress": res["before_allow_cloud_egress"]},
        after_state={"allow_cloud_egress": res["allow_cloud_egress"], "reason": body.reason},
        client_ip=get_client_ip(request),
    )
    return res
