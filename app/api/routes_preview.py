"""V2.0 Original PDF page preview, 30s X-Preview-Token renewal, atomic rate-limiting, and auditor watermark lookup."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, Optional

from fastapi import APIRouter, Depends, Header, Query, Request
from fastapi.responses import Response

from app.api.deps import get_client_ip, get_current_user, get_pg_dep, get_settings_dep, require_roles
from app.core.auth import AuthError, UserContext
from app.core.config import SensitivityLevel, Settings, UserRole
from app.preview.service import (
    PreviewBaseImageLRU,
    PreviewRendererClient,
    PreviewTokenManager,
    generate_watermark_id,
)
from app.storage.postgres import PostgresRepository

router = APIRouter(tags=["Document Preview & Watermark Audit"])


def _get_preview_token_mgr(request: Request) -> PreviewTokenManager:
    return request.app.state.preview_token_mgr


def _get_preview_lru(request: Request) -> PreviewBaseImageLRU:
    return request.app.state.preview_lru


def _get_preview_client(request: Request) -> PreviewRendererClient:
    return request.app.state.preview_client


@router.post("/documents/{doc_id}/pages/{pdf_page_index}/preview-token")
async def issue_or_renew_preview_token(
    doc_id: str,
    pdf_page_index: int,
    request: Request,
    x_preview_token: Optional[str] = Header(default=None, alias="X-Preview-Token"),
    user: UserContext = Depends(get_current_user),
    pg: PostgresRepository = Depends(get_pg_dep),
    settings: Settings = Depends(get_settings_dep),
    token_mgr: PreviewTokenManager = Depends(_get_preview_token_mgr),
):
    if user.role == UserRole.AUDITOR:
        raise AuthError("审计员禁止访问原版手册页面预览。", 403, "FORBIDDEN")

    doc_info = await pg.get_document_for_preview(user=user, doc_id=doc_id)
    if doc_info is None:
        raise AuthError("无权预览该文档或文档不存在。", 403, "FORBIDDEN")
    page_count = int(doc_info["page_count"] or 0)
    if pdf_page_index < 1 or (page_count > 0 and pdf_page_index > page_count):
        raise AuthError("请求的 PDF 物理页码超出范围。", 404, "PAGE_OUT_OF_RANGE")

    sensitivity = SensitivityLevel(doc_info["sensitivity"])
    auth_version = int(doc_info.get("auth_version") or 1)

    # Check if valid renewal (<=10s grace period, same uid/doc/page/tv/av) to reuse watermark_id
    reused_wid: Optional[str] = None
    if x_preview_token:
        renewed = token_mgr.verify_for_renewal(
            x_preview_token,
            expected_uid=user.user_id,
            expected_doc_id=doc_id,
            expected_page=pdf_page_index,
            current_token_version=user.token_version,
            current_auth_version=auth_version,
        )
        if renewed is not None:
            reused_wid = str(renewed["wid"])

    if reused_wid is None:
        # Read-only quota pre-check (actual page event is recorded only after render succeeds!)
        quota_err = await pg.precheck_preview_page_quota(
            user_id=user.user_id,
            doc_id=doc_id,
            pdf_page_index=pdf_page_index,
            sensitivity=sensitivity,
            settings=settings,
        )
        if quota_err is not None:
            code, msg = quota_err
            raise AuthError(msg, 429, code)

    watermark_id = reused_wid or generate_watermark_id()
    signed = token_mgr.issue_token(
        user_id=user.user_id,
        doc_id=doc_id,
        pdf_page_index=pdf_page_index,
        token_version=user.token_version,
        auth_version=auth_version,
        watermark_id=watermark_id,
        sensitivity=sensitivity.value,
    )
    page_label_map = doc_info.get("page_label_map") or {}
    return {
        "preview_token": signed,
        "expires_in": settings.preview_token_ttl_sec,
        "pdf_page_index": pdf_page_index,
        "printed_page_label": page_label_map.get(str(pdf_page_index)),
        "page_count": page_count,
        "is_superseded": bool(doc_info.get("status") == "superseded"),
        "active_doc_id": doc_info.get("active_doc_id"),
        "sensitivity": sensitivity.value,
    }


@router.get("/documents/{doc_id}/pages/{pdf_page_index}/preview")
async def get_document_page_preview(
    doc_id: str,
    pdf_page_index: int,
    request: Request,
    dpi: int = Query(150),
    tile_x: Optional[int] = Query(default=None, ge=0, le=64),
    tile_y: Optional[int] = Query(default=None, ge=0, le=64),
    mode: str = Query("full"),
    diagram_index: int = Query(0, ge=0, le=20),
    x_preview_token: Optional[str] = Header(default=None, alias="X-Preview-Token"),
    user: UserContext = Depends(get_current_user),
    pg: PostgresRepository = Depends(get_pg_dep),
    settings: Settings = Depends(get_settings_dep),
    token_mgr: PreviewTokenManager = Depends(_get_preview_token_mgr),
    lru: PreviewBaseImageLRU = Depends(_get_preview_lru),
    renderer_client: PreviewRendererClient = Depends(_get_preview_client),
):
    if dpi not in (150, 200, 300):
        raise AuthError("dpi 仅允许 150、200 或 300 三档枚举值。", 422, "INVALID_DPI")
    if mode not in ("full", "diagram"):
        raise AuthError("mode 仅允许 full 或 diagram。", 422, "INVALID_MODE")
    if user.role == UserRole.AUDITOR:
        raise AuthError("审计员禁止访问原版手册页面预览。", 403, "FORBIDDEN")
    if not x_preview_token:
        raise AuthError("缺少 X-Preview-Token 请求头。", 401, "MISSING_PREVIEW_TOKEN")
    if (tile_x is None) != (tile_y is None):
        raise AuthError("tile_x 与 tile_y 必须同时提供或同时省略。", 400, "INVALID_TILE_PARAMS")

    # Strict dual verification: Cookie user.user_id MUST equal X-Preview-Token uid (NO grace period!)
    claims = token_mgr.verify_for_image(
        x_preview_token,
        expected_uid=user.user_id,
        expected_doc_id=doc_id,
        expected_page=pdf_page_index,
    )

    doc_info = await pg.get_document_for_preview(user=user, doc_id=doc_id)
    if doc_info is None:
        raise AuthError("无权预览该文档或文档不存在。", 403, "FORBIDDEN")

    sensitivity = SensitivityLevel(doc_info["sensitivity"])
    auth_version = int(doc_info.get("auth_version") or 1)
    client_ip = get_client_ip(request)
    watermark_id = str(claims["wid"])
    is_tile = tile_x is not None and tile_y is not None and dpi > 150
    is_diagram = mode == "diagram" and not is_tile
    tile_event_id: Optional[int] = None

    # Build watermark text per sensitivity tier
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
    if sensitivity == SensitivityLevel.L2_INTERNAL:
        vis_text = f"{user.username} · {now_str[:10]}"
        blind_id = ""
        high_density = False
    elif sensitivity in (SensitivityLevel.L3_CONFIDENTIAL, SensitivityLevel.L4_RESTRICTED):
        vis_text = f"{user.username} · {client_ip} · {now_str}"
        blind_id = watermark_id if settings.enable_blind_watermark else ""
        high_density = not settings.enable_blind_watermark
    else:
        vis_text = ""
        blind_id = ""
        high_density = False

    rel_name = Path(doc_info["file_path"]).name
    accept = (request.headers.get("accept") or "").lower()
    out_fmt = "webp" if ("image/webp" in accept or "*/*" in accept or not accept) else "jpeg"

    # Acquire tile quota atomically only for high-DPI grid tiles (short lock, committed before render!)
    if is_tile:
        tile_key = f"{dpi}:{tile_x}:{tile_y}"
        tile_event_id = await pg.acquire_tile_quota_atomic(
            user_id=user.user_id,
            doc_id=doc_id,
            pdf_page_index=pdf_page_index,
            tile_key=tile_key,
            sensitivity=sensitivity,
            total_300dpi_tiles=35,
            settings=settings,
        )

    # L1/L2 full-page cache lookup (auth_version included in key; L3/L4 and diagram crops bypassed)
    if not is_tile and not is_diagram and sensitivity == SensitivityLevel.L1_PUBLIC:
        cached = lru.get(
            sensitivity=sensitivity,
            doc_id=doc_id,
            auth_version=auth_version,
            pdf_page_index=pdf_page_index,
            dpi=dpi,
        )
        if cached is not None:
            return Response(
                content=cached,
                media_type="image/png",
                headers={"Cache-Control": "no-store, private", "X-Render-Mode": "full"},
            )

    try:
        img_bytes, resp_headers = await renderer_client.render(
            {
                "relative_file_name": rel_name,
                "pdf_page_index": pdf_page_index,
                "dpi": dpi,
                "tile_x": tile_x,
                "tile_y": tile_y,
                "visible_watermark_text": vis_text,
                "high_density_visible": high_density,
                "blind_watermark_id": blind_id,
                "output_format": "png" if (not is_tile and not is_diagram and sensitivity == SensitivityLevel.L1_PUBLIC) else out_fmt,
                "mode": "diagram" if is_diagram else "full",
                "diagram_index": diagram_index,
            }
        )
    except Exception:
        if tile_event_id is not None:
            await pg.refund_preview_rate_event(tile_event_id)
        raise

    if not is_tile and not is_diagram and sensitivity == SensitivityLevel.L1_PUBLIC:
        lru.put(
            sensitivity=sensitivity,
            doc_id=doc_id,
            auth_version=auth_version,
            pdf_page_index=pdf_page_index,
            dpi=dpi,
            png_bytes=img_bytes,
        )

    # Record page quota & L3/L4 watermark audit strictly AFTER render succeeds!
    await pg.record_preview_success(
        user_id=user.user_id,
        username=user.username,
        role=user.role.value,
        client_ip=client_ip,
        doc_id=doc_id,
        pdf_page_index=pdf_page_index,
        watermark_id=watermark_id,
        sensitivity=sensitivity,
        settings=settings,
    )

    media_type = "image/png" if (not is_tile and not is_diagram and sensitivity == SensitivityLevel.L1_PUBLIC) else f"image/{out_fmt}"
    return Response(
        content=img_bytes,
        media_type=media_type,
        headers={
            "Cache-Control": "no-store, private",
            "X-Grid-Cols": resp_headers.get("x-grid-cols", "1"),
            "X-Grid-Rows": resp_headers.get("x-grid-rows", "1"),
            "X-Diagram-Count": resp_headers.get("x-diagram-count", "0"),
            "X-Render-Mode": resp_headers.get("x-render-mode", "full"),
        },
    )


@router.get("/audit/watermarks/{watermark_id}")
async def lookup_watermark_source(
    watermark_id: str,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.AUDITOR)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    """Auditor-only forensic lookup of blind watermark_id (self-audited in admin_audit_logs)."""
    record = await pg.lookup_preview_watermark(watermark_id)
    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="WATERMARK_TRACE_LOOKUP",
        target_type="preview_watermark",
        target_id=watermark_id,
        after_state={"found": record is not None},
        client_ip=get_client_ip(request),
    )
    if record is None:
        raise AuthError("未找到该水印 ID 对应的预览溯源记录。", 404, "NOT_FOUND")
    return record
