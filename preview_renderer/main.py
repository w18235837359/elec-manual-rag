"""Standalone sandboxed preview-renderer microservice (backend_net only, zero secrets, RO PDF mount)."""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, Field

from app.preview.renderer import (
    ALLOWED_PREVIEW_DPIS,
    PdfRenderUnsupportedError,
    PreviewRenderPool,
    RenderPoolBusyError,
)

UPLOAD_ROOT = Path(os.getenv("UPLOAD_STORAGE_DIR", "/data/uploads")).resolve()
RENDER_WORKERS = int(os.getenv("PREVIEW_RENDER_WORKERS", "4"))
RENDER_MAX_PENDING = int(os.getenv("PREVIEW_MAX_PENDING", "12"))
RENDER_TIMEOUT_SEC = float(os.getenv("PREVIEW_RENDER_TIMEOUT_SEC", "10.0"))
RENDER_MAX_MP = float(os.getenv("PREVIEW_MAX_MEGAPIXELS", "25.0"))

_pool: Optional[PreviewRenderPool] = None


@asynccontextmanager
async def lifespan(_: FastAPI):
    global _pool
    _pool = PreviewRenderPool(
        max_workers=RENDER_WORKERS,
        max_pending=RENDER_MAX_PENDING,
        timeout_sec=RENDER_TIMEOUT_SEC,
        max_megapixels=RENDER_MAX_MP,
    )
    _pool.start()
    yield
    if _pool is not None:
        _pool.shutdown()
        _pool = None


app = FastAPI(title="Elec-RAG Sandboxed Preview Renderer", version="2.0.0", lifespan=lifespan)


class RenderRequest(BaseModel):
    relative_file_name: str = Field(..., min_length=5, max_length=128)
    pdf_page_index: int = Field(..., ge=1, le=5000)
    dpi: Literal[150, 200, 300] = 150
    tile_x: Optional[int] = Field(default=None, ge=0, le=64)
    tile_y: Optional[int] = Field(default=None, ge=0, le=64)
    visible_watermark_text: str = Field(default="", max_length=160)
    high_density_visible: bool = False
    blind_watermark_id: str = Field(default="", max_length=16)
    output_format: Literal["webp", "jpeg", "png"] = "webp"
    mode: Literal["full", "diagram"] = "full"
    diagram_index: int = Field(default=0, ge=0, le=20)


def _resolve_safe_pdf_path(relative_file_name: str) -> Path:
    if "/" in relative_file_name or "\\" in relative_file_name or ".." in relative_file_name:
        raise HTTPException(status_code=400, detail="Invalid PDF file name.")
    target = (UPLOAD_ROOT / relative_file_name).resolve()
    if not str(target).startswith(str(UPLOAD_ROOT)) or not target.is_file():
        raise HTTPException(status_code=404, detail="PDF file not found.")
    return target


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "workers": RENDER_WORKERS,
        "max_pending": RENDER_MAX_PENDING,
        "allowed_dpis": list(ALLOWED_PREVIEW_DPIS),
    }


@app.post("/internal/render")
async def internal_render(req: RenderRequest):
    assert _pool is not None
    pdf_path = _resolve_safe_pdf_path(req.relative_file_name)
    try:
        img_bytes, grid = await _pool.render(
            pdf_path=str(pdf_path),
            pdf_page_index=req.pdf_page_index,
            dpi=req.dpi,
            tile_x=req.tile_x,
            tile_y=req.tile_y,
            visible_watermark_text=req.visible_watermark_text,
            high_density_visible=req.high_density_visible,
            blind_watermark_id=req.blind_watermark_id,
            output_format=req.output_format,
            mode=req.mode,
            diagram_index=req.diagram_index,
        )
    except RenderPoolBusyError as exc:
        raise HTTPException(
            status_code=503,
            detail=str(exc),
            headers={"Retry-After": "2"},
        ) from exc
    except PdfRenderUnsupportedError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="PDF page rendering timed out.") from exc

    media_map = {"webp": "image/webp", "jpeg": "image/jpeg", "png": "image/png"}
    return Response(
        content=img_bytes,
        media_type=media_map[req.output_format],
        headers={
            "X-Grid-Cols": str(grid.cols),
            "X-Grid-Rows": str(grid.rows),
            "X-Grid-Total-Tiles": str(grid.total_tiles),
            "X-Diagram-Count": str(grid.diagram_count),
            "X-Render-Mode": grid.rendered_mode,
            "Cache-Control": "no-store, private",
        },
    )
