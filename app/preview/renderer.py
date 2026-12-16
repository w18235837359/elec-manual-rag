"""Sandboxed pypdfium2 PDF page & 512x512 grid-tile renderer with 25 MP hard cap and process pool."""

from __future__ import annotations

import asyncio
import math
import multiprocessing
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

from app.preview.watermark import (
    BlockDctQimWatermarkEngine,
    apply_visible_watermark,
    encode_image_bytes,
)

ALLOWED_PREVIEW_DPIS: Tuple[int, ...] = (150, 200, 300)
TILE_SIZE_PX = 512
DEFAULT_MAX_MEGAPIXELS = 25.0


class PdfRenderUnsupportedError(ValueError):
    """Raised when a PDF is encrypted, corrupted, or has an out-of-range page/tile."""


class RenderPoolBusyError(RuntimeError):
    """Raised when render queue reaches max_pending (maps to HTTP 503 SERVICE_BUSY)."""


@dataclass(frozen=True)
class TileGridInfo:
    dpi: int
    page_width_px: int
    page_height_px: int
    cols: int
    rows: int
    total_tiles: int
    diagram_count: int = 0
    rendered_mode: str = "full"


def detect_diagram_bboxes(
    pdf_path: str,
    pdf_page_index: int,
    padding_pt: float = 12.0,
) -> List[Tuple[float, float, float, float]]:
    """Detect wiring/schematic diagram bounding boxes (x0, top, x1, bottom) in PDF pt via pdfplumber."""
    try:
        import pdfplumber
    except ImportError:
        return []

    raw_boxes: List[Tuple[float, float, float, float]] = []
    try:
        with pdfplumber.open(pdf_path) as pdf:
            if pdf_page_index < 1 or pdf_page_index > len(pdf.pages):
                return []
            page = pdf.pages[pdf_page_index - 1]
            pw = float(page.width or 0.0)
            ph = float(page.height or 0.0)
            if pw <= 0 or ph <= 0:
                return []
            page_area = pw * ph
            header_cut = ph * 0.06
            footer_cut = ph * 0.94

            # 1. Embedded raster images (ignore tiny icons, warning triangles & header logos)
            for im in page.images or []:
                x0, top, x1, bottom = float(im["x0"]), float(im["top"]), float(im["x1"]), float(im["bottom"])
                w, h = x1 - x0, bottom - top
                if w < 72 or h < 72:
                    continue
                if bottom <= header_cut or top >= footer_cut:
                    continue
                area_ratio = (w * h) / page_area
                if area_ratio < 0.022 or area_ratio > 0.92:
                    continue
                aspect = max(w / max(h, 1.0), h / max(w, 1.0))
                if aspect > 6.5:
                    continue
                raw_boxes.append((x0, top, x1, bottom))

            # 2. Vector curves & non-trivial graphic rects (common in CAD wiring schematics)
            vec_boxes: List[Tuple[float, float, float, float]] = []
            for obj in (page.curves or []) + (page.rects or []):
                x0 = float(obj.get("x0", 0.0))
                top = float(obj.get("top", 0.0))
                x1 = float(obj.get("x1", 0.0))
                bottom = float(obj.get("bottom", 0.0))
                w, h = x1 - x0, bottom - top
                if w < 4 and h < 4:
                    continue
                if bottom <= header_cut or top >= footer_cut:
                    continue
                if w > pw * 0.94 and h > ph * 0.88:
                    continue
                vec_boxes.append((x0, top, x1, bottom))

            # Cluster nearby vector primitives; require >= 10 primitives so simple 4-line text boxes are ignored
            if len(vec_boxes) >= 10:
                vec_boxes.sort(key=lambda b: (b[1], b[0]))
                clusters: List[List[float]] = []  # [x0, top, x1, bottom, count]
                margin = 20.0
                for bx0, btop, bx1, bbot in vec_boxes:
                    merged = False
                    for c in clusters:
                        if not (bx1 + margin < c[0] or bx0 - margin > c[2] or bbot + margin < c[1] or btop - margin > c[3]):
                            c[0] = min(c[0], bx0)
                            c[1] = min(c[1], btop)
                            c[2] = max(c[2], bx1)
                            c[3] = max(c[3], bbot)
                            c[4] += 1.0
                            merged = True
                            break
                    if not merged:
                        clusters.append([bx0, btop, bx1, bbot, 1.0])
                for c in clusters:
                    cw, ch, cnt = c[2] - c[0], c[3] - c[1], int(c[4])
                    aspect = max(cw / max(ch, 1.0), ch / max(cw, 1.0))
                    if cnt >= 10 and cw >= 85 and ch >= 72 and aspect <= 6.5 and (cw * ch) / page_area >= 0.04:
                        raw_boxes.append((c[0], c[1], c[2], c[3]))
    except Exception:
        return []

    if not raw_boxes:
        return []

    # Merge overlapping or adjacent boxes (e.g., raster background + vector callout labels)
    raw_boxes.sort(key=lambda b: (b[1], b[0]))
    merged_list: List[List[float]] = []
    for bx0, btop, bx1, bbot in raw_boxes:
        hit = False
        for m in merged_list:
            if not (bx1 + 14 < m[0] or bx0 - 14 > m[2] or bbot + 14 < m[1] or btop - 14 > m[3]):
                m[0] = min(m[0], bx0)
                m[1] = min(m[1], btop)
                m[2] = max(m[2], bx1)
                m[3] = max(m[3], bbot)
                hit = True
                break
        if not hit:
            merged_list.append([bx0, btop, bx1, bbot])

    # Apply comfortable padding so terminal labels and captions are never clipped
    final_boxes: List[Tuple[float, float, float, float]] = []
    for m in merged_list:
        final_boxes.append(
            (
                max(0.0, m[0] - padding_pt),
                max(0.0, m[1] - padding_pt),
                min(pw, m[2] + padding_pt),
                min(ph, m[3] + padding_pt),
            )
        )
    return final_boxes


def compute_safe_dpi(
    width_pt: float,
    height_pt: float,
    requested_dpi: int,
    max_megapixels: float = DEFAULT_MAX_MEGAPIXELS,
) -> float:
    """Clamp effective DPI so rendered page never exceeds max_megapixels (25 MP anti-OOM)."""
    if width_pt <= 0 or height_pt <= 0:
        raise PdfRenderUnsupportedError("Invalid PDF page MediaBox dimensions.")
    w_px = (width_pt / 72.0) * requested_dpi
    h_px = (height_pt / 72.0) * requested_dpi
    max_px = max_megapixels * 1_000_000.0
    total_px = w_px * h_px
    if total_px <= max_px:
        return float(requested_dpi)
    scale = math.sqrt(max_px / total_px)
    return max(36.0, requested_dpi * scale)


def compute_tile_grid(
    width_pt: float,
    height_pt: float,
    dpi: int = 300,
    max_megapixels: float = DEFAULT_MAX_MEGAPIXELS,
) -> TileGridInfo:
    """Compute exact 512x512 grid dimensions for a PDF page at given DPI."""
    eff_dpi = compute_safe_dpi(width_pt, height_pt, dpi, max_megapixels=max_megapixels)
    w_px = max(1, int(round((width_pt / 72.0) * eff_dpi)))
    h_px = max(1, int(round((height_pt / 72.0) * eff_dpi)))
    cols = max(1, math.ceil(w_px / TILE_SIZE_PX))
    rows = max(1, math.ceil(h_px / TILE_SIZE_PX))
    return TileGridInfo(
        dpi=dpi,
        page_width_px=w_px,
        page_height_px=h_px,
        cols=cols,
        rows=rows,
        total_tiles=cols * rows,
    )


def render_pdf_page_sync(
    pdf_path: str,
    pdf_page_index: int,
    dpi: int = 150,
    tile_x: Optional[int] = None,
    tile_y: Optional[int] = None,
    visible_watermark_text: str = "",
    high_density_visible: bool = False,
    blind_watermark_id: str = "",
    output_format: str = "webp",
    max_megapixels: float = DEFAULT_MAX_MEGAPIXELS,
    mode: str = "full",
    diagram_index: int = 0,
) -> Tuple[bytes, TileGridInfo]:
    """Process-isolated pypdfium2 renderer supporting full-page (150 DPI) & local 512x512 grid tiles."""
    if dpi not in ALLOWED_PREVIEW_DPIS:
        raise PdfRenderUnsupportedError(f"Unsupported DPI {dpi}; allowed: {ALLOWED_PREVIEW_DPIS}.")
    if (tile_x is None) != (tile_y is None):
        raise PdfRenderUnsupportedError("tile_x and tile_y must both be specified or both omitted.")

    path_obj = Path(pdf_path)
    if not path_obj.is_file():
        raise PdfRenderUnsupportedError("Source PDF file not found on read-only mount.")

    try:
        import numpy as np
        import pypdfium2 as pdfium
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError(f"Missing rendering dependency: {exc}") from exc

    try:
        doc = pdfium.PdfDocument(str(path_obj))
    except Exception as exc:
        raise PdfRenderUnsupportedError(f"Encrypted or corrupted PDF cannot be rendered: {exc}") from exc

    try:
        total_pages = len(doc)
        if pdf_page_index < 1 or pdf_page_index > total_pages:
            raise PdfRenderUnsupportedError(
                f"Page index {pdf_page_index} out of bounds (1..{total_pages})."
            )
        page = doc[pdf_page_index - 1]
        width_pt, height_pt = page.get_size()
        grid = compute_tile_grid(width_pt, height_pt, dpi=dpi, max_megapixels=max_megapixels)
        eff_dpi = compute_safe_dpi(width_pt, height_pt, dpi, max_megapixels=max_megapixels)
        scale = eff_dpi / 72.0

        diagram_boxes: List[Tuple[float, float, float, float]] = []
        rendered_mode = "full"
        if mode == "diagram" and tile_x is None and tile_y is None:
            diagram_boxes = detect_diagram_bboxes(str(path_obj), pdf_page_index)

        if tile_x is not None and tile_y is not None:
            if tile_x < 0 or tile_x >= grid.cols or tile_y < 0 or tile_y >= grid.rows:
                raise PdfRenderUnsupportedError(
                    f"Tile ({tile_x}, {tile_y}) out of grid ({grid.cols}x{grid.rows})."
                )
            # Crop local viewport in PDF point coordinates so we only rasterize the 512x512 tile!
            left_px = tile_x * TILE_SIZE_PX
            top_px = tile_y * TILE_SIZE_PX
            right_px = min(grid.page_width_px, left_px + TILE_SIZE_PX)
            bottom_px = min(grid.page_height_px, top_px + TILE_SIZE_PX)

            crop_left_pt = left_px / scale
            crop_right_pt = max(0.0, width_pt - (right_px / scale))
            crop_top_pt = top_px / scale
            crop_bottom_pt = max(0.0, height_pt - (bottom_px / scale))

            bitmap = page.render(
                scale=scale,
                crop=(crop_left_pt, crop_bottom_pt, crop_right_pt, crop_top_pt),
            )
            rendered_mode = "tile"
        elif diagram_boxes:
            idx = min(max(0, int(diagram_index)), len(diagram_boxes) - 1)
            bx0, btop, bx1, bbot = diagram_boxes[idx]
            # Render cropped diagram at crisp 300 DPI (clamped by 25 MP cap)
            diag_dpi = compute_safe_dpi(width_pt, height_pt, max(dpi, 300), max_megapixels=max_megapixels)
            diag_scale = diag_dpi / 72.0
            crop_left_pt = max(0.0, bx0)
            crop_right_pt = max(0.0, width_pt - bx1)
            crop_top_pt = max(0.0, btop)
            crop_bottom_pt = max(0.0, height_pt - bbot)
            bitmap = page.render(
                scale=diag_scale,
                crop=(crop_left_pt, crop_bottom_pt, crop_right_pt, crop_top_pt),
            )
            rendered_mode = "diagram"
        else:
            bitmap = page.render(scale=scale)

        grid = TileGridInfo(
            dpi=grid.dpi,
            page_width_px=grid.page_width_px,
            page_height_px=grid.page_height_px,
            cols=grid.cols,
            rows=grid.rows,
            total_tiles=grid.total_tiles,
            diagram_count=len(diagram_boxes),
            rendered_mode=rendered_mode,
        )

        pil_img = bitmap.to_pil().convert("RGB")
        bitmap.close()
        page.close()
    finally:
        doc.close()

    if blind_watermark_id:
        engine = BlockDctQimWatermarkEngine()
        arr = np.asarray(pil_img)
        arr_wm = engine.embed(arr, blind_watermark_id)
        from PIL import Image

        pil_img = Image.fromarray(arr_wm, mode="RGB")

    if visible_watermark_text:
        pil_img = apply_visible_watermark(
            pil_img,
            watermark_text=visible_watermark_text,
            high_density=high_density_visible,
        )

    encoded = encode_image_bytes(pil_img, fmt=output_format)
    return encoded, grid


class PreviewRenderPool:
    """Bounded ProcessPoolExecutor with backpressure (max_pending -> 503) & per-page timeout."""

    def __init__(
        self,
        max_workers: int = 4,
        max_pending: int = 12,
        timeout_sec: float = 10.0,
        max_megapixels: float = DEFAULT_MAX_MEGAPIXELS,
    ) -> None:
        self.max_workers = max_workers
        self.max_pending = max_pending
        self.timeout_sec = timeout_sec
        self.max_megapixels = max_megapixels
        self._pending = 0
        self._lock = asyncio.Lock()
        self._executor: Optional[ProcessPoolExecutor] = None

    def start(self) -> None:
        if self._executor is None:
            ctx = multiprocessing.get_context("spawn")
            self._executor = ProcessPoolExecutor(max_workers=self.max_workers, mp_context=ctx)

    def shutdown(self) -> None:
        if self._executor is not None:
            self._executor.shutdown(wait=False, cancel_futures=True)
            self._executor = None

    async def render(
        self,
        pdf_path: str,
        pdf_page_index: int,
        dpi: int = 150,
        tile_x: Optional[int] = None,
        tile_y: Optional[int] = None,
        visible_watermark_text: str = "",
        high_density_visible: bool = False,
        blind_watermark_id: str = "",
        output_format: str = "webp",
        mode: str = "full",
        diagram_index: int = 0,
    ) -> Tuple[bytes, TileGridInfo]:
        async with self._lock:
            if self._pending >= self.max_pending:
                raise RenderPoolBusyError("Preview render queue is full; retry later.")
            self._pending += 1

        try:
            if self._executor is None:
                self.start()
            assert self._executor is not None
            loop = asyncio.get_running_loop()
            fut = loop.run_in_executor(
                self._executor,
                render_pdf_page_sync,
                pdf_path,
                pdf_page_index,
                dpi,
                tile_x,
                tile_y,
                visible_watermark_text,
                high_density_visible,
                blind_watermark_id,
                output_format,
                self.max_megapixels,
                mode,
                diagram_index,
            )
            return await asyncio.wait_for(fut, timeout=self.timeout_sec)
        finally:
            async with self._lock:
                self._pending = max(0, self._pending - 1)
