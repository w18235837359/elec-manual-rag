"""V2.0 Step 3 tests: DCT-QIM blind watermark round-trip (with WebP compression), visible watermark, 25MP cap & grid math."""

from __future__ import annotations

import asyncio
import io
import unittest

from app.preview.renderer import (
    ALLOWED_PREVIEW_DPIS,
    PdfRenderUnsupportedError,
    PreviewRenderPool,
    RenderPoolBusyError,
    compute_safe_dpi,
    compute_tile_grid,
    render_pdf_page_sync,
)
from app.preview.watermark import (
    BlockDctQimWatermarkEngine,
    apply_visible_watermark,
    encode_image_bytes,
)

try:
    import numpy as np
    from PIL import Image

    HAS_IMG_LIBS = True
except ImportError:
    HAS_IMG_LIBS = False


class TestV2PreviewWatermarkAndRenderer(unittest.TestCase):
    def test_25mp_hard_cap_clamps_huge_mediabox_dpi(self) -> None:
        # Standard A4 (595 x 842 pt) at 300 DPI is ~8.7 MP -> unchanged
        self.assertEqual(compute_safe_dpi(595.0, 842.0, 300), 300.0)
        grid_a4 = compute_tile_grid(595.0, 842.0, dpi=300)
        self.assertEqual(grid_a4.cols, 5)
        self.assertEqual(grid_a4.rows, 7)
        self.assertEqual(grid_a4.total_tiles, 35)
        # 40% area cap on A4 300 DPI = 14 tiles (< 20 hard cap)
        self.assertEqual(min(20, int(grid_a4.total_tiles * 0.40)), 14)

        # Malicious oversized A0++ MediaBox (4000 x 4000 pt) at 300 DPI would be ~277 MP -> clamped <= 25 MP
        eff = compute_safe_dpi(4000.0, 4000.0, 300, max_megapixels=25.0)
        self.assertLess(eff, 100.0)
        w_px = (4000.0 / 72.0) * eff
        h_px = (4000.0 / 72.0) * eff
        self.assertLessEqual(w_px * h_px, 25_000_001.0)

    def test_invalid_dpi_and_mismatched_tile_params_rejected(self) -> None:
        self.assertEqual(ALLOWED_PREVIEW_DPIS, (150, 200, 300))
        with self.assertRaises(PdfRenderUnsupportedError):
            render_pdf_page_sync("nonexistent.pdf", 1, dpi=175)
        with self.assertRaises(PdfRenderUnsupportedError):
            render_pdf_page_sync("nonexistent.pdf", 1, dpi=300, tile_x=0, tile_y=None)

    def test_render_pool_backpressure_raises_busy_error(self) -> None:
        pool = PreviewRenderPool(max_workers=1, max_pending=0, timeout_sec=1.0)
        with self.assertRaises(RenderPoolBusyError):
            asyncio.run(pool.render("nonexistent.pdf", 1, dpi=150))

    @unittest.skipUnless(HAS_IMG_LIBS, "numpy and Pillow required for image watermark test")
    def test_dct_qim_blind_watermark_survives_webp_compression_and_visible_overlay(self) -> None:
        # Synthesize a 512x512 electrical wiring-like page (white background + dark lines & text blocks)
        rng = np.random.default_rng(42)
        base = np.full((512, 512, 3), 245, dtype=np.uint8)
        base[60:64, 40:470] = 30
        base[180:184, 40:470] = 30
        base[60:420, 120:124] = 30
        base[240:320, 200:360] = rng.integers(180, 240, size=(80, 160, 3), dtype=np.uint8)

        wm_id = "a1b2c3d4e5f60789"
        engine = BlockDctQimWatermarkEngine(strength=20.0)
        embedded = engine.embed(base, wm_id)

        # Apply visible watermark + WebP quality=82 lossy compression, then decode and extract!
        pil_img = Image.fromarray(embedded, mode="RGB")
        pil_vis = apply_visible_watermark(pil_img, "rd_eng · 10.20.30.40 · 2026-12-16", high_density=False)
        webp_bytes = encode_image_bytes(pil_vis, fmt="webp", quality=82)
        decoded = Image.open(io.BytesIO(webp_bytes)).convert("RGB")

        extracted = engine.extract(np.asarray(decoded))
        self.assertEqual(extracted, wm_id)


if __name__ == "__main__":
    unittest.main()
