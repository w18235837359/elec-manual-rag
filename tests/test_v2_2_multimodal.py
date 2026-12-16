"""V2.2 Multimodal (OCR Fallback & 6 GB VRAM Cold-Load VLM) Unit & Guardrail Tests."""

from __future__ import annotations

import asyncio
import unittest
from typing import List

from app.core.config import Settings
from app.core.security import OutboundGuard, OutboundSecurityError
from app.ingestion.multimodal import (
    DEFAULT_OCR_PAGE_TIMEOUT_SEC,
    OCR_RENDER_DPI,
    DiagramCaptionResult,
    DisabledVlmProvider,
    HttpOcrProvider,
    LocalVlmCaptionProvider,
    NoopOcrProvider,
    OcrProvider,
    OcrResult,
    VlmCaptionProvider,
    build_ocr_provider,
    build_vlm_provider,
    classify_ocr_chunk_type,
    partition_chunks_for_rag,
    recognize_page_with_timeout_and_cache,
    should_trigger_ocr,
)
from app.ingestion.vlm_caption_batch import run_offline_vlm_caption_batch


class FakeColdLoadVlm(VlmCaptionProvider):
    model_name = "qwen2.5vl:7b"

    def __init__(self, fail_on_call: int = 0) -> None:
        self.events: List[str] = []
        self.calls = 0
        self.fail_on_call = fail_on_call

    async def ensure_loaded(self) -> None:
        self.events.append("load")

    async def unload(self) -> None:
        self.events.append("unload")

    async def caption_diagram(
        self,
        image_bytes: bytes,
        doc_id: str,
        pdf_page_index: int,
        diagram_index: int,
        context_hint: str = "",
    ) -> DiagramCaptionResult:
        _ = (image_bytes, context_hint)
        self.calls += 1
        self.events.append(f"caption:p{pdf_page_index}:d{diagram_index}")
        if self.fail_on_call and self.calls == self.fail_on_call:
            raise RuntimeError("Simulated VRAM OOM / VLM error")
        return DiagramCaptionResult(
            doc_id=doc_id,
            pdf_page_index=pdf_page_index,
            diagram_index=diagram_index,
            caption_text=f"[AI 生成图注·仅用于定位原图] 第{pdf_page_index}页接线示意图#{diagram_index}",
            vlm_model=self.model_name,
        )


class TestV22Multimodal(unittest.TestCase):
    def test_license_guard_blocks_qwen25_vl_3b(self) -> None:
        for bad_name in ("Qwen2.5-VL-3B-Instruct", "qwen2.5vl:3b", "qwen2.5_vl_3b"):
            with self.assertRaises(ValueError):
                Settings(vlm_model_name=bad_name)
        ok = Settings(vlm_model_name="qwen2.5vl:7b")
        self.assertEqual(ok.vlm_model_name, "qwen2.5vl:7b")

    def test_defaults_zero_vram_disabled_providers(self) -> None:
        s = Settings(_env_file=None)
        g = OutboundGuard.from_settings(s)
        self.assertFalse(s.enable_ocr_fallback)
        self.assertFalse(s.enable_offline_vlm_caption)
        self.assertIsInstance(build_ocr_provider(s, g), NoopOcrProvider)
        self.assertIsInstance(build_vlm_provider(s, g), DisabledVlmProvider)

    def test_ocr_trigger_and_confidence_classification(self) -> None:
        self.assertFalse(should_trigger_ocr("这是一段完整的原生电子版电气说明书正文内容，超过三十个有效字符绝对不走OCR。"))
        self.assertTrue(should_trigger_ocr("   \n  图 3-1  "))
        self.assertEqual(classify_ocr_chunk_type(0.91, threshold=0.80), "text")
        self.assertEqual(classify_ocr_chunk_type(0.79, threshold=0.80), "ocr_low_conf")

    def test_anti_hallucination_partition_blocks_caption_and_low_conf_from_generation(self) -> None:
        mixed = [
            {"chunk_id": "c1", "chunk_type": "text", "content": "额定电压 380V"},
            {"chunk_id": "c2", "chunk_type": "diagram_caption", "content": "[AI 生成图注] DB9 端子图"},
            {"chunk_id": "c3", "chunk_type": "ocr_low_conf", "content": "模糊扫描 OCR 文本"},
            {"chunk_id": "c4", "content": "默认缺省为 text"},
        ]
        gen, locate_only = partition_chunks_for_rag(mixed)
        self.assertEqual([c["chunk_id"] for c in gen], ["c1", "c4"])
        self.assertEqual([c["chunk_id"] for c in locate_only], ["c2", "c3"])
        self.assertTrue(all(c["retrieval_only"] for c in locate_only))

    def test_outbound_guard_blocks_public_ocr_and_vlm_endpoints(self) -> None:
        s = Settings(
            enable_ocr_fallback=True,
            ocr_service_url="https://public-ocr.example.com",
            enable_offline_vlm_caption=True,
            vlm_base_url="https://api.openai.com",
        )
        g = OutboundGuard.from_settings(s)
        with self.assertRaises(OutboundSecurityError):
            HttpOcrProvider(s.ocr_service_url, g)
        with self.assertRaises(OutboundSecurityError):
            LocalVlmCaptionProvider(s, g)

    def test_cold_load_batch_resumable_and_guarantees_unload_on_success(self) -> None:
        vlm = FakeColdLoadVlm()

        def fake_boxes(_path: str, page: int):
            if page == 1:
                return [(10.0, 10.0, 200.0, 200.0), (10.0, 220.0, 200.0, 400.0)]
            if page == 2:
                return [(10.0, 10.0, 200.0, 200.0)]
            return []

        summary = asyncio.run(
            run_offline_vlm_caption_batch(
                pdf_path="dummy.pdf",
                doc_id="doc_test",
                vlm_provider=vlm,
                pages=[1, 2, 3],
                existing_keys={(1, 0)},  # Already captioned before -> skip!
                dry_run=False,
                bbox_detector=fake_boxes,
                crop_renderer=lambda _p, _pg, _idx: b"fake-webp",
            )
        )
        self.assertEqual(summary.detected_diagrams, 3)
        self.assertEqual(summary.skipped_existing, 1)
        self.assertEqual(summary.captioned_count, 2)
        self.assertEqual(vlm.events, ["load", "caption:p1:d1", "caption:p2:d0", "unload"])
        self.assertTrue(all(r.chunk_type == "diagram_caption" and r.retrieval_only for r in summary.results))

    def test_cold_load_batch_guarantees_unload_even_on_mid_batch_error(self) -> None:
        vlm = FakeColdLoadVlm(fail_on_call=2)

        def fake_boxes(_path: str, _page: int):
            return [(0.0, 0.0, 100.0, 100.0), (0.0, 120.0, 100.0, 220.0)]

        with self.assertRaises(RuntimeError):
            asyncio.run(
                run_offline_vlm_caption_batch(
                    pdf_path="dummy.pdf",
                    doc_id="doc_err",
                    vlm_provider=vlm,
                    pages=[1],
                    bbox_detector=fake_boxes,
                    crop_renderer=lambda _p, _pg, _idx: b"fake-webp",
                )
            )
        self.assertEqual(vlm.events[0], "load")
        self.assertEqual(vlm.events[-1], "unload")

    def test_dry_run_never_loads_vlm(self) -> None:
        vlm = FakeColdLoadVlm()
        summary = asyncio.run(
            run_offline_vlm_caption_batch(
                pdf_path="dummy.pdf",
                doc_id="doc_dry",
                vlm_provider=vlm,
                pages=[1, 2],
                dry_run=True,
                bbox_detector=lambda _p, pg: [(0.0, 0.0, 100.0, 100.0)] if pg == 1 else [],
            )
        )
        self.assertTrue(summary.dry_run)
        self.assertEqual(summary.detected_diagrams, 1)
        self.assertEqual(summary.captioned_count, 0)
        self.assertEqual(vlm.events, [])

    def test_ocr_timeout_fallback_and_sha256_cross_version_cache(self) -> None:
        self.assertEqual(OCR_RENDER_DPI, 150)
        self.assertEqual(DEFAULT_OCR_PAGE_TIMEOUT_SEC, 15.0)

        class CountingOcr(OcrProvider):
            def __init__(self, delay_sec: float = 0.0) -> None:
                self.calls = 0
                self.delay_sec = delay_sec

            async def recognize_page(self, image_bytes: bytes, confidence_threshold: float = 0.80) -> OcrResult:
                _ = image_bytes
                self.calls += 1
                if self.delay_sec > 0:
                    await asyncio.sleep(self.delay_sec)
                return OcrResult(
                    text="E.OC1 过流保护",
                    confidence=0.92,
                    engine="rapidocr_cpu",
                    chunk_type=classify_ocr_chunk_type(0.92, confidence_threshold),
                )

        # 1) Cache hit skips second OCR invocation on unchanged page image
        fast_ocr = CountingOcr()
        cache = {}
        r1 = asyncio.run(recognize_page_with_timeout_and_cache(fast_ocr, b"same-page-bytes", cache=cache))
        r2 = asyncio.run(recognize_page_with_timeout_and_cache(fast_ocr, b"same-page-bytes", cache=cache))
        self.assertEqual(fast_ocr.calls, 1)
        self.assertEqual(r1.text, r2.text)

        # 2) Per-page hard timeout falls back gracefully without stalling batch
        slow_ocr = CountingOcr(delay_sec=0.3)
        r_to = asyncio.run(
            recognize_page_with_timeout_and_cache(slow_ocr, b"slow-page", cache=cache, timeout_sec=0.05)
        )
        self.assertEqual(r_to.engine, "ocr_timeout_fallback")
        self.assertEqual(r_to.chunk_type, "ocr_low_conf")

    def test_persist_callback_invoked_per_diagram_for_crash_resumability(self) -> None:
        vlm = FakeColdLoadVlm()
        saved = []

        async def save_cb(cap: DiagramCaptionResult, bbox):
            saved.append((cap.pdf_page_index, cap.diagram_index, bbox))

        asyncio.run(
            run_offline_vlm_caption_batch(
                pdf_path="dummy.pdf",
                doc_id="doc_cb",
                vlm_provider=vlm,
                pages=[5],
                bbox_detector=lambda _p, _pg: [(10.0, 20.0, 200.0, 220.0)],
                crop_renderer=lambda _p, _pg, _idx: b"webp",
                on_caption_saved=save_cb,
            )
        )
        self.assertEqual(saved, [(5, 0, (10.0, 20.0, 200.0, 220.0))])

    def test_chat_image_magic_validation(self) -> None:
        import base64
        from app.generation.orchestrator import decode_and_validate_chat_image

        valid_png = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16).decode("ascii")
        self.assertTrue(decode_and_validate_chat_image(f"data:image/png;base64,{valid_png}").startswith(b"\x89PNG"))

        fake_svg = base64.b64encode(b"<svg onload=alert(1)></svg>").decode("ascii")
        with self.assertRaises(ValueError):
            decode_and_validate_chat_image(fake_svg)

        oversized = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"\x00" * 1024).decode("ascii")
        with self.assertRaises(ValueError):
            decode_and_validate_chat_image(oversized, max_bytes=128)


if __name__ == "__main__":
    unittest.main()
