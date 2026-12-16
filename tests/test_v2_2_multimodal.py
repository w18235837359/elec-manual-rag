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
    resolve_page_three_tier,
    should_trigger_ocr,
)
from app.ingestion.vlm_caption_batch import (
    index_diagram_captions_to_qdrant,
    run_offline_vlm_caption_batch,
)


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

    def test_index_diagram_captions_to_qdrant_marks_indexed_and_sets_modality(self) -> None:
        class FakePg:
            def __init__(self) -> None:
                self.marked = []

            async def list_ready_diagram_captions(self, doc_id: str):
                return [
                    {
                        "caption_id": f"cap_{doc_id}_10_0",
                        "doc_id": doc_id,
                        "pdf_page_index": 10,
                        "diagram_index": 0,
                        "caption_text": "[AI 生成图注·仅用于定位原图] MD-SI-DP1 外观图含 DB9 与 S1",
                        "vlm_model": "qwen3.5-4b",
                        "brand": "汇川",
                        "device_models": ["MD-SI-DP1"],
                        "linked_parent_id": "par_10",
                    }
                ]

            async def mark_diagram_captions_indexed(self, ids):
                self.marked.extend(ids)
                return len(ids)

        class FakeModel:
            async def embed(self, texts, input_type="passage"):
                _ = input_type
                return [[0.1, 0.2, 0.3] for _ in texts]

        class FakeQdrant:
            def __init__(self) -> None:
                self.upserted = []

            async def upsert_chunks(self, collection_or_alias, doc_id, brand, chunks, dense_vectors, sparse_vectors):
                _ = (collection_or_alias, doc_id, brand, dense_vectors, sparse_vectors)
                self.upserted.extend(chunks)
                return len(chunks)

        pg, qd, mc = FakePg(), FakeQdrant(), FakeModel()
        cnt = asyncio.run(index_diagram_captions_to_qdrant("doc_demo", pg, qd, mc, "manual_chunks_prod"))
        self.assertEqual(cnt, 1)
        self.assertEqual(pg.marked, ["cap_doc_demo_10_0"])
        self.assertEqual(qd.upserted[0]["source_modality"], "diagram_caption")
        self.assertGreaterEqual(qd.upserted[0]["chunk_index"], 900000)

    def test_three_tier_fallback_pdf_ocr_vlm(self) -> None:
        class HighConfOcr(OcrProvider):
            async def recognize_page(self, image_bytes: bytes, confidence_threshold: float = 0.80) -> OcrResult:
                _ = (image_bytes, confidence_threshold)
                return OcrResult(text="扫描件识别正文：CP320 Err14 过热保护", confidence=0.93, engine="rapidocr", chunk_type="text")

        class LowConfOcr(OcrProvider):
            async def recognize_page(self, image_bytes: bytes, confidence_threshold: float = 0.80) -> OcrResult:
                _ = (image_bytes, confidence_threshold)
                return OcrResult(text="DB9 S1 J2", confidence=0.55, engine="rapidocr", chunk_type="ocr_low_conf")

        vlm = FakeColdLoadVlm()

        # Tier 1: native PDF text >= 30 chars -> skips OCR & VLM
        r1 = asyncio.run(
            resolve_page_three_tier(
                page_num=1,
                native_text="这是一页完整的电子版电气说明书正文内容，超过三十个有效字符，走原生直提。",
                render_image_fn=lambda _p, _d: b"img",
                ocr_provider=HighConfOcr(),
                vlm_provider=vlm,
                doc_id="doc_3t",
            )
        )
        self.assertEqual(r1.tier_used, "pdf_native")
        self.assertEqual(r1.source_modality, "native")

        # Tier 2: sparse page + high-confidence OCR -> returns ocr_high_conf without calling VLM
        r2 = asyncio.run(
            resolve_page_three_tier(
                page_num=2,
                native_text="",
                render_image_fn=lambda _p, _d: b"img",
                ocr_provider=HighConfOcr(),
                vlm_provider=vlm,
                doc_id="doc_3t",
            )
        )
        self.assertEqual(r2.tier_used, "ocr")
        self.assertEqual(r2.source_modality, "ocr_high_conf")

        # Tier 3: sparse page + low-confidence OCR -> falls back to OCR-guided VLM hybrid
        r3 = asyncio.run(
            resolve_page_three_tier(
                page_num=3,
                native_text="",
                render_image_fn=lambda _p, _d: b"img",
                ocr_provider=LowConfOcr(),
                vlm_provider=vlm,
                doc_id="doc_3t",
            )
        )
        self.assertEqual(r3.tier_used, "ocr_vlm_hybrid")
        self.assertEqual(r3.source_modality, "diagram_caption")
        self.assertIn("DB9 S1 J2", r3.text)


if __name__ == "__main__":
    unittest.main()
