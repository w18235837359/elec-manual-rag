"""V2.0 Step 5 tests: printed page label extraction, diagram detection, dual-immune cross-page denoiser."""

from __future__ import annotations

import sys
import types
import unittest

from app.ingestion.normalizer import (
    HeaderFooterCleaner,
    PageInspectionMeta,
    PositionedLine,
    cluster_1d_coordinates,
    extract_page_labels_and_diagrams,
    inspect_pdf_and_clean_blocks,
)
from app.ingestion.parsers.base import ParsedBlock


class TestV2Normalizer(unittest.TestCase):
    def test_1d_coordinate_clustering_merges_14_9_and_15_1_without_boundary_split(self) -> None:
        # Hard bucketing round(top/10)*10 would split 14.9 (10) and 15.1 (20); 1D clustering keeps them together!
        clusters = cluster_1d_coordinates([14.9, 15.1, 16.0, 780.0, 782.5], tolerance_pt=5.0)
        self.assertEqual(clusters[0], clusters[1])
        self.assertEqual(clusters[1], clusters[2])
        self.assertNotEqual(clusters[0], clusters[3])
        self.assertEqual(clusters[3], clusters[4])

    def test_step_a_extracts_page_labels_and_diagrams_before_denoising(self) -> None:
        pages = []
        for p in range(1, 13):
            pages.append(
                PageInspectionMeta(
                    page_num=p,
                    page_height=842.0,
                    vector_edge_count=2000 if p in (4, 9) else 50,
                    large_bitmap_count=1 if p == 7 else 0,
                    lines=[
                        PositionedLine(p, "汇川 CP320 用户手册" if p % 2 == 1 else "第 3 章 安装与接线", 20.0, 32.0, 842.0),
                        # Continued table header inside top 12% MUST BE IMMUNE
                        PositionedLine(p, "| 端子 | 名称 | 说明 |", 50.0, 62.0, 842.0, in_table_bbox=True),
                        # Repeated body text in middle of page MUST NOT BE REMOVED
                        PositionedLine(p, "单位：mm", 400.0, 412.0, 842.0),
                        # Safety warning repeated in footer MUST BE IMMUNE (reuses V1 safety_extractor!)
                        PositionedLine(p, "注意：断电后请等待 10 分钟再操作！", 785.0, 798.0, 842.0),
                        # Printed page number in bottom 12%
                        PositionedLine(p, f"- {p + 4} -", 810.0, 822.0, 842.0),
                    ],
                )
            )

        # Step A first
        label_map, diagram_pages = extract_page_labels_and_diagrams(pages)
        self.assertEqual(label_map["1"], "P.5")
        self.assertEqual(label_map["12"], "P.16")
        self.assertEqual(diagram_pages, [4, 7, 9])

        # Step B next
        cleaner = HeaderFooterCleaner()
        removed = cleaner.detect_noise_line_indices(pages)

        # Odd/even headers (idx 0) and footer page numbers (idx 4) removed
        for p in range(1, 13):
            self.assertIn((p, 0), removed)
            self.assertIn((p, 4), removed)
            # Table bbox header (idx 1), body text (idx 2), and safety warning (idx 3) MUST survive!
            self.assertNotIn((p, 1), removed)
            self.assertNotIn((p, 2), removed)
            self.assertNotIn((p, 3), removed)

    def test_short_document_under_10_pages_skips_auto_denoising(self) -> None:
        pages = [
            PageInspectionMeta(
                page_num=p,
                page_height=842.0,
                lines=[PositionedLine(p, "重复页眉", 20.0, 30.0, 842.0)],
            )
            for p in range(1, 8)
        ]
        cleaner = HeaderFooterCleaner()
        self.assertEqual(cleaner.detect_noise_line_indices(pages), set())

    def test_inspect_pdf_and_clean_blocks_strips_parsed_block_content_and_guards_cad_pages(self) -> None:
        find_tables_calls = []

        class _FakePage:
            def __init__(self, pno: int, heavy_cad: bool = False) -> None:
                self.pno = pno
                self.height = 842.0
                self.curves = [{}] * (1600 if heavy_cad else 2)
                self.lines = []
                self.edges = []
                self.images = []

            def find_tables(self):
                find_tables_calls.append(self.pno)
                return []

            def extract_text_lines(self):
                return [
                    {"text": "CP320 用户手册", "top": 20.0, "bottom": 32.0},
                    {"text": f"正文内容第 {self.pno} 页", "top": 300.0, "bottom": 315.0},
                    {"text": "注意：断电后等待 10 分钟！", "top": 790.0, "bottom": 802.0},
                    {"text": f"- {self.pno} -", "top": 812.0, "bottom": 824.0},
                ]

        class _FakePdf:
            def __init__(self) -> None:
                self.pages = [_FakePage(p, heavy_cad=(p == 5)) for p in range(1, 13)]

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        fake_pdfplumber = types.ModuleType("pdfplumber")
        fake_pdfplumber.open = lambda _path: _FakePdf()  # type: ignore[attr-defined]
        old_mod = sys.modules.get("pdfplumber")
        sys.modules["pdfplumber"] = fake_pdfplumber
        try:
            blocks = [
                ParsedBlock(
                    block_type="text",
                    content=f"CP320 用户手册\n正文内容第 {p} 页\n注意：断电后等待 10 分钟！\n- {p} -",
                    page_num=p,
                )
                for p in range(1, 13)
            ]
            cleaned, label_map, diagram_pages = inspect_pdf_and_clean_blocks("dummy.pdf", blocks)
        finally:
            if old_mod is None:
                sys.modules.pop("pdfplumber", None)
            else:
                sys.modules["pdfplumber"] = old_mod

        # BUG-02: page 5 (1600 vector edges > 1500) must skip find_tables()
        self.assertNotIn(5, find_tables_calls)
        self.assertEqual(diagram_pages, [5])
        self.assertEqual(label_map["1"], "P.1")

        # BUG-01: repeated header & footer page numbers stripped from ParsedBlock.content, warning preserved
        self.assertEqual(len(cleaned), 12)
        for blk in cleaned:
            self.assertNotIn("CP320 用户手册", blk.content)
            self.assertIn("正文内容第", blk.content)
            self.assertIn("注意：断电后等待 10 分钟！", blk.content)


if __name__ == "__main__":
    unittest.main()
