"""V2.0 Step 5 tests: printed page label extraction, diagram detection, dual-immune cross-page denoiser."""

from __future__ import annotations

import unittest

from app.ingestion.normalizer import (
    HeaderFooterCleaner,
    PageInspectionMeta,
    PositionedLine,
    cluster_1d_coordinates,
    extract_page_labels_and_diagrams,
)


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


if __name__ == "__main__":
    unittest.main()
