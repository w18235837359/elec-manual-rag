"""Tests for table-header-preserving chunker, parent/child caps, and dual-source safety warnings."""

from __future__ import annotations

import unittest

from app.ingestion.chunker import (
    ElectricalManualChunker,
    split_markdown_table_with_headers,
    split_sentences_safe,
)
from app.ingestion.model_matcher import ModelEntry, ModelMatcher
from app.ingestion.parsers.base import ParsedBlock
from app.ingestion.safety_extractor import SafetyWarningRecord, build_pinned_safety_warnings, detect_operation_tags


class TestChunkerAndSafety(unittest.TestCase):
    def test_sentence_splitter_protects_fault_codes_and_decimals(self) -> None:
        text = "MD500 报 E.OC1 时请检查 3.5kW 电机绝缘。若阻值低于 5.0MΩ 请停机。"
        sents = split_sentences_safe(text)
        self.assertEqual(len(sents), 2)
        self.assertIn("E.OC1", sents[0])
        self.assertIn("3.5kW", sents[0])

    def test_large_markdown_table_repeats_headers_on_every_split(self) -> None:
        rows = ["| 故障码 | 故障名称 | 处理措施 |", "| --- | --- | --- |"]
        for i in range(1, 35):
            rows.append(f"| E.OC{i} | 加速过流保护类型{i} | 请延长加速时间并检查 U/V/W 输出端短路情况（测试行{i}） |")
        table_md = "\n".join(rows)

        pieces = split_markdown_table_with_headers(table_md, max_tokens=220)
        self.assertGreater(len(pieces), 2)
        for p in pieces:
            lines = p.splitlines()
            self.assertEqual(lines[0], "| 故障码 | 故障名称 | 处理措施 |")
            self.assertEqual(lines[1], "| --- | --- | --- |")

    def test_structural_chunker_respects_caps_and_extracts_global_warnings(self) -> None:
        matcher = ModelMatcher(
            [
                ModelEntry(brand="汇川", canonical_model="MD500"),
                ModelEntry(brand="汇川", canonical_model="MD500E"),
            ]
        )
        blocks = [
            ParsedBlock("heading", "第1章 安全须知", page_num=1, section_path="第1章 安全须知", heading_level=1),
            ParsedBlock(
                "warning",
                "危险：拆盖或进行主回路接线前，必须切断全部电源并等待 5 分钟确认直流母线放电完毕！",
                page_num=1,
                section_path="第1章 安全须知",
                safety_severity="DANGER",
            ),
            ParsedBlock("heading", "第2章 端子接线", page_num=5, section_path="第2章 端子接线", heading_level=1),
            ParsedBlock(
                "text",
                "MD500E 控制端子 X1-3 用于外部故障复位信号输入，支持 24VDC 干接点接入。" * 15,
                page_num=5,
                section_path="第2章 端子接线",
            ),
        ]
        chunker = ElectricalManualChunker(strategy="structural", max_parent_tokens=900, max_child_tokens=450)
        res = chunker.chunk_document("doc1", "md500.pdf", "汇川", ["MD500", "MD500E"], blocks, matcher)

        self.assertGreaterEqual(len(res.global_safety_warnings), 1)
        self.assertEqual(res.global_safety_warnings[0]["severity"], "DANGER")
        self.assertIn("wiring", res.global_safety_warnings[0]["operation_tags"])
        self.assertIn("disassembly", res.global_safety_warnings[0]["operation_tags"])

        for p in res.parents:
            self.assertLessEqual(p["token_count"], 900)
        for c in res.children:
            self.assertLessEqual(c["token_count"], 450)
        # Verify block-level model extraction scoped section 2 specifically to MD500E
        sec2_parents = [p for p in res.parents if "端子接线" in p["section_path"]]
        self.assertEqual(sec2_parents[0]["applicable_models"], ["MD500E"])

    def test_danger_warnings_never_collapsed_and_non_danger_capped_at_3(self) -> None:
        # Simulate wiring query where local section has no warning, but global preface has 4 DANGER + 5 WARNING
        op_tags = detect_operation_tags("MD500 的 X1-3 端子怎么接线？")
        self.assertIn("wiring", op_tags)

        global_recs = [
            SafetyWarningRecord("DANGER", f"危险提示 {i}：严禁带电接线，必须断电等待 5 分钟。", ["wiring"], ["MD500"], "global_preface", page_num=1)
            for i in range(1, 5)
        ] + [
            SafetyWarningRecord("WARNING", f"警告提示 {i}：接线时请佩戴绝缘手套并确认 PE 可靠接地。", ["wiring"], ["MD500"], "global_preface", page_num=2)
            for i in range(1, 6)
        ]

        pinned = build_pinned_safety_warnings(
            section_warnings=[],
            global_warnings=global_recs,
            query_operation_tags=op_tags,
            target_models=["MD500"],
            max_non_danger_expanded=3,
        )
        # All 4 DANGER + 3 WARNING expanded = 7; remaining 2 WARNING collapsed!
        expanded_dangers = [w for w in pinned["expanded"] if w["severity"] == "DANGER"]
        expanded_warnings = [w for w in pinned["expanded"] if w["severity"] == "WARNING"]
        self.assertEqual(len(expanded_dangers), 4)
        self.assertEqual(len(expanded_warnings), 3)
        self.assertEqual(len(pinned["collapsed"]), 2)

    def test_semantic_dynamic_and_fixed_baseline_strategies_and_markdown_parser(self) -> None:
        from app.ingestion.parsers.docling_parser import DoclingParser

        md = """# 第5章 故障诊断
危险：检修前必须断电并等待 5 分钟！

| 故障码 | 含义 | 处理 |
| --- | --- | --- |
| E.OC1 | 加速过流 | 延长加速时间 |
| E.OU1 | 加速过压 | 检查母线电压 |

## 5.2 详细排查
""" + ("加速过流通常由电机短路或加速时间过短引起，请检查主回路绝缘电阻。" * 25) + "\n" + (
            "通信异常时请检查 RS485 终端电阻 120Ω 及波特率配置是否一致。" * 25
        )
        blocks = DoclingParser._markdown_to_blocks(md, default_page=10)
        self.assertTrue(any(b.block_type == "table" for b in blocks))
        self.assertTrue(any(b.block_type == "warning" for b in blocks))

        # Mock deterministic embeddings with an intentional semantic jump between topic 1 and topic 2
        def fake_embed(windows: list[str]) -> list[list[float]]:
            return [[1.0, 0.0] if "过流" in w else [0.0, 1.0] for w in windows]

        sem_chunker = ElectricalManualChunker(
            strategy="semantic_dynamic",
            max_parent_tokens=1100,
            max_child_tokens=450,
            embed_fn=fake_embed,
        )
        sem_res = sem_chunker.chunk_document("doc_sem", "m.pdf", "汇川", ["MD500"], blocks)
        self.assertGreater(len(sem_res.children), 2)
        self.assertTrue(all(c["token_count"] <= 450 for c in sem_res.children))

        base_chunker = ElectricalManualChunker(strategy="fixed_baseline", max_parent_tokens=900, max_child_tokens=450)
        base_res = base_chunker.chunk_document("doc_base", "m.pdf", "汇川", ["MD500"], blocks)
        self.assertGreater(len(base_res.children), 1)
        self.assertEqual(base_res.children[0]["metadata"]["strategy"], "fixed_baseline")


if __name__ == "__main__":
    unittest.main()
