"""Tests for boundary-safe longest-match ModelMatcher and versioned ElectricalTokenizer."""

from __future__ import annotations

import unittest

from app.ingestion.model_matcher import ModelEntry, ModelMatcher
from app.ingestion.tokenizer import ElectricalTokenizer, token_to_sparse_index


class TestElectricalTokenizerAndMatcher(unittest.TestCase):
    def setUp(self) -> None:
        self.matcher = ModelMatcher(
            [
                ModelEntry(brand="汇川", canonical_model="MD500", aliases=("MD500-PLUS",)),
                ModelEntry(brand="汇川", canonical_model="MD500E", aliases=("MD500E系列",)),
                ModelEntry(brand="ABB", canonical_model="ACS510", aliases=("ACS510-01", "ACS510-04")),
                ModelEntry(brand="西门子", canonical_model="S7-1200", aliases=("CPU 1214C",)),
            ]
        )
        self.tokenizer = ElectricalTokenizer()

    def test_longest_match_prevents_md500_matching_md500e(self) -> None:
        # Classic PRD pain point #2: querying MD500E must NEVER extract MD500!
        self.assertEqual(self.matcher.extract_models("MD500E 报 E.OC1 怎么查？"), ["MD500E"])
        self.assertEqual(self.matcher.extract_models("MD500 和 MD500E 额定电流区别"), ["MD500E", "MD500"])
        self.assertEqual(self.matcher.extract_models("MD500-PLUS 怎么恢复出厂"), ["MD500"])
        self.assertEqual(self.matcher.extract_models("请检查 ACS510-01 的 X1-3 端子"), ["ACS510"])
        self.assertEqual(self.matcher.extract_models("CPU 1214C 供电电压"), ["S7-1200"])

    def test_electrical_tokenizer_preserves_codes_and_normalized_variants(self) -> None:
        toks = self.tokenizer.tokenize("MD500E 变频器报 E.OC1 故障，检查 X1-3 端子 4-20mA 与 IP65 防护")
        self.assertIn("e.oc1", toks)
        self.assertIn("eoc1", toks)  # variant allows engineer typing EOC1 to match E.OC1!
        self.assertIn("x1-3", toks)
        self.assertIn("x13", toks)
        self.assertIn("md500e", toks)
        self.assertIn("4-20ma", toks)
        self.assertIn("ip65", toks)
        self.assertTrue(self.tokenizer.has_electrical_code("报 E.OC1"))

    def test_sparse_vector_encoding_is_deterministic(self) -> None:
        idx1, val1 = self.tokenizer.encode_sparse("ACS510 F0012 380V 过流")
        idx2, val2 = self.tokenizer.encode_sparse("ACS510 F0012 380V 过流")
        self.assertEqual(idx1, idx2)
        self.assertEqual(val1, val2)
        self.assertTrue(all(0 <= i < 2_147_483_647 for i in idx1))
        self.assertEqual(idx1, sorted(idx1))
        self.assertEqual(token_to_sparse_index("e.oc1"), token_to_sparse_index("e.oc1"))

    def test_unregistered_model_extraction_ignores_terminals_params_and_faults(self) -> None:
        # Unregistered equipment models must be detected so missing-manual guard prevents blind recall
        self.assertEqual(
            self.matcher.extract_unregistered_model_candidates("XZ-9999 特高压变频器的液晶背光驱动电压是多少伏？"),
            ["XZ-9999"],
        )
        self.assertEqual(
            self.matcher.extract_unregistered_model_candidates("西门子 S7-1500 和 ABB ACS880 怎么通讯？"),
            ["S7-1500", "ACS880"],
        )
        # Terminals, parameters, fault codes, standards, and already-registered models must NOT trigger false flags
        self.assertEqual(
            self.matcher.extract_unregistered_model_candidates(
                "MD500E 报 E.OC1 / Err02 / F0001，检查 X1-3、DI1-OP、DO1-CME、参数 F0-02、AC-05、RS485、IP20、DC24V"
            ),
            [],
        )


if __name__ == "__main__":
    unittest.main()
