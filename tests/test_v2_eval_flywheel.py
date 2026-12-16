"""V2.0 Step 6 tests: bidirectional dedup, Best-Effort PII redaction, and Paired Bootstrap non-inferiority."""

from __future__ import annotations

import unittest

from eval.dedup import best_effort_redact_feedback, find_near_duplicate
from eval.paired_non_inferiority import paired_bootstrap_non_inferiority


class TestV2EvalFlywheel(unittest.TestCase):
    def test_best_effort_redacts_phone_and_email(self) -> None:
        raw = "联系张工 13812345678 或 zhang@factory.cn 确认 MD-SI-DP1 终端电阻"
        cleaned = best_effort_redact_feedback(raw)
        self.assertNotIn("13812345678", cleaned)
        self.assertNotIn("zhang@factory.cn", cleaned)
        self.assertIn("[PHONE]", cleaned)
        self.assertIn("[EMAIL]", cleaned)
        self.assertIn("MD-SI-DP1", cleaned)

    def test_bidirectional_dedup_catches_near_duplicate_and_allows_distinct(self) -> None:
        holdout = [
            "MD-SI-DP1 扩展卡的终端电阻拨码开关怎么设置？",
            "CP320 变频器报 E.OC1 过流故障怎么排查？",
        ]
        # Near-duplicate regression candidate -> blocked!
        hit = find_near_duplicate("MD-SI-DP1 扩展卡终端电阻拨码开关怎么设置", holdout)
        self.assertIsNotNone(hit)
        assert hit is not None
        self.assertEqual(hit[0], 0)
        self.assertEqual(hit[1], "trigram_jaccard")

        # Distinct question -> allowed
        self.assertIsNone(find_near_duplicate("ES510-PG 编码器卡的最高输入频率是多少？", holdout))

    def test_paired_bootstrap_handles_higher_is_better_and_lower_is_better(self) -> None:
        # 400-question holdout with identical/slightly improved Recall@5 (higher is better)
        v1_recall = [1.0] * 360 + [0.0] * 40
        v2_recall = [1.0] * 364 + [0.0] * 36
        res_pass = paired_bootstrap_non_inferiority(v1_recall, v2_recall, higher_is_better=True, margin=0.03)
        self.assertTrue(res_pass.passed)
        self.assertGreaterEqual(res_pass.ci_bound, -0.03)

        # Severe Recall regression (-6 pp) -> MUST FAIL
        v2_bad = [1.0] * 336 + [0.0] * 64
        res_fail = paired_bootstrap_non_inferiority(v1_recall, v2_bad, higher_is_better=True, margin=0.03)
        self.assertFalse(res_fail.passed)
        self.assertLess(res_fail.ci_bound, -0.03)

        # Lower-is-better metric (FRR false refusal rate): +5 pp worse -> upper bound > +0.03 -> MUST FAIL!
        v1_frr = [0.0] * 384 + [1.0] * 16
        v2_frr_bad = [0.0] * 364 + [1.0] * 36
        res_frr_fail = paired_bootstrap_non_inferiority(v1_frr, v2_frr_bad, higher_is_better=False, margin=0.03)
        self.assertFalse(res_frr_fail.passed)
        self.assertGreater(res_frr_fail.ci_bound, 0.03)


if __name__ == "__main__":
    unittest.main()
