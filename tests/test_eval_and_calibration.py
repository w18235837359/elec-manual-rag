"""Tests for PRD v1.2 evaluation metrics, Reranker threshold calibration, and Round-Robin budgeting."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from app.retrieval.hybrid_retriever import select_parents_round_robin
from eval.calibrate_threshold import calibrate_threshold
from eval.metrics import (
    CaseEvalResult,
    aggregate_metrics,
    compute_page_recall_and_mrr,
    evaluate_verifier_suite,
)


class TestEvalAndCalibration(unittest.TestCase):
    def test_sample_dataset_verifier_adversarial_suite_meets_prd_gates(self) -> None:
        ds_path = Path(__file__).resolve().parents[1] / "eval" / "dataset.sample.json"
        dataset = json.loads(ds_path.read_text(encoding="utf-8"))
        tpr, fpr = evaluate_verifier_suite(dataset["verifier_adversarial_cases"])
        self.assertGreaterEqual(tpr, 0.95)
        self.assertLessEqual(fpr, 0.05)

    def test_page_recall_mrr_and_acceptance_gates(self) -> None:
        parents = [
            {"doc_family_id": "fam_a", "page_start": 3, "page_end": 4},
            {"doc_family_id": "fam_a", "page_start": 12, "page_end": 13},
        ]
        hit, mrr = compute_page_recall_and_mrr(parents, [{"doc_family_id": "fam_a", "page_num": 12}], k=5)
        self.assertTrue(hit)
        self.assertAlmostEqual(mrr, 0.5)

        # High false refusal rate must fail acceptance gate even if refusal accuracy is 100%!
        results = [
            CaseEvalResult("1", "exact", False, True, True, True, 1.0, True, True, True, 1.0),  # false refusal!
            CaseEvalResult("2", "refuse", True, True, None, None, None, None, None, None, None),
        ]
        summary = aggregate_metrics(results, verifier_tpr=1.0, verifier_fpr=0.0)
        self.assertFalse(summary.passed_acceptance)
        self.assertTrue(any("false_refusal_rate" in g for g in summary.failed_gates))

    def test_threshold_calibrator_selects_clean_operating_point(self) -> None:
        # Positive (answerable) scores in [0.65..0.92], negative (should_refuse) in [0.05..0.28]
        samples = [(s, False) for s in [0.65, 0.72, 0.81, 0.88, 0.92]] + [
            (s, True) for s in [0.05, 0.12, 0.19, 0.24, 0.28]
        ]
        best = calibrate_threshold(samples)
        self.assertGreaterEqual(best.threshold, 0.30)
        self.assertLessEqual(best.threshold, 0.64)
        self.assertEqual(best.refusal_accuracy, 1.0)
        self.assertEqual(best.false_refusal_rate, 0.0)

    def test_round_robin_multi_model_allocation_covers_all_models(self) -> None:
        # Without round-robin, top-2 parents would both belong to MD500, starving MD500E!
        ranked = [
            {"parent_id": "p1", "applicable_models": ["MD500"], "token_count": 400, "content": "MD500 chunk 1"},
            {"parent_id": "p2", "applicable_models": ["MD500"], "token_count": 400, "content": "MD500 chunk 2"},
            {"parent_id": "p3", "applicable_models": ["MD500E"], "token_count": 400, "content": "MD500E chunk 1"},
        ]
        selected = select_parents_round_robin(
            ranked, max_parents=2, max_context_tokens=1800, grouped_models=["MD500", "MD500E"]
        )
        models_covered = {m for p in selected for m in p["applicable_models"]}
        self.assertEqual(models_covered, {"MD500", "MD500E"})


if __name__ == "__main__":
    unittest.main()
