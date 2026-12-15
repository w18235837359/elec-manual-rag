"""Reranker threshold calibration script.

Cross-Encoder scores are uncalibrated across models. This script sweeps candidate sigmoid
thresholds [0.10..0.90] on positive (answerable) + negative (should_refuse) validation scores
to find the optimal MIN_RERANK_SCORE balancing Refusal Accuracy >= 95% and False Refusal Rate <= 5%.
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Sequence, Tuple


@dataclass
class CalibrationPoint:
    threshold: float
    refusal_accuracy: float
    false_refusal_rate: float
    balanced_score: float


def calibrate_threshold(
    scored_samples: Sequence[Tuple[float, bool]],
) -> CalibrationPoint:
    """Find optimal threshold from pairs of (top1_sigmoid_score, should_refuse)."""
    pos = [s for s, should_ref in scored_samples if not should_ref]
    neg = [s for s, should_ref in scored_samples if should_ref]

    best: CalibrationPoint | None = None
    for step in range(10, 91, 2):
        th = step / 100.0
        ref_acc = (sum(1 for s in neg if s < th) / len(neg)) if neg else 1.0
        frr = (sum(1 for s in pos if s < th) / len(pos)) if pos else 0.0
        # Reward meeting both PRD hard thresholds (>= 0.95 refusal, <= 0.05 FRR)
        bonus = 1.0 if (ref_acc >= 0.95 and frr <= 0.05) else 0.0
        bal = bonus + ref_acc - frr
        pt = CalibrationPoint(
            threshold=round(th, 2),
            refusal_accuracy=round(ref_acc, 4),
            false_refusal_rate=round(frr, 4),
            balanced_score=round(bal, 4),
        )
        if best is None or pt.balanced_score > best.balanced_score:
            best = pt
    assert best is not None
    return best


def main() -> None:
    parser = argparse.ArgumentParser(description="Calibrate MIN_RERANK_SCORE on scored validation results")
    parser.add_argument("--scores-json", required=True, help="JSON list of {top1_score, should_refuse}")
    args = parser.parse_args()

    data: List[Dict] = json.loads(Path(args.scores_json).read_text(encoding="utf-8"))
    pairs = [(float(d["top1_score"]), bool(d["should_refuse"])) for d in data]
    best = calibrate_threshold(pairs)
    print(json.dumps(best.__dict__, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
