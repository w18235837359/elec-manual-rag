"""V2.0 Paired Bootstrap non-inferiority gate (one-sided 95% CI, higher-is-better & lower-is-better)."""

from __future__ import annotations

import math
import random
from dataclasses import dataclass
from typing import Sequence


@dataclass(frozen=True)
class NonInferiorityResult:
    n: int
    v1_mean: float
    v2_mean: float
    mean_diff: float  # v2 - v1
    discordant_rate: float
    ci_bound: float  # lower 95% bound if higher_is_better else upper 95% bound
    margin: float
    higher_is_better: bool
    passed: bool
    recommended_n_power80: int


def paired_bootstrap_non_inferiority(
    v1_scores: Sequence[float],
    v2_scores: Sequence[float],
    *,
    higher_is_better: bool = True,
    margin: float = 0.03,
    n_resamples: int = 10_000,
    seed: int = 42,
    assumed_true_delta: float = -0.01,
) -> NonInferiorityResult:
    """One-sided 95% paired bootstrap non-inferiority check per PRD_v2.md (rev 2.6) §6.

    - Higher-is-better (Recall@5, Faithfulness): PASS iff 5th percentile of (v2 - v1) >= -margin.
    - Lower-is-better (FRR, FPR):               PASS iff 95th percentile of (v2 - v1) <= +margin.
    """
    if len(v1_scores) != len(v2_scores) or not v1_scores:
        raise ValueError("v1_scores and v2_scores must be non-empty sequences of equal length.")

    n = len(v1_scores)
    diffs = [float(b) - float(a) for a, b in zip(v1_scores, v2_scores)]
    v1_mean = sum(float(x) for x in v1_scores) / n
    v2_mean = sum(float(x) for x in v2_scores) / n
    mean_diff = sum(diffs) / n
    discordant = sum(1 for d in diffs if abs(d) > 1e-9) / n

    rng = random.Random(seed)
    boot_means = []
    for _ in range(n_resamples):
        total = 0.0
        for _ in range(n):
            total += diffs[rng.randrange(n)]
        boot_means.append(total / n)
    boot_means.sort()

    if higher_is_better:
        idx = max(0, int(0.05 * n_resamples))
        ci_bound = boot_means[idx]
        passed = ci_bound >= -abs(margin)
    else:
        idx = min(n_resamples - 1, int(0.95 * n_resamples))
        ci_bound = boot_means[idx]
        passed = ci_bound <= abs(margin)

    # Approximate sample size needed for 80% power at one-sided alpha=0.05 given observed variance
    var_d = sum((d - mean_diff) ** 2 for d in diffs) / max(1, n - 1)
    effective_gap = max(0.005, abs(margin) - abs(assumed_true_delta))
    z_sum = 1.645 + 0.842  # alpha=0.05 one-sided + beta=0.20 (80% power)
    rec_n = max(50, int(math.ceil((z_sum ** 2) * max(var_d, 0.01) / (effective_gap ** 2))))

    return NonInferiorityResult(
        n=n,
        v1_mean=round(v1_mean, 4),
        v2_mean=round(v2_mean, 4),
        mean_diff=round(mean_diff, 4),
        discordant_rate=round(discordant, 4),
        ci_bound=round(ci_bound, 4),
        margin=round(abs(margin), 4),
        higher_is_better=higher_is_better,
        passed=passed,
        recommended_n_power80=rec_n,
    )
