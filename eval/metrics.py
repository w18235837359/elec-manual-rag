"""PRD v1.2 quantitative evaluation metrics & automated acceptance threshold checker."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from app.generation.verifier import DeterministicVerifier


@dataclass
class CaseEvalResult:
    case_id: str
    category: str
    should_refuse: bool
    refused: bool
    recall_at_5_hit: Optional[bool]
    context_recall_at_3_hit: Optional[bool]
    mrr_at_5: Optional[float]
    model_match_ok: Optional[bool]
    safety_warning_ok: Optional[bool]
    citation_valid_ok: Optional[bool]
    faithfulness_score: Optional[float]


@dataclass
class EvalSummary:
    recall_at_5: float
    context_recall_at_3: float
    mrr_at_5: float
    model_accuracy: float
    safety_warning_retention: float
    citation_accuracy: float
    refusal_accuracy: float
    false_refusal_rate: float
    verifier_tpr: float
    verifier_fpr: float
    faithfulness: Optional[float]
    passed_acceptance: bool
    failed_gates: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def compute_page_recall_and_mrr(
    retrieved_parents: Sequence[Dict[str, Any]],
    expected_pages: Sequence[Dict[str, Any]],
    k: int = 5,
) -> Tuple[bool, float]:
    """Compute page-level Recall@K and MRR@K on `(doc_family_id, page_num)` granularity."""
    if not expected_pages:
        return True, 1.0

    gold_set: Set[Tuple[str, int]] = {
        (str(ep["doc_family_id"]), int(ep["page_num"])) for ep in expected_pages
    }
    for rank, parent in enumerate(retrieved_parents[:k], start=1):
        fid = str(parent.get("doc_family_id", ""))
        p_start = int(parent.get("page_start", 1))
        p_end = int(parent.get("page_end", p_start))
        for page in range(p_start, p_end + 1):
            if (fid, page) in gold_set:
                return True, 1.0 / rank
    return False, 0.0


def evaluate_verifier_suite(
    adversarial_cases: Sequence[Dict[str, Any]],
) -> Tuple[float, float]:
    """Evaluate Verifier tampering detection rate (TPR) and false positive rate (FPR)."""
    verifier = DeterministicVerifier()
    tampered_total = 0
    tampered_caught = 0
    clean_total = 0
    clean_false_alarm = 0

    for item in adversarial_cases:
        rep = verifier.verify(
            answer=item["answer"],
            context_texts=[item["context"]],
            num_citations=int(item["num_citations"]),
        )
        if item["expect_pass"]:
            clean_total += 1
            if not rep.passed:
                clean_false_alarm += 1
        else:
            tampered_total += 1
            if not rep.passed:
                tampered_caught += 1

    tpr = tampered_caught / tampered_total if tampered_total else 1.0
    fpr = clean_false_alarm / clean_total if clean_total else 0.0
    return round(tpr, 4), round(fpr, 4)


def aggregate_metrics(
    results: Sequence[CaseEvalResult],
    verifier_tpr: float,
    verifier_fpr: float,
) -> EvalSummary:
    def _avg_bool(vals: List[bool]) -> float:
        return round(sum(1 for v in vals if v) / len(vals), 4) if vals else 1.0

    r5_vals = [r.recall_at_5_hit for r in results if r.recall_at_5_hit is not None]
    r3_vals = [r.context_recall_at_3_hit for r in results if r.context_recall_at_3_hit is not None]
    mrr_vals = [r.mrr_at_5 for r in results if r.mrr_at_5 is not None]
    model_vals = [r.model_match_ok for r in results if r.model_match_ok is not None]
    safe_vals = [r.safety_warning_ok for r in results if r.safety_warning_ok is not None]
    cite_vals = [r.citation_valid_ok for r in results if r.citation_valid_ok is not None]
    faith_vals = [r.faithfulness_score for r in results if r.faithfulness_score is not None]

    # Paired Refusal Accuracy & False Refusal Rate
    refusal_cases = [r for r in results if r.should_refuse]
    answerable_cases = [r for r in results if not r.should_refuse]

    refusal_acc = _avg_bool([r.refused for r in refusal_cases])
    false_refusal_rate = (
        round(sum(1 for r in answerable_cases if r.refused) / len(answerable_cases), 4)
        if answerable_cases
        else 0.0
    )

    recall_5 = _avg_bool(r5_vals)
    recall_3 = _avg_bool(r3_vals)
    mrr_5 = round(sum(mrr_vals) / len(mrr_vals), 4) if mrr_vals else 1.0
    model_acc = _avg_bool(model_vals)
    safety_ret = _avg_bool(safe_vals)
    cite_acc = _avg_bool(cite_vals)
    faithfulness = round(sum(faith_vals) / len(faith_vals), 4) if faith_vals else None

    # PRD v1.2 Hard Acceptance Threshold Checks
    failed_gates: List[str] = []
    if safety_ret < 1.0:
        failed_gates.append(f"safety_warning_retention={safety_ret:.2%} < 100%")
    if recall_5 < 0.90:
        failed_gates.append(f"recall_at_5={recall_5:.2%} < 90%")
    if recall_3 < 0.88:
        failed_gates.append(f"context_recall_at_3={recall_3:.2%} < 88%")
    if mrr_5 < 0.80:
        failed_gates.append(f"mrr_at_5={mrr_5:.3f} < 0.80")
    if model_acc < 0.98:
        failed_gates.append(f"model_accuracy={model_acc:.2%} < 98%")
    if cite_acc < 0.95:
        failed_gates.append(f"citation_accuracy={cite_acc:.2%} < 95%")
    if verifier_tpr < 0.95:
        failed_gates.append(f"verifier_tpr={verifier_tpr:.2%} < 95%")
    if verifier_fpr > 0.05:
        failed_gates.append(f"verifier_fpr={verifier_fpr:.2%} > 5%")
    if refusal_acc < 0.95:
        failed_gates.append(f"refusal_accuracy={refusal_acc:.2%} < 95%")
    if false_refusal_rate > 0.05:
        failed_gates.append(f"false_refusal_rate={false_refusal_rate:.2%} > 5%")
    if faithfulness is not None and faithfulness < 0.95:
        failed_gates.append(f"faithfulness={faithfulness:.2%} < 95%")

    return EvalSummary(
        recall_at_5=recall_5,
        context_recall_at_3=recall_3,
        mrr_at_5=mrr_5,
        model_accuracy=model_acc,
        safety_warning_retention=safety_ret,
        citation_accuracy=cite_acc,
        refusal_accuracy=refusal_acc,
        false_refusal_rate=false_refusal_rate,
        verifier_tpr=verifier_tpr,
        verifier_fpr=verifier_fpr,
        faithfulness=faithfulness,
        passed_acceptance=len(failed_gates) == 0,
        failed_gates=failed_gates,
    )
