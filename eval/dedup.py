"""V2.0 Data Flywheel utilities: Best-Effort PII redaction and bidirectional regression<->holdout deduplication."""

from __future__ import annotations

import math
import re
from typing import Optional, Sequence, Set, Tuple

_PHONE_RE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PUNCT_WS_RE = re.compile(r"[\s，。、：:！!？?；;【】\[\]()（）\-_/\\.,'\"`]+")


def best_effort_redact_feedback(text: str) -> str:
    """Best-Effort pre-redaction for phones/emails (does NOT replace sensitivity encryption!)."""
    if not text:
        return ""
    s = _PHONE_RE.sub("[PHONE]", text)
    s = _EMAIL_RE.sub("[EMAIL]", s)
    return s.strip()


def char_trigrams(text: str) -> Set[str]:
    norm = _PUNCT_WS_RE.sub("", (text or "").lower())
    if len(norm) < 3:
        return {norm} if norm else set()
    return {norm[i : i + 3] for i in range(len(norm) - 2)}


def trigram_jaccard(a: str, b: str) -> float:
    sa, sb = char_trigrams(a), char_trigrams(b)
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / max(1, len(sa | sb))


def cosine_similarity(v1: Sequence[float], v2: Sequence[float]) -> float:
    if not v1 or not v2 or len(v1) != len(v2):
        return 0.0
    dot = sum(float(x) * float(y) for x, y in zip(v1, v2))
    n1 = math.sqrt(sum(float(x) * float(x) for x in v1))
    n2 = math.sqrt(sum(float(y) * float(y) for y in v2))
    if n1 == 0.0 or n2 == 0.0:
        return 0.0
    return dot / (n1 * n2)


def find_near_duplicate(
    candidate_text: str,
    existing_texts: Sequence[str],
    *,
    candidate_embedding: Optional[Sequence[float]] = None,
    existing_embeddings: Optional[Sequence[Optional[Sequence[float]]]] = None,
    jaccard_threshold: float = 0.70,
    cosine_threshold: float = 0.85,
) -> Optional[Tuple[int, str, float]]:
    """Bidirectional near-duplicate detector returning (matched_index, reason, score) or None."""
    for idx, ref_text in enumerate(existing_texts):
        j_score = trigram_jaccard(candidate_text, ref_text)
        if j_score >= jaccard_threshold:
            return (idx, "trigram_jaccard", round(j_score, 4))
        if (
            candidate_embedding is not None
            and existing_embeddings is not None
            and idx < len(existing_embeddings)
            and existing_embeddings[idx] is not None
        ):
            c_score = cosine_similarity(candidate_embedding, existing_embeddings[idx] or ())
            if c_score >= cosine_threshold:
                return (idx, "embedding_cosine", round(c_score, 4))
    return None
