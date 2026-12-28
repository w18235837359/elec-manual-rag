"""工业级、支持版本管理的电气领域分词器，可为 Qdrant 生成确定性的稀疏 BM25 向量。"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from typing import Dict, List, Optional, Set, Tuple

from app.core.config import TOKENIZER_VERSION

try:
    import jieba

    HAS_JIEBA = True
except ImportError:  # pragma: no cover
    HAS_JIEBA = False

# Sparse hash space fits comfortably inside signed 32-bit int required by Qdrant SparseVector indices
SPARSE_HASH_SPACE = 2_147_483_647

# Patterns capturing electrical fault codes, model numbers, terminals, and rated specs BEFORE CJK splitting.
_ELECTRICAL_ENTITY_RE = re.compile(
    r"""
    (?<![A-Za-z0-9_])
    (?:
        # Fault codes: E.OC1, E-04, Err04, F0012, A2001, OCF, SCF1, 16#8092
        (?:E\.[A-Za-z0-9]{1,8}|Err\d{1,4}|[EFA]\d{2,5}|16\#[0-9A-Fa-f]{2,8}|[A-Z]{2,4}\d{1,3})
        |
        # Ranges & rated units: 380-480V, 4-20mA, 0.5kW, 50/60Hz, IP65, 15N·m
        (?:\d+(?:\.\d+)?(?:[~～\-/]\d+(?:\.\d+)?)?\s*(?:kV|mV|V|kW|mW|W|mA|A|kHz|Hz|kΩ|Ω|N·m|Nm|VAC|VDC))
        |
        (?:IP\d{2}[A-Z]?)
        |
        # Terminals & models: X1-3, S7-1200, ACS510-01, MD500E, DI1, AI2, RS485, 3AC
        (?:[A-Za-z]{1,6}\d{1,5}(?:[-./_][A-Za-z0-9]{1,6})*)
    )
    (?![A-Za-z0-9_])
    """,
    re.VERBOSE | re.IGNORECASE,
)

_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]+")
_ASCII_WORD_RE = re.compile(r"[A-Za-z0-9]{2,}")

_STOPWORDS: Set[str] = {
    "的", "了", "和", "是", "在", "对", "与", "及", "或", "请", "将", "可", "为",
    "the", "and", "for", "with", "from", "that", "this", "are", "was",
}


def token_to_sparse_index(token: str) -> int:
    """Deterministic 31-bit hash mapping a token string to a Qdrant sparse vector dimension."""
    digest = hashlib.blake2b(token.encode("utf-8"), digest_size=4).digest()
    # 高位在前 低位在后 无符号 取模的整数编号
    return int.from_bytes(digest, byteorder="big", signed=False) % SPARSE_HASH_SPACE 


class ElectricalTokenizer:
    """Protects industrial electrical identifiers and produces Qdrant-ready sparse TF vectors."""

    version: str = TOKENIZER_VERSION

    def __init__(self) -> None:
        self._seen_hash_to_token: Dict[int, str] = {}
        self.collision_count: int = 0

    @staticmethod
    def _normalize_code_variant(code: str) -> Optional[str]:
        """Strip punctuation from codes so 'EOC1' matches 'E.OC1' and 'x13' matches 'X1-3'."""
        stripped = re.sub(r"[\s.\-_/]", "", code.lower())
        if stripped and stripped != code.lower() and len(stripped) >= 2:
            return stripped
        return None

    def tokenize(self, text: str) -> List[str]:
        if not text:
            return []
        # Fullwidth ASCII -> Halfwidth ASCII for consistent code/unit extraction
        normalized = self._fullwidth_to_halfwidth(text)
        tokens: List[str] = []

        # 1. Extract & lock industrial electrical identifiers first
        for match in _ELECTRICAL_ENTITY_RE.finditer(normalized):
            raw = match.group(0).strip()
            low = re.sub(r"\s+", "", raw.lower())
            if len(low) >= 2:
                tokens.append(low)
                # Double-weight exact electrical codes in TF so BM25 prioritizes exact matches
                tokens.append(low)
                variant = self._normalize_code_variant(low)
                if variant:
                    tokens.append(variant)

        # 2. Extract CJK terms
        for run in _CJK_RUN_RE.findall(normalized):
            if HAS_JIEBA:
                for seg in jieba.cut_for_search(run):
                    seg = seg.strip()
                    if seg and seg not in _STOPWORDS:
                        tokens.append(seg)
            else:
                # Zero-dependency deterministic fallback: CJK bigrams + unigrams for short runs
                if len(run) <= 2:
                    if run not in _STOPWORDS:
                        tokens.append(run)
                else:
                    for i in range(len(run) - 1):
                        bg = run[i : i + 2]
                        if bg not in _STOPWORDS:
                            tokens.append(bg)
                    for ch in run:
                        if ch not in _STOPWORDS:
                            tokens.append(ch)

        # 3. Remaining ASCII technical words (e.g., modbus, profinet, inverter)
        for word in _ASCII_WORD_RE.findall(normalized):
            w = word.lower()
            if w not in _STOPWORDS:
                tokens.append(w)

        return tokens

    def encode_sparse(self, text: str) -> Tuple[List[int], List[float]]:
        """Encode text into Qdrant SparseVector (indices, values) with sublinear TF weighting.

        Qdrant server applies corpus-wide Modifier.IDF automatically at query time.
        """
        tokens = self.tokenize(text)
        if not tokens:
            return [], []

        tf_counts = Counter(tokens)
        index_weights: Dict[int, float] = {}# 编号权重
        for tok, count in tf_counts.items(): 
            idx = token_to_sparse_index(tok) # 整数编号
            prev_tok = self._seen_hash_to_token.get(idx) # 查看是否有哈希冲突
            if prev_tok is None:
                self._seen_hash_to_token[idx] = tok # 记录第一次出现的编号
            elif prev_tok != tok:
                self.collision_count += 1
            weight = 1.0 + math.log(count) #对数计算词频
            index_weights[idx] = index_weights.get(idx, 0.0) + weight # 编号权重

        sorted_items = sorted(index_weights.items())
        return [k for k, _ in sorted_items], [round(v, 4) for _, v in sorted_items]

    def has_electrical_code(self, text: str) -> bool:
        return _ELECTRICAL_ENTITY_RE.search(self._fullwidth_to_halfwidth(text)) is not None

    @staticmethod
    def _fullwidth_to_halfwidth(text: str) -> str:
        out: List[str] = []
        for ch in text:
            code = ord(ch)
            if code == 0x3000:
                out.append(" ")
            elif 0xFF01 <= code <= 0xFF5E:
                out.append(chr(code - 0xFEE0))
            else:
                out.append(ch)
        return "".join(out)
