"""Deterministic post-generation verifier for citations and electrical parameters/fault codes.

Features anti-false-positive normalization:
  - Fullwidth -> halfwidth conversion (３８０Ｖ -> 380V)
  - Chinese numeral normalization (五分钟 -> 5分钟, 三十秒 -> 30秒, 零点五千瓦 -> 0.5kW)
  - Physical unit equivalence (0.5kW == 500W, 1.5kV == 1500V, 1000mA == 1A, 5min == 300s)
  - Range equivalence (380~480V == 380-480 V == 380至480V)

Known limitation (documented in PRD): verifies parameter presence in retrieved context, not
semantic parameter-to-label alignment (covered by Faithfulness evaluation + SME review).
"""

from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

# Physical unit -> (canonical_dimension, multiplier_to_base)
_UNIT_BASE: Dict[str, Tuple[str, float]] = {
    "kv": ("V", 1000.0),
    "v": ("V", 1.0),
    "vac": ("V", 1.0),
    "vdc": ("V", 1.0),
    "mv": ("V", 0.001),
    "伏": ("V", 1.0),
    "伏特": ("V", 1.0),
    "千伏": ("V", 1000.0),
    "kw": ("W", 1000.0),
    "w": ("W", 1.0),
    "mw": ("W", 0.001),
    "千瓦": ("W", 1000.0),
    "瓦": ("W", 1.0),
    "a": ("A", 1.0),
    "ma": ("A", 0.001),
    "安": ("A", 1.0),
    "安培": ("A", 1.0),
    "毫安": ("A", 0.001),
    "khz": ("Hz", 1000.0),
    "hz": ("Hz", 1.0),
    "赫兹": ("Hz", 1.0),
    "mω": ("OHM", 1_000_000.0),
    "kω": ("OHM", 1000.0),
    "ω": ("OHM", 1.0),
    "欧": ("OHM", 1.0),
    "欧姆": ("OHM", 1.0),
    "n·m": ("NM", 1.0),
    "nm": ("NM", 1.0),
    "牛米": ("NM", 1.0),
    "min": ("SEC", 60.0),
    "mins": ("SEC", 60.0),
    "分钟": ("SEC", 60.0),
    "分": ("SEC", 60.0),
    "s": ("SEC", 1.0),
    "sec": ("SEC", 1.0),
    "秒": ("SEC", 1.0),
    "小时": ("SEC", 3600.0),
    "h": ("SEC", 3600.0),
}

_UNIT_KEYS_SORTED = sorted(_UNIT_BASE.keys(), key=len, reverse=True)
_UNIT_ALT = "|".join(re.escape(k) for k in _UNIT_KEYS_SORTED)

# Match single or range electrical values, e.g., 380V, 380~480 V, 0.5kW, 4-20mA, 5分钟
_VALUE_UNIT_RE = re.compile(
    rf"(?<![A-Za-z0-9.])(\d+(?:\.\d+)?)\s*(?:([~～\-–—至到])\s*(\d+(?:\.\d+)?))?\s*({_UNIT_ALT})(?![A-Za-z])",
    re.IGNORECASE,
)

# Match IP rating (IP65, IP20) & explicit fault codes (E.OC1, Err04, F0012, A2001)
_IP_RATING_RE = re.compile(r"\b(IP\d{2}[A-Z]?)\b", re.IGNORECASE)
_FAULT_CODE_RE = re.compile(
    r"(?<![A-Za-z0-9_])(E\.[A-Za-z0-9]{1,8}|Err\d{1,4}|[FA]\d{4}|SCF\d|OCF|OBF)(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
_CITATION_RE = re.compile(r"\[(\d+)\]")

# Chinese numeral conversion helper for phrases like 五分钟 / 三十秒 / 零点五千瓦
_CN_DIGITS = {"零": 0, "〇": 0, "一": 1, "二": 2, "两": 2, "三": 3, "四": 4, "五": 5, "六": 6, "七": 7, "八": 8, "九": 9}
_CN_NUM_WITH_UNIT_RE = re.compile(
    rf"([零〇一二两三四五六七八九十百千万点]+)\s*({_UNIT_ALT})"
)


def _cn_to_number(cn: str) -> Optional[float]:
    if not cn:
        return None
    if "点" in cn:
        parts = cn.split("点", 1)
        int_val = _cn_to_number(parts[0])
        if int_val is None:
            return None
        frac_digits = "".join(str(_CN_DIGITS[c]) for c in parts[1] if c in _CN_DIGITS)
        if not frac_digits:
            return None
        return float(f"{int(int_val)}.{frac_digits}")

    if all(c in _CN_DIGITS for c in cn):
        return float("".join(str(_CN_DIGITS[c]) for c in cn))

    unit_map = {"十": 10, "百": 100, "千": 1000, "万": 10000}
    total = 0
    num = 0
    for ch in cn:
        if ch in _CN_DIGITS:
            num = _CN_DIGITS[ch]
        elif ch in unit_map:
            u = unit_map[ch]
            if num == 0 and u == 10 and total == 0:
                num = 1
            total += num * u
            num = 0
        else:
            return None
    return float(total + num)


def normalize_electrical_text(text: str) -> str:
    """Convert fullwidth ASCII, Chinese numerals with units, and whitespace into canonical form."""
    out: List[str] = []
    for ch in text:
        code = ord(ch)
        if code == 0x3000:
            out.append(" ")
        elif 0xFF01 <= code <= 0xFF5E:
            out.append(chr(code - 0xFEE0))
        else:
            out.append(ch)
    s = "".join(out)

    def _replace_cn(m: re.Match[str]) -> str:
        val = _cn_to_number(m.group(1))
        if val is None:
            return m.group(0)
        num_str = str(int(val)) if val.is_integer() else str(val)
        return f"{num_str}{m.group(2)}"

    return _CN_NUM_WITH_UNIT_RE.sub(_replace_cn, s)


@dataclass
class CanonicalQuantity:
    raw: str
    dimension: str
    low_base: float
    high_base: Optional[float] = None  # non-None for ranges like 380~480V

    def matches(self, other: "CanonicalQuantity", rel_tol: float = 1e-3) -> bool:
        if self.dimension != other.dimension:
            return False
        if self.high_base is not None and other.high_base is not None:
            return math.isclose(self.low_base, other.low_base, rel_tol=rel_tol) and math.isclose(
                self.high_base, other.high_base, rel_tol=rel_tol
            )
        if self.high_base is None and other.high_base is None:
            return math.isclose(self.low_base, other.low_base, rel_tol=rel_tol)
        # Allow a single quoted value (e.g., 380V) to match an endpoint of a range (380~480V)
        single = self.low_base if self.high_base is None else other.low_base
        rng = other if self.high_base is None else self
        assert rng.high_base is not None
        return math.isclose(single, rng.low_base, rel_tol=rel_tol) or math.isclose(
            single, rng.high_base, rel_tol=rel_tol
        )


def extract_canonical_quantities(text: str) -> List[CanonicalQuantity]:
    norm = normalize_electrical_text(text)
    quantities: List[CanonicalQuantity] = []
    for m in _VALUE_UNIT_RE.finditer(norm):
        v1 = float(m.group(1))
        v2 = float(m.group(3)) if m.group(3) else None
        unit_key = m.group(4).lower()
        dim, mult = _UNIT_BASE[unit_key]
        low_b = v1 * mult
        high_b = (v2 * mult) if v2 is not None else None
        if high_b is not None and low_b > high_b:
            low_b, high_b = high_b, low_b
        quantities.append(CanonicalQuantity(raw=m.group(0).strip(), dimension=dim, low_base=low_b, high_base=high_b))
    return quantities


def extract_discrete_codes(text: str) -> Set[str]:
    norm = normalize_electrical_text(text)
    codes: Set[str] = set()
    for m in _IP_RATING_RE.finditer(norm):
        codes.add(m.group(1).upper())
    for m in _FAULT_CODE_RE.finditer(norm):
        codes.add(re.sub(r"[\s.\-_]", "", m.group(1).upper()))
    return codes


@dataclass
class VerificationReport:
    passed: bool
    invalid_citations: List[int] = field(default_factory=list)
    missing_citations: bool = False
    ungrounded_params: List[str] = field(default_factory=list)
    ungrounded_codes: List[str] = field(default_factory=list)
    warnings: List[Dict[str, Any]] = field(default_factory=list)
    strict_should_downgrade: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class DeterministicVerifier:
    """Verifies answer citations and electrical parameters against retrieved context chunks."""

    def verify(
        self,
        answer: str,
        context_texts: Sequence[str],
        num_citations: int,
        strict_mode: bool = False,
        *,
        extra_allowed_texts: Sequence[str] = (),
        require_citations: bool = True,
    ) -> VerificationReport:
        combined_ctx = "\n".join([*context_texts, *extra_allowed_texts])
        warnings: List[Dict[str, Any]] = []

        # 1. Verify [n] citation indices (skipped when require_citations=False, e.g. Track B diagram mode)
        invalid_cites: List[int] = []
        missing_cites = False
        if require_citations:
            cited_nums = [int(m.group(1)) for m in _CITATION_RE.finditer(answer)]
            invalid_cites = sorted({n for n in cited_nums if n < 1 or n > num_citations})
            if invalid_cites:
                warnings.append(
                    {
                        "kind": "invalid_citation",
                        "message": f"回答包含不存在的引用编号 {invalid_cites}（有效范围 1~{num_citations}）。",
                    }
                )

            # Flag missing citations if answer is substantive and NOT a refusal
            is_refusal_phrase = any(
                kw in answer for kw in ("未找到相关依据", "没有找到相关", "无法回答", "请确认具体型号")
            )
            missing_cites = (
                num_citations > 0 and not cited_nums and not is_refusal_phrase and len(answer.strip()) > 30
            )
            if missing_cites:
                warnings.append(
                    {
                        "kind": "missing_citation",
                        "message": "回答缺少 [n] 来源引用脚标，请结合下方原文切片核验。",
                    }
                )

        # 2. Verify physical electrical quantities with full unit/range/Chinese normalization
        ctx_quantities = extract_canonical_quantities(combined_ctx)
        ans_quantities = extract_canonical_quantities(answer)
        ungrounded_params: List[str] = []
        for aq in ans_quantities:
            if not any(aq.matches(cq) for cq in ctx_quantities):
                if aq.raw not in ungrounded_params:
                    ungrounded_params.append(aq.raw)

        # 3. Verify IP ratings and fault codes
        ctx_codes = extract_discrete_codes(combined_ctx)
        ans_codes = extract_discrete_codes(answer)
        ungrounded_codes = sorted(ans_codes - ctx_codes)

        if ungrounded_params:
            warnings.append(
                {
                    "kind": "ungrounded_param",
                    "values": ungrounded_params,
                    "message": f"以下电气数值/单位未在检索原文中逐字或等价匹配，请点击原文核对：{', '.join(ungrounded_params)}",
                }
            )
        if ungrounded_codes:
            warnings.append(
                {
                    "kind": "ungrounded_code",
                    "values": ungrounded_codes,
                    "message": f"以下故障码/防护等级未在检索原文中出现，请核验：{', '.join(ungrounded_codes)}",
                }
            )

        passed = not (invalid_cites or ungrounded_params or ungrounded_codes)
        strict_downgrade = strict_mode and (bool(ungrounded_params) or bool(ungrounded_codes) or bool(invalid_cites))

        return VerificationReport(
            passed=passed,
            invalid_citations=invalid_cites,
            missing_citations=missing_cites,
            ungrounded_params=ungrounded_params,
            ungrounded_codes=ungrounded_codes,
            warnings=warnings,
            strict_should_downgrade=strict_downgrade,
        )
