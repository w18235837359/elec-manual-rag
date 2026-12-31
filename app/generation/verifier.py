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

# Match single or range electrical values, e.g., 380V, 380~480 V, 0.5kW, 4-20mA, 4mA~20mA, 0V~10V, 5分钟
_VALUE_UNIT_RE = re.compile(
    rf"(?<![A-Za-z0-9.])(\d+(?:\.\d+)?)"
    rf"(?:\s*({_UNIT_ALT})?\s*([~～\-–—至到])\s*(\d+(?:\.\d+)?))?"
    rf"\s*({_UNIT_ALT})(?![A-Za-z])",
    re.IGNORECASE,
)

# Match IP rating (IP65, IP20) & explicit fault codes (E.OC1, Err04, F0012, A2001)
_IP_RATING_RE = re.compile(r"\b(IP\d{2}[A-Z]?)\b", re.IGNORECASE)
_FAULT_CODE_RE = re.compile(
    r"(?<![A-Za-z0-9_])(E\.[A-Za-z0-9]{1,8}|Err\d{1,4}|[FA]\d{4}|SCF\d|OCF|OBF)(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
_CITATION_RE = re.compile(r"\[(\d+)\]")

# 参数/端子锚点正则：用于识别“同一本手册内同一参数/端子出现多个冲突数值”
_PARAM_ANCHOR_RE = re.compile(
    r"(?<![A-Za-z0-9_])("
    r"(?:AI|AO|DI|DO)[1-9]\d?"
    r"|[FPABHU]\d{1,2}-\d{2}|F[A-F]-\d{2}"
    r"|额定电流|额定电压|额定功率|最大输出电流|输出电流|输入电流|输入电压|输出电压"
    r"|模拟量输入|模拟量输出|接地电阻|绝缘电阻|断电等待|等待时间|开关频率|载波频率|制动电阻"
    r")(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
_CLAUSE_SPLIT_RE = re.compile(r"[\r\n。；;|]+")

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
        left_unit = m.group(2).lower() if m.group(2) else None
        v2 = float(m.group(4)) if m.group(4) else None
        unit_key = m.group(5).lower()
        dim, mult = _UNIT_BASE[unit_key]
        if left_unit is not None and v2 is not None:
            left_dim, left_mult = _UNIT_BASE[left_unit]
            if left_dim != dim:
                # Distinct physical dimensions (e.g. "10min-24V"): split into two standalone values
                quantities.append(
                    CanonicalQuantity(raw=f"{m.group(1)}{m.group(2)}", dimension=left_dim, low_base=v1 * left_mult)
                )
                quantities.append(
                    CanonicalQuantity(raw=f"{m.group(4)}{m.group(5)}", dimension=dim, low_base=v2 * mult)
                )
                continue
            low_b = v1 * left_mult
            high_b: Optional[float] = v2 * mult
        else:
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
    value_conflicts: List[Dict[str, Any]] = field(default_factory=list)
    warnings: List[Dict[str, Any]] = field(default_factory=list)
    strict_should_downgrade: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _normalize_anchor(raw: str) -> str:
    return re.sub(r"\s+", "", raw or "").upper()


def _is_terminal_anchor(anchor_key: str) -> bool:
    """Return True for generic I/O terminal names (AI1, AO1, DI1, DO1) that span many sub-parameters."""
    return bool(re.match(r"^(?:AI|AO|DI|DO)[1-9]\d?$", anchor_key))


def _is_entity_anchor(anchor_key: str) -> bool:
    """Return True for concrete terminal/parameter code identifiers (AI1, F4-00, etc.)."""
    return bool(re.match(r"^(?:(?:AI|AO|DI|DO)[1-9]\d?|[FPABHU]\d{1,2}-\d{2}|F[A-F]-\d{2})$", anchor_key))


def _extract_anchor_quantities(text: str) -> List[Tuple[str, CanonicalQuantity]]:
    """Extract (normalized_anchor, CanonicalQuantity) pairs within each clause without cross-anchor bleed.

    When a concrete entity anchor (e.g. `AI1`) is immediately followed by a descriptive label
    (e.g. `模拟量输入`), its window continues past that label so `AI1 模拟量输入可设置为 4mA~20mA`
    binds cleanly to `AI1`.
    """
    norm = normalize_electrical_text(text)
    pairs: List[Tuple[str, CanonicalQuantity]] = []
    for clause in _CLAUSE_SPLIT_RE.split(norm):
        c = clause.strip()
        if not c:
            continue
        anchors = list(_PARAM_ANCHOR_RE.finditer(c))
        if not anchors:
            continue
        for i, am in enumerate(anchors):
            anchor_key = _normalize_anchor(am.group(1))
            is_entity = _is_entity_anchor(anchor_key)
            seg_start = am.end()
            seg_end = len(c)
            for nxt in anchors[i + 1 :]:
                nxt_key = _normalize_anchor(nxt.group(1))
                # Concrete entity anchors stop at the next concrete entity (or far descriptive label);
                # descriptive anchors stop at the very next anchor.
                if is_entity and not _is_entity_anchor(nxt_key) and (nxt.start() - am.end()) <= 8:
                    continue
                seg_end = nxt.start()
                break
            seg = c[seg_start : min(seg_end, seg_start + 55)]
            for q in extract_canonical_quantities(seg):
                pairs.append((anchor_key, q))
    return pairs


def _page_label_from_meta(meta: Optional[Dict[str, Any]]) -> str:
    if not meta:
        return ""
    p_start = meta.get("page_start")
    p_end = meta.get("page_end")
    if p_start is None:
        return ""
    if p_end is not None and int(p_end) != int(p_start):
        return f"P.{int(p_start)}-{int(p_end)}"
    return f"P.{int(p_start)}"


def detect_conflicting_anchor_values(
    context_texts: Sequence[str],
    context_meta: Optional[Sequence[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Detect conflicting values for the SAME (doc_id, parameter/terminal anchor, dimension).

    Only flags conflicts INSIDE the same manual (`doc_id` / `file_name`), so normal differences
    between two distinct device models (e.g. MD310 vs CP320) are never falsely flagged.
    When `context_meta` is omitted, all `context_texts` share one logical document bucket.
    """
    # Map (doc_key, anchor, dimension) -> list of distinct canonical value buckets
    buckets: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
    doc_names: Dict[str, str] = {}

    for idx, text in enumerate(context_texts):
        meta = context_meta[idx] if (context_meta is not None and idx < len(context_meta)) else None
        doc_key = str((meta or {}).get("doc_id") or (meta or {}).get("file_name") or "__single_doc__")
        if meta and meta.get("file_name"):
            doc_names[doc_key] = str(meta["file_name"])
        page_label = _page_label_from_meta(meta)

        for anchor_key, qty in _extract_anchor_quantities(text):
            key = (doc_key, anchor_key, qty.dimension)
            entries = buckets.setdefault(key, [])
            matched_entry = next((e for e in entries if qty.matches(e["qty"])), None)
            if matched_entry is not None:
                if page_label and page_label not in matched_entry["pages"]:
                    matched_entry["pages"].append(page_label)
            else:
                entries.append(
                    {
                        "raw": qty.raw,
                        "qty": qty,
                        "pages": [page_label] if page_label else [],
                    }
                )

    conflicts: List[Dict[str, Any]] = []
    for (doc_key, anchor_key, dim), entries in buckets.items():
        if len(entries) < 2:
            continue
        # Require same range/single shape pair to avoid flagging e.g. "0~10V" vs "rated 5V".
        # For generic I/O terminal anchors (AI1/AO1/DI1/DO1), only range conflicts (e.g. 0~20mA vs 4~20mA)
        # are reliable; standalone single values (curve breakpoints 5.00V, min input 0.00V, bias, etc.)
        # belong to distinct function codes and would cause false positives.
        has_range_conflict = sum(1 for e in entries if e["qty"].high_base is not None) >= 2
        has_single_conflict = (
            (not _is_terminal_anchor(anchor_key))
            and sum(1 for e in entries if e["qty"].high_base is None) >= 2
        )
        if not (has_range_conflict or has_single_conflict):
            continue
        is_range_conflict = has_range_conflict
        target_entries = (
            [e for e in entries if e["qty"].high_base is not None]
            if is_range_conflict
            else [e for e in entries if e["qty"].high_base is None]
        )
        # Double-check pairwise inequality (e.g. skip if all are equivalent)
        unique_entries: List[Dict[str, Any]] = []
        for e in target_entries:
            if not any(e["qty"].matches(u["qty"]) for u in unique_entries):
                unique_entries.append(e)
        if len(unique_entries) < 2:
            continue
        conflicts.append(
            {
                "doc_id": "" if doc_key == "__single_doc__" else doc_key,
                "file_name": doc_names.get(doc_key, ""),
                "anchor": anchor_key,
                "dimension": dim,
                "is_range": is_range_conflict,
                "values": [
                    {"raw": e["raw"], "qty": e["qty"], "pages": e["pages"]}
                    for e in unique_entries
                ],
            }
        )
    return conflicts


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
        context_meta: Optional[Sequence[Dict[str, Any]]] = None,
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

        # 4. Detect same-manual conflicting values for the same parameter/terminal anchor
        # If the answer mentions the anchor and quotes at least one conflicting value,
        # it MUST list ALL conflicting values side-by-side (never silently pick one).
        value_conflicts: List[Dict[str, Any]] = []
        raw_conflicts = detect_conflicting_anchor_values(context_texts, context_meta=context_meta)
        if raw_conflicts:
            ans_anchor_pairs = _extract_anchor_quantities(answer)
            ans_norm_upper = _normalize_anchor(normalize_electrical_text(answer))
            for conf in raw_conflicts:
                anchor = conf["anchor"]
                dim = conf["dimension"]
                is_range_conf = bool(conf.get("is_range", False))
                # Only trigger when the answer actually discusses this anchor
                if anchor not in ans_norm_upper:
                    continue
                # Match shape strictly: range conflicts only check range quantities in the answer,
                # single-value conflicts only check single quantities (prevents "0~10V" endpoint
                # from falsely matching standalone "0.00V" and complaining about missing "5.00V").
                def _shape_ok(q: CanonicalQuantity) -> bool:
                    return (q.high_base is not None) if is_range_conf else (q.high_base is None)

                bound_ans_qs = [
                    q for ak, q in ans_anchor_pairs if ak == anchor and q.dimension == dim and _shape_ok(q)
                ]
                if not bound_ans_qs:
                    bound_ans_qs = [q for q in ans_quantities if q.dimension == dim and _shape_ok(q)]
                if not bound_ans_qs:
                    continue

                present: List[str] = []
                missing: List[str] = []
                all_pages: List[str] = []
                for v in conf["values"]:
                    for pg in v["pages"]:
                        if pg not in all_pages:
                            all_pages.append(pg)
                    if any(aq.matches(v["qty"]) for aq in bound_ans_qs):
                        present.append(v["raw"])
                    else:
                        missing.append(v["raw"])

                # Only flag when the answer picked a subset instead of presenting all conflicting values
                if present and missing:
                    item = {
                        "doc_id": conf["doc_id"],
                        "file_name": conf["file_name"],
                        "anchor": anchor,
                        "dimension": dim,
                        "present": present,
                        "missing": missing,
                        "pages": all_pages,
                    }
                    value_conflicts.append(item)
                    src_label = f"《{conf['file_name']}》" if conf["file_name"] else "同一手册"
                    pages_hint = f"（{' / '.join(all_pages)}）" if all_pages else ""
                    warnings.append(
                        {
                            "kind": "omitted_conflicting_value",
                            "anchor": anchor,
                            "present": present,
                            "missing": missing,
                            "pages": all_pages,
                            "message": (
                                f"{src_label}中参数/端子【{anchor}】存在多处不同数值{pages_hint}，"
                                f"回答仅提及 {', '.join(present)}，遗漏了 {', '.join(missing)}，请并列核对原版手册。"
                            ),
                        }
                    )

        passed = not (invalid_cites or ungrounded_params or ungrounded_codes or value_conflicts)
        strict_downgrade = strict_mode and (
            bool(ungrounded_params)
            or bool(ungrounded_codes)
            or bool(invalid_cites)
            or bool(value_conflicts)
        )

        return VerificationReport(
            passed=passed,
            invalid_citations=invalid_cites,
            missing_citations=missing_cites,
            ungrounded_params=ungrounded_params,
            ungrounded_codes=ungrounded_codes,
            value_conflicts=value_conflicts,
            warnings=warnings,
            strict_should_downgrade=strict_downgrade,
        )
