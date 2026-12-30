"""Longest-match, boundary-safe electrical equipment model matcher.

Guarantees `MD500` NEVER falsely matches `MD500E` or `MD500-01`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple


@dataclass(frozen=True)
class ModelEntry:
    brand: str
    canonical_model: str
    aliases: Tuple[str, ...] = ()
    series: str = ""
    fault_code_patterns: Tuple[str, ...] = ()


# 主流外部工业电气品牌词表（防止库外品牌图/提问跨品牌盲搜库内其他品牌手册）
_KNOWN_EXTERNAL_BRANDS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("ABB", re.compile(r"(?<![A-Za-z0-9])ABB(?![A-Za-z0-9])", re.IGNORECASE)),
    ("西门子", re.compile(r"西门子|(?<![A-Za-z0-9])Siemens(?![A-Za-z0-9])", re.IGNORECASE)),
    ("施耐德", re.compile(r"施耐德|(?<![A-Za-z0-9])Schneider(?![A-Za-z0-9])", re.IGNORECASE)),
    ("三菱", re.compile(r"三菱|(?<![A-Za-z0-9])Mitsubishi(?![A-Za-z0-9])", re.IGNORECASE)),
    ("欧姆龙", re.compile(r"欧姆龙|(?<![A-Za-z0-9])Omron(?![A-Za-z0-9])", re.IGNORECASE)),
    ("台达", re.compile(r"台达|(?<![A-Za-z0-9])Delta(?![A-Za-z0-9])", re.IGNORECASE)),
    ("安川", re.compile(r"安川|(?<![A-Za-z0-9])Yaskawa(?![A-Za-z0-9])", re.IGNORECASE)),
    ("丹佛斯", re.compile(r"丹佛斯|(?<![A-Za-z0-9])Danfoss(?![A-Za-z0-9])", re.IGNORECASE)),
    ("富士", re.compile(r"富士电机|富士变频器|(?<![A-Za-z0-9])Fuji(?![A-Za-z0-9])", re.IGNORECASE)),
    ("松下", re.compile(r"松下|(?<![A-Za-z0-9])Panasonic(?![A-Za-z0-9])", re.IGNORECASE)),
    ("英威腾", re.compile(r"英威腾|(?<![A-Za-z0-9])INVT(?![A-Za-z0-9])", re.IGNORECASE)),
    ("伟创", re.compile(r"伟创|(?<![A-Za-z0-9])Veichi(?![A-Za-z0-9])", re.IGNORECASE)),
    ("罗克韦尔", re.compile(r"罗克韦尔|(?<![A-Za-z0-9])(?:Rockwell|Allen-Bradley)(?![A-Za-z0-9])", re.IGNORECASE)),
    ("倍福", re.compile(r"倍福|(?<![A-Za-z0-9])Beckhoff(?![A-Za-z0-9])", re.IGNORECASE)),
)


class ModelMatcher:
    """Matches electrical equipment models using descending-length regex + ASCII boundary guards."""

    def __init__(self, entries: Sequence[ModelEntry]) -> None:
        self.entries = list(entries)
        # Map every surface string (canonical + alias) -> canonical_model, longest first
        surface_pairs: List[Tuple[str, str, str]] = []
        for entry in entries:
            surface_pairs.append((entry.canonical_model, entry.canonical_model, entry.brand))
            for alias in entry.aliases:
                if alias and alias.strip():
                    surface_pairs.append((alias.strip(), entry.canonical_model, entry.brand))

        # Sort strictly by descending surface length so MD500E / MD500-PLUS always match before MD500!
        surface_pairs.sort(key=lambda x: len(x[0]), reverse=True)

        self._compiled: List[Tuple[re.Pattern[str], str, str]] = []
        seen_surface = set()
        for surface, canonical, brand in surface_pairs:
            key = surface.upper()
            if key in seen_surface:
                continue
            seen_surface.add(key)
            escaped = re.escape(surface)
            # Enforce strict alphanumeric/hyphen/underscore boundary on both sides
            pattern = re.compile(
                rf"(?<![A-Za-z0-9_\-]){escaped}(?![A-Za-z0-9_\-])",
                re.IGNORECASE,
            )
            self._compiled.append((pattern, canonical, brand))

    @classmethod
    def from_dict_rows(cls, rows: Sequence[Dict[str, Any]]) -> "ModelMatcher":
        entries = [
            ModelEntry(
                brand=r.get("brand", ""),
                canonical_model=r["canonical_model"],
                aliases=tuple(r.get("aliases") or ()),
                series=r.get("series", ""),
                fault_code_patterns=tuple(r.get("fault_code_patterns") or ()),
            )
            for r in rows
        ]
        return cls(entries)

    def extract_models(self, text: str) -> List[str]:
        """Return deduplicated canonical models found in text, preventing substring overlap."""
        if not text or not self._compiled:
            return []
        found: List[str] = []
        occupied_spans: List[Tuple[int, int]] = []

        for pattern, canonical, _ in self._compiled:
            for m in pattern.finditer(text):
                start, end = m.span()
                if any(not (end <= s or start >= e) for s, e in occupied_spans):
                    continue
                occupied_spans.append((start, end))
                if canonical not in found:
                    found.append(canonical)
        return found

    def extract_brands(self, text: str) -> List[str]:
        if not text:
            return []
        brands: List[str] = []
        low = text.lower()
        for entry in self.entries:
            if entry.brand and entry.brand.lower() in low and entry.brand not in brands:
                brands.append(entry.brand)
        # 补充识别未录入词典的主流外部工业品牌，确保 Guard A 能拦截跨品牌串台
        existing_low = {b.lower() for b in brands}
        for canonical_brand, pat in _KNOWN_EXTERNAL_BRANDS:
            if canonical_brand.lower() in existing_low:
                continue
            if pat.search(text):
                brands.append(canonical_brand)
                existing_low.add(canonical_brand.lower())
        return brands

    def extract_unregistered_model_candidates(self, text: str) -> List[str]:
        """Extract explicit equipment-model-like identifiers NOT registered in device_model_dict.

        Carefully filters out electrical terminals (X1-3, DI1-OP), function parameters (F0-02, AC-05),
        fault codes (E.OC1, Err02, F0001), communication standards (RS485, IEC61800, IP20), and units
        (DC24V, AC380V) so legitimate queries are never falsely flagged.
        """
        if not text:
            return []

        # Collect spans already matched by registered models/aliases
        occupied_spans: List[Tuple[int, int]] = []
        for pattern, _, _ in self._compiled:
            for m in pattern.finditer(text):
                occupied_spans.append(m.span())

        # Compile known fault code patterns from dictionary so fault codes are never mistaken for models
        fault_patterns: List[re.Pattern[str]] = []
        for entry in self.entries:
            for fp in entry.fault_code_patterns:
                try:
                    fault_patterns.append(re.compile(rf"^(?:{fp})$", re.IGNORECASE))
                except re.error:
                    continue

        # Pattern 1: Hyphenated industrial model codes (e.g. XZ-9999, S7-1500, FR-A800, FX5U-32MT)
        # Pattern 2: Compact alphanumeric model codes (e.g. MD800, ACS880, ATV630, GD200A, SV660N)
        cand_re = re.compile(
            r"(?<![A-Za-z0-9_\.\-])"
            r"(?:"
            r"[A-Za-z]{1,6}[0-9]{0,2}-[A-Za-z0-9]{2,8}(?:-[A-Za-z0-9]{1,8})?"
            r"|[A-Za-z]{2,5}\d{3,5}[A-Za-z]{0,3}"
            r")"
            r"(?![A-Za-z0-9_\.\-])"
        )

        # Non-model industrial tokens (terminals, parameter codes, standards, fault codes, units)
        exclude_re = re.compile(
            r"^(?:"
            r"X\d+-\d+|DI\d+-[A-Za-z0-9]+|DO\d+-[A-Za-z0-9]+|AI\d+-[A-Za-z0-9]+|AO\d+-[A-Za-z0-9]+"
            r"|CN\d+-\d+|J\d+-\d+|COM-[A-Za-z0-9]+|TB\d+-\d+"
            r"|[FPUHAbCd]\d{1,2}-\d{2}|F[A-F]-\d{2}|AC-\d{2}|P\d{1,2}-\d{2}"
            r"|RS-?(?:232|422|485)|CAN-?\d+|TCP-?IP|MODBUS-?\w+|UTF-?\d+"
            r"|IEC-?\d+|GB-?T?\d*|EN-?\d+|UL-?\d+|ISO-?\d+|IEEE-?\d+"
            r"|IP\d{2}|DC\d+[A-Za-z]*|AC\d+[A-Za-z]*|IGBT\d*|PWM\d*|PID\d*|PLC\d*|HMI\d*|VFD\d*|CPU\d*"
            r"|ERR-?\d+|ALM-?\d+|FLT-?\d+|WARN-?\d+|OC-?\d+|OV-?\d+|UV-?\d+|OL-?\d+|OH-?\d+|SC-?\d+|EF-?\d+"
            r"|E-[A-Za-z0-9]+|[FA]\d{4}"
            r")$",
            re.IGNORECASE,
        )

        candidates: List[str] = []
        seen_upper: set[str] = set()
        for m in cand_re.finditer(text):
            start, end = m.span()
            if any(not (end <= s or start >= e) for s, e in occupied_spans):
                continue
            token = m.group(0)
            # Must contain at least one digit (avoid plain English hyphenated words like high-voltage)
            if not any(ch.isdigit() for ch in token):
                continue
            # If hyphenated, require a digit after the first hyphen OR >=2 digits overall (filters X1-OP / non-models)
            if "-" in token:
                after_first = token.split("-", 1)[1]
                if not any(ch.isdigit() for ch in after_first):
                    continue
            if exclude_re.match(token):
                continue
            if any(fp.match(token) for fp in fault_patterns):
                continue
            key = token.upper()
            if key not in seen_upper:
                seen_upper.add(key)
                candidates.append(token)
        return candidates
