"""Dual-source electrical safety warning extractor, classifier, and anti-fatigue ranker."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

SEVERITY_PRIORITY = {"DANGER": 3, "WARNING": 2, "CAUTION": 1}

_DANGER_RE = re.compile(
    r"(?:危险|DANGER|致命|触电死亡|严禁带电|高电压危险|电击危险|必须切断全部电源)",
    re.IGNORECASE,
)
_WARNING_RE = re.compile(
    r"(?:警告|WARNING|断电后.*等待\s*\d+\s*(?:分钟|min|秒)|禁止带电|务必断电|可靠接地|防止触电|必须由专业电气人员)",
    re.IGNORECASE,
)
_CAUTION_RE = re.compile(
    r"(?:注意|CAUTION|小心|静电防护|ESD|扭矩|力矩要求|散热间距|防潮|切勿)",
    re.IGNORECASE,
)

# Risk operation tags associating manual-level preface safety notices with operational queries
OPERATION_TAG_PATTERNS: Dict[str, re.Pattern[str]] = {
    "wiring": re.compile(r"(?:接线|端子|配线|引线|主回路|控制回路|接地|PE|R/S/T|U/V/W|wiring|terminal)", re.IGNORECASE),
    "disassembly": re.compile(r"(?:拆盖|拆卸|打开盖板|检修|维修|更换|风扇|电容|模块|保险丝|disassembl|mainten)", re.IGNORECASE),
    "power_on": re.compile(r"(?:上电|通电|送电|启动|调试|空载|带载|恢复出厂|试运行|power\s*on|commission)", re.IGNORECASE),
    "high_voltage": re.compile(r"(?:高压|母线|直流母线|耐压|绝缘|测压|万用表|放电|等待.*分钟|380V|400V|690V|high\s*voltage)", re.IGNORECASE),
}

_GLOBAL_SAFETY_SECTION_RE = re.compile(
    r"(?:安全须知|安全注意事项|安全警示|安全说明|安全规范|safety\s+precaution|safety\s+instruction)",
    re.IGNORECASE,
)


@dataclass
class SafetyWarningRecord:
    severity: str  # DANGER | WARNING | CAUTION
    text: str
    operation_tags: List[str]
    applicable_models: List[str]
    source_type: str  # section | global_preface
    doc_id: str = ""
    file_name: str = ""
    page_num: int = 1

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def classify_safety_severity(text: str) -> Optional[str]:
    """Detect whether a block contains an electrical safety notice and return its severity."""
    if _DANGER_RE.search(text):
        return "DANGER"
    if _WARNING_RE.search(text):
        return "WARNING"
    if _CAUTION_RE.search(text):
        return "CAUTION"
    return None


def detect_operation_tags(text: str) -> List[str]:
    """Classify risk operation types present in either a manual safety block or a user query."""
    tags = [tag for tag, pat in OPERATION_TAG_PATTERNS.items() if pat.search(text)]
    return tags or ["general"]


def is_global_safety_section(section_path: str) -> bool:
    return bool(_GLOBAL_SAFETY_SECTION_RE.search(section_path or ""))


_TOC_DOT_LINE_RE = re.compile(r"[\.·…•]{4,}\s*\d+\s*$")
_BARE_SAFETY_HEADING_RE = re.compile(
    r"^(?:第?\d*[章节.]*\s*)?(?:安全注意事项|安全须知|安全警示|安全说明|注意事项|危险|警告|注意|安全声明)\s*[:：]?$"
)
# Filter out manual legend/glossary paragraphs explaining what "危险"/"警告"/"注意" icons mean
_SAFETY_LEGEND_RE = re.compile(
    r"(?:[\"“「]?(?:危险|警告|注意)[\"”」]?\s*表示如果|并不代表所应遵守的所有安全事项|只作为所有安全注意事项的补充)"
)


def _clean_warning_text(text: str) -> str:
    s = re.sub(r"^\|\s*|\s*\|$", "", text or "")
    s = re.sub(r"\|\s*---+\s*\|", " ", s).replace("|", " ")
    return re.sub(r"\s{2,}", " ", s).strip()


def _is_safety_legend(text: str) -> bool:
    return bool(_SAFETY_LEGEND_RE.search(text or ""))


def _bigram_set(text: str) -> Set[str]:
    norm = re.sub(r"[\s，。、：:！!；;【】\[\]()（）|◆●\-_]", "", text or "").lower()
    if len(norm) < 2:
        return {norm} if norm else set()
    return {norm[i : i + 2] for i in range(len(norm) - 1)}


def _is_near_duplicate_text(a: str, b: str, threshold: float = 0.45) -> bool:
    sa, sb = _bigram_set(a), _bigram_set(b)
    if not sa or not sb:
        return False
    inter = len(sa & sb)
    jaccard = inter / max(1, len(sa | sb))
    containment = inter / max(1, min(len(sa), len(sb)))
    if jaccard >= threshold or containment >= 0.65:
        return True
    # Also catch same-page text+table duplicates sharing any identical >=16-char warning clause
    norm_a = re.sub(r"[\s，。、：:！!；;【】\[\]()（）|◆●\-_]", "", a or "").lower()
    norm_b = re.sub(r"[\s，。、：:！!；;【】\[\]()（）|◆●\-_]", "", b or "").lower()
    if len(norm_a) >= 40 and len(norm_b) >= 40:
        for i in range(0, len(norm_a) - 18, 12):
            if norm_a[i : i + 18] in norm_b:
                return True
    return False


def extract_safety_sentences(text: str) -> Optional[Tuple[str, str]]:
    """Extract substantive safety warning lines (filtering TOC dotted lines, bare headings, & legends)."""
    lines = [ln.strip() for ln in re.split(r"[\n\r]+", text) if ln.strip()]
    matched_lines: List[str] = []
    highest: Optional[str] = None

    for ln in lines:
        cleaned = _clean_warning_text(ln)
        if not cleaned or len(cleaned) < 12:
            continue
        if _TOC_DOT_LINE_RE.search(cleaned) or _BARE_SAFETY_HEADING_RE.match(cleaned) or _is_safety_legend(cleaned):
            continue
        sev = classify_safety_severity(cleaned)
        if sev is not None:
            matched_lines.append(cleaned)
            if highest is None or SEVERITY_PRIORITY[sev] > SEVERITY_PRIORITY[highest]:
                highest = sev

    if highest is None or not matched_lines:
        return None
    joined = " ".join(matched_lines)
    if len(joined) > 420:
        joined = joined[:417] + "..."
    return highest, joined


def build_pinned_safety_warnings(
    section_warnings: Sequence[SafetyWarningRecord],
    global_warnings: Sequence[SafetyWarningRecord],
    query_operation_tags: Sequence[str],
    target_models: Optional[Sequence[str]] = None,
    max_non_danger_expanded: int = 3,
) -> Dict[str, List[Dict[str, Any]]]:
    """Merge local parent warnings + operation-matched global warnings with anti-fatigue rules.

    Safety rules (Round 4 approved):
      1. Filter by target_models if specified (keep warnings matching target models or generic ones).
      2. Deduplicate by normalized text.
      3. Sort by severity (DANGER > WARNING > CAUTION), then section before global.
      4. ALL `DANGER` warnings are ALWAYS expanded (never collapsed!).
      5. At most `max_non_danger_expanded` (default 3) WARNING/CAUTION warnings are expanded;
         remaining lower-severity notices are returned in `collapsed` so users do not suffer alert fatigue.
    """
    query_tag_set = set(query_operation_tags)
    model_set = {m.upper() for m in (target_models or []) if m}

    candidates: List[SafetyWarningRecord] = list(section_warnings)

    # Associate document-level global safety warnings whenever query implies a risky operation
    risky_query_tags = query_tag_set - {"general"}
    if risky_query_tags:
        for gw in global_warnings:
            gw_tags = set(gw.operation_tags or ["general"])
            if (gw_tags & risky_query_tags) or gw.severity == "DANGER" or "general" in gw_tags:
                candidates.append(gw)

    # Model filtering + legend removal + exact & near-duplicate deduplication
    seen_norm: Set[str] = set()
    filtered: List[SafetyWarningRecord] = []
    for item in candidates:
        if model_set and item.applicable_models:
            item_models = {m.upper() for m in item.applicable_models}
            if not (item_models & model_set):
                continue
        cleaned_txt = _clean_warning_text(item.text)
        if not cleaned_txt or len(cleaned_txt) < 12 or _is_safety_legend(cleaned_txt):
            continue
        norm_key = re.sub(r"[\s，。、：:！!；;【】\[\]()（）|◆●]", "", cleaned_txt).lower()
        if not norm_key or norm_key in seen_norm:
            continue
        if any(
            existing.doc_id
            and existing.doc_id == item.doc_id
            and existing.page_num == item.page_num
            and min(len(existing.text), len(cleaned_txt)) >= 40
            and _is_near_duplicate_text(existing.text, cleaned_txt, threshold=0.28)
            for existing in filtered
        ):
            continue
        seen_norm.add(norm_key)
        filtered.append(
            SafetyWarningRecord(
                severity=item.severity,
                text=cleaned_txt,
                operation_tags=item.operation_tags,
                applicable_models=item.applicable_models,
                source_type=item.source_type,
                doc_id=item.doc_id,
                file_name=item.file_name,
                page_num=item.page_num,
            )
        )

    filtered.sort(
        key=lambda w: (
            -SEVERITY_PRIORITY.get(w.severity, 0),
            0 if w.source_type == "section" else 1,
            w.page_num,
        )
    )

    expanded: List[Dict[str, Any]] = []
    collapsed: List[Dict[str, Any]] = []
    non_danger_count = 0

    for item in filtered:
        if item.severity == "DANGER":
            # DANGER notices are NEVER collapsed!
            expanded.append(item.to_dict())
        elif non_danger_count < max_non_danger_expanded:
            expanded.append(item.to_dict())
            non_danger_count += 1
        else:
            collapsed.append(item.to_dict())

    return {"expanded": expanded, "collapsed": collapsed}
