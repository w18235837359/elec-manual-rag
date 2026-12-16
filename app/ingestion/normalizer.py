"""V2.0 Step A+B PDF normalizer: printed page labels, has_diagram detection & dual-immune header/footer cleaner.

Strict pipeline order per PRD_v2.md (rev 2.6) §4.2:
  1. Step A: Extract printed page labels (/PageLabels or bottom-12% regex) & diagram_pages BEFORE denoising.
  2. Step B: Cross-page repeated header/footer removal ONLY in top 12% & bottom 12% bands, with:
     - Immunity 1: Lines inside table bboxes (protects cross-page continued table headers).
     - Immunity 2: Lines matching V1 `classify_safety_severity()` (protects DANGER/WARNING/CAUTION).
     - 1D greedy coordinate clustering (<= 5.0 pt tolerance) + digit normalization (<NUM>).
     - Two-level grouping: global odd/even pages + level-1 chapter segments (fallback to odd/even if no H1).
     - Short docs (< 10 pages) skip automatic statistical denoising.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

from app.ingestion.safety_extractor import classify_safety_severity

_PAGE_NUM_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"^[-—–·\s]*第\s*(\d{1,4})\s*页[-—–·\s]*$"),
    re.compile(r"^[-—–·\s]*P\.?\s*(\d{1,4})[-—–·\s]*$", re.IGNORECASE),
    re.compile(r"^[-—–·\s]*(\d{1,4})\s*/\s*\d{1,4}[-—–·\s]*$"),
    re.compile(r"^[-—–·\s]+(\d{1,4})[-—–·\s]+$"),
    re.compile(r"^(\d{1,4})$"),
)

_DIGIT_NORM_RE = re.compile(r"\d+")


@dataclass
class PositionedLine:
    page_num: int  # 1-based PDF physical page index
    text: str
    top: float
    bottom: float
    page_height: float
    in_table_bbox: bool = False
    chapter_h1: str = ""
    docling_hint: str = ""  # optional "page-header" | "page-footer"


@dataclass
class PageInspectionMeta:
    page_num: int
    page_height: float
    vector_edge_count: int = 0
    large_bitmap_count: int = 0  # bitmaps with width >= 150pt AND height >= 150pt
    native_page_label: Optional[str] = None
    lines: List[PositionedLine] = field(default_factory=list)


def normalize_digits_for_repeat(text: str) -> str:
    """Normalize numbers to <NUM> and collapse whitespace so page numbers match across pages."""
    s = " ".join((text or "").strip().split())
    return _DIGIT_NORM_RE.sub("<NUM>", s).lower()


def extract_printed_page_label(text: str) -> Optional[str]:
    """Recognize standalone printed page numbers in the bottom 12% band."""
    s = (text or "").strip()
    if not s or len(s) > 24:
        return None
    for pat in _PAGE_NUM_PATTERNS:
        m = pat.match(s)
        if m:
            return f"P.{int(m.group(1))}"
    return None


def is_in_top_or_bottom_band(line: PositionedLine, band_ratio: float = 0.12) -> bool:
    if line.page_height <= 0:
        return False
    top_limit = line.page_height * band_ratio
    bottom_limit = line.page_height * (1.0 - band_ratio)
    return line.top <= top_limit or line.bottom >= bottom_limit


def is_in_bottom_band(line: PositionedLine, band_ratio: float = 0.12) -> bool:
    if line.page_height <= 0:
        return False
    return line.bottom >= line.page_height * (1.0 - band_ratio)


def extract_page_labels_and_diagrams(
    pages: Sequence[PageInspectionMeta],
    vector_edge_threshold: int = 1500,
) -> Tuple[Dict[str, str], List[int]]:
    """Step A: Extract physical->printed page_label_map & deterministic diagram_pages BEFORE denoising."""
    page_label_map: Dict[str, str] = {}
    diagram_pages: List[int] = []

    for page in pages:
        if page.vector_edge_count > vector_edge_threshold or page.large_bitmap_count >= 1:
            diagram_pages.append(page.page_num)

        if page.native_page_label:
            lbl = page.native_page_label.strip()
            page_label_map[str(page.page_num)] = lbl if lbl.upper().startswith("P.") else f"P.{lbl}"
            continue

        # Fallback: inspect bottom 12% band lines for standalone printed page numbers
        for ln in reversed(page.lines):
            if ln.in_table_bbox:
                continue
            if is_in_bottom_band(ln):
                lbl = extract_printed_page_label(ln.text)
                if lbl:
                    page_label_map[str(page.page_num)] = lbl
                    break

    return page_label_map, diagram_pages


def cluster_1d_coordinates(values: Sequence[float], tolerance_pt: float = 5.0) -> Dict[int, int]:
    """1D greedy clustering: sort coordinates and merge adjacent items within tolerance_pt."""
    if not values:
        return {}
    indexed = sorted(enumerate(values), key=lambda x: x[1])
    assignment: Dict[int, int] = {}
    cluster_id = 0
    prev_val = indexed[0][1]
    for orig_idx, val in indexed:
        if val - prev_val > tolerance_pt:
            cluster_id += 1
        assignment[orig_idx] = cluster_id
        prev_val = val
    return assignment


class HeaderFooterCleaner:
    """Dual-immune cross-page repeated header/footer denoiser (Docling & pdfplumber shared)."""

    def __init__(
        self,
        min_doc_pages: int = 10,
        min_group_pages: int = 5,
        repeat_ratio: float = 0.60,
        band_ratio: float = 0.12,
        coord_tolerance_pt: float = 5.0,
    ) -> None:
        self.min_doc_pages = min_doc_pages
        self.min_group_pages = min_group_pages
        self.repeat_ratio = repeat_ratio
        self.band_ratio = band_ratio
        self.coord_tolerance_pt = coord_tolerance_pt

    def _is_immune(self, line: PositionedLine) -> bool:
        # Immunity 1: Inside table bbox (protects continued table headers)
        if line.in_table_bbox:
            return True
        # Immunity 2: Matches V1 safety warning regex (DANGER / WARNING / CAUTION / 注意 / 高压 / 放电)
        if classify_safety_severity(line.text) is not None:
            return True
        return False

    def detect_noise_line_indices(self, pages: Sequence[PageInspectionMeta]) -> Set[Tuple[int, int]]:
        """Return set of (page_num, line_idx) to remove as repeated headers/footers."""
        if len(pages) < self.min_doc_pages:
            return set()

        # Collect candidate lines strictly within top/bottom 12% bands that are NOT immune
        candidates: List[Tuple[int, int, PositionedLine, str]] = []
        for page in pages:
            for idx, ln in enumerate(page.lines):
                if self._is_immune(ln):
                    continue
                if not is_in_top_or_bottom_band(ln, self.band_ratio) and ln.docling_hint not in (
                    "page-header",
                    "page-footer",
                ):
                    continue
                norm = normalize_digits_for_repeat(ln.text)
                if not norm:
                    continue
                candidates.append((page.page_num, idx, ln, norm))

        if not candidates:
            return set()

        # Assign 1D coordinate clusters across candidate top positions (fixes hard-bucketing edge splits!)
        cluster_map = cluster_1d_coordinates([c[2].top for c in candidates], self.coord_tolerance_pt)

        # Build two-level groups:
        # 1) Global odd/even page groups
        odd_pages = {p.page_num for p in pages if p.page_num % 2 == 1}
        even_pages = {p.page_num for p in pages if p.page_num % 2 == 0}
        groups: List[Set[int]] = [odd_pages, even_pages]

        # 2) Level-1 chapter segments (if headings exist; automatically falls back to odd/even if none)
        chapter_pages: Dict[str, Set[int]] = {}
        for page in pages:
            h1 = next((ln.chapter_h1 for ln in page.lines if ln.chapter_h1), "")
            if h1:
                chapter_pages.setdefault(h1, set()).add(page.page_num)
        for ch_set in chapter_pages.values():
            if len(ch_set) >= self.min_group_pages:
                groups.append(ch_set)

        to_remove: Set[Tuple[int, int]] = set()
        for grp in groups:
            if len(grp) < self.min_group_pages:
                continue
            # Count distinct pages in this group per (cluster_id, normalized_text)
            bucket_pages: Dict[Tuple[int, str], Set[int]] = {}
            bucket_items: Dict[Tuple[int, str], List[Tuple[int, int]]] = {}
            for cand_i, (pnum, lidx, _, norm) in enumerate(candidates):
                if pnum not in grp:
                    continue
                key = (cluster_map[cand_i], norm)
                bucket_pages.setdefault(key, set()).add(pnum)
                bucket_items.setdefault(key, []).append((pnum, lidx))

            for key, pset in bucket_pages.items():
                if (len(pset) / len(grp)) >= self.repeat_ratio:
                    for item in bucket_items[key]:
                        to_remove.add(item)

        return to_remove
