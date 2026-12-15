"""MIT/Apache-2.0 licensed PDF parser using pdfplumber + pypdfium2 (zero AGPL PyMuPDF)."""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

from app.ingestion.parsers.base import BaseParser, ParsedBlock
from app.ingestion.safety_extractor import classify_safety_severity

_HEADING_PATTERNS: List[Tuple[int, re.Pattern[str]]] = [
    (1, re.compile(r"^(?:第[一二三四五六七八九十\d]+章|Chapter\s+\d+|\d+\s+[^\d.\s].{1,45})$", re.IGNORECASE)),
    (2, re.compile(r"^(?:\d+\.\d+\s+\S.{1,55})$")),
    (3, re.compile(r"^(?:\d+\.\d+\.\d+\s+\S.{1,55})$")),
    (1, re.compile(r"^(?:安全须知|安全注意事项|安全警示|故障诊断|技术规格|参数表|接线说明|产品概述)$")),
]


_TOC_LINE_RE = re.compile(r"[\.·…•]{4,}\s*\d+\s*$")


def _is_toc_page(lines: List[str]) -> bool:
    """Detect Table-of-Contents pages (dotted leaders + page numbers) so TOC never pollutes search."""
    non_empty = [ln.strip() for ln in lines if ln.strip()]
    if len(non_empty) < 4:
        return False
    toc_hits = sum(1 for ln in non_empty if _TOC_LINE_RE.search(ln))
    return (toc_hits / len(non_empty)) >= 0.35


def _detect_heading(line: str) -> int:
    s = line.strip()
    if not s or len(s) > 65 or _TOC_LINE_RE.search(s) or s.endswith(("。", ".", "；", ";", "，", ",")):
        return 0
    for level, pat in _HEADING_PATTERNS:
        if pat.match(s):
            return level
    return 0


def _table_to_markdown(rows: List[List[Optional[str]]]) -> str:
    cleaned: List[List[str]] = []
    for row in rows:
        cells = [" ".join((c or "").split()).replace("|", "\\|") for c in row]
        if any(cells):
            cleaned.append(cells)
    if not cleaned:
        return ""
    col_count = max(len(r) for r in cleaned)
    padded = [r + [""] * (col_count - len(r)) for r in cleaned]
    header = "| " + " | ".join(padded[0]) + " |"
    sep = "| " + " | ".join(["---"] * col_count) + " |"
    body = ["| " + " | ".join(r) + " |" for r in padded[1:]]
    return "\n".join([header, sep] + body)


class PdfPlumberParser(BaseParser):
    """Lightweight MIT-licensed PDF parser with table-to-Markdown conversion & page-range batching."""

    name = "pdfplumber"

    def get_page_count(self, file_path: str) -> int:
        try:
            import pypdfium2 as pdfium

            doc = pdfium.PdfDocument(file_path)
            try:
                return len(doc)
            finally:
                doc.close()
        except ImportError:
            import pdfplumber

            with pdfplumber.open(file_path) as pdf:
                return len(pdf.pages)

    def parse_page_range(
        self, file_path: str, page_start: int, page_end: int
    ) -> List[ParsedBlock]:
        import pdfplumber

        blocks: List[ParsedBlock] = []
        heading_stack: List[Tuple[int, str]] = []

        with pdfplumber.open(file_path) as pdf:
            total = len(pdf.pages)
            p_start = max(1, page_start)
            p_end = min(total, page_end)

            for page_idx in range(p_start - 1, p_end):
                page_num = page_idx + 1
                page = pdf.pages[page_idx]

                # 1. Extract full page text first to detect & skip Table-of-Contents pages
                full_text = page.extract_text(layout=False) or ""
                if _is_toc_page(full_text.splitlines()):
                    continue

                # 2. Extract tables and filter table bboxes out of prose text to avoid duplicate text+table chunks!
                # Guard against CAD wiring-diagram pages with >1500 vector lines (O(N^2) line intersection stall).
                vector_edge_count = len(page.lines) + len(page.rects)
                table_bboxes = []
                table_md_list: List[str] = []
                if vector_edge_count <= 1500:
                    found_tables = page.find_tables() or []
                    for tbl in found_tables:
                        md = _table_to_markdown(tbl.extract() or [])
                        if md:
                            table_md_list.append(md)
                            table_bboxes.append(tbl.bbox)

                if table_bboxes:
                    def _outside_tables(obj: dict) -> bool:
                        x0 = obj.get("x0", 0)
                        top = obj.get("top", 0)
                        for bx0, btop, bx1, bbottom in table_bboxes:
                            if bx0 - 1 <= x0 <= bx1 + 1 and btop - 1 <= top <= bbottom + 1:
                                return False
                        return True

                    prose_text = page.filter(_outside_tables).extract_text(layout=False) or ""
                else:
                    prose_text = full_text
                raw_lines = prose_text.splitlines()

                current_section = " > ".join(h[1] for h in heading_stack)
                para_buf: List[str] = []

                def flush_para() -> None:
                    nonlocal para_buf
                    if not para_buf:
                        return
                    merged = "\n".join(para_buf).strip()
                    para_buf = []
                    if not merged:
                        return
                    sev = classify_safety_severity(merged)
                    blocks.append(
                        ParsedBlock(
                            block_type="warning" if sev in ("DANGER", "WARNING") else "text",
                            content=merged,
                            page_num=page_num,
                            section_path=current_section,
                            safety_severity=sev,
                        )
                    )

                for raw_line in raw_lines:
                    line = raw_line.strip()
                    if not line or _TOC_LINE_RE.search(line):
                        flush_para()
                        continue
                    h_level = _detect_heading(line)
                    if h_level > 0:
                        flush_para()
                        heading_stack = [h for h in heading_stack if h[0] < h_level]
                        heading_stack.append((h_level, line))
                        current_section = " > ".join(h[1] for h in heading_stack)
                        blocks.append(
                            ParsedBlock(
                                block_type="heading",
                                content=line,
                                page_num=page_num,
                                section_path=current_section,
                                heading_level=h_level,
                            )
                        )
                    else:
                        para_buf.append(line)
                flush_para()

                for md_tbl in table_md_list:
                    blocks.append(
                        ParsedBlock(
                            block_type="table",
                            content=md_tbl,
                            page_num=page_num,
                            section_path=current_section,
                            safety_severity=classify_safety_severity(md_tbl),
                        )
                    )

        return blocks
