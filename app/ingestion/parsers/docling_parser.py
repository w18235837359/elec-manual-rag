"""Docling (MIT) layout-aware PDF parser with page-range slicing and PdfPlumber fallback."""

from __future__ import annotations

import logging
import re
from typing import List, Tuple

from app.ingestion.parsers.base import BaseParser, ParsedBlock
from app.ingestion.parsers.pdfplumber_parser import PdfPlumberParser
from app.ingestion.safety_extractor import classify_safety_severity

logger = logging.getLogger(__name__)


class DoclingParser(BaseParser):
    """High-fidelity local layout & table parser using Docling (MIT).

    Automatically falls back to PdfPlumberParser if `docling` is not installed.
    """

    name = "docling"

    def __init__(self) -> None:
        self._fallback = PdfPlumberParser()
        self._converter = None
        try:
            from docling.document_converter import DocumentConverter

            self._converter = DocumentConverter()
        except ImportError:
            logger.info("docling not installed; DoclingParser will delegate to MIT pdfplumber fallback.")

    def get_page_count(self, file_path: str) -> int:
        return self._fallback.get_page_count(file_path)

    def parse_page_range(
        self, file_path: str, page_start: int, page_end: int
    ) -> List[ParsedBlock]:
        if self._converter is None:
            return self._fallback.parse_page_range(file_path, page_start, page_end)

        result = self._converter.convert(
            file_path,
            page_range=(page_start, page_end),
        )
        md_text = result.document.export_to_markdown()
        return self._markdown_to_blocks(md_text, default_page=page_start)

    @staticmethod
    def _markdown_to_blocks(md_text: str, default_page: int = 1) -> List[ParsedBlock]:
        blocks: List[ParsedBlock] = []
        heading_stack: List[Tuple[int, str]] = []
        current_page = default_page
        lines = md_text.splitlines()
        i = 0

        while i < len(lines):
            line = lines[i].rstrip()
            stripped = line.strip()
            if not stripped:
                i += 1
                continue

            # Optional page marker comments emitted by markdown exporters
            page_m = re.match(r"^<!--\s*page\s*[:=]?\s*(\d+)\s*-->$", stripped, re.IGNORECASE)
            if page_m:
                current_page = int(page_m.group(1))
                i += 1
                continue

            # Markdown heading
            h_m = re.match(r"^(#{1,6})\s+(.+)$", stripped)
            if h_m:
                level = len(h_m.group(1))
                title = h_m.group(2).strip()
                heading_stack = [h for h in heading_stack if h[0] < level]
                heading_stack.append((level, title))
                sec_path = " > ".join(h[1] for h in heading_stack)
                blocks.append(
                    ParsedBlock(
                        block_type="heading",
                        content=title,
                        page_num=current_page,
                        section_path=sec_path,
                        heading_level=level,
                    )
                )
                i += 1
                continue

            # Markdown table block
            if stripped.startswith("|") and i + 1 < len(lines) and re.match(r"^\|[\s:\-|]+\|$", lines[i + 1].strip()):
                tbl_lines = [stripped]
                i += 1
                while i < len(lines) and lines[i].strip().startswith("|"):
                    tbl_lines.append(lines[i].strip())
                    i += 1
                sec_path = " > ".join(h[1] for h in heading_stack)
                tbl_md = "\n".join(tbl_lines)
                blocks.append(
                    ParsedBlock(
                        block_type="table",
                        content=tbl_md,
                        page_num=current_page,
                        section_path=sec_path,
                        safety_severity=classify_safety_severity(tbl_md),
                    )
                )
                continue

            # Regular paragraph / warning block
            para_lines = [stripped]
            i += 1
            while i < len(lines):
                nxt = lines[i].strip()
                if not nxt or nxt.startswith("#") or nxt.startswith("|"):
                    break
                para_lines.append(nxt)
                i += 1
            text = "\n".join(para_lines)
            sec_path = " > ".join(h[1] for h in heading_stack)
            sev = classify_safety_severity(text)
            blocks.append(
                ParsedBlock(
                    block_type="warning" if sev in ("DANGER", "WARNING") else "text",
                    content=text,
                    page_num=current_page,
                    section_path=sec_path,
                    safety_severity=sev,
                )
            )
        return blocks


def get_parser(engine: str = "auto") -> BaseParser:
    if engine == "pdfplumber":
        return PdfPlumberParser()
    if engine == "docling":
        return DoclingParser()
    # auto: prefer Docling when installed, otherwise MIT PdfPlumber
    parser = DoclingParser()
    return parser if parser._converter is not None else PdfPlumberParser()
