"""Abstract parser contracts and structured intermediate document representations."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class ParsedBlock:
    block_type: str  # heading | text | table | warning
    content: str
    page_num: int
    section_path: str = ""
    heading_level: int = 0
    safety_severity: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ParsedDocument:
    file_path: str
    page_count: int
    parser_name: str
    blocks: List[ParsedBlock] = field(default_factory=list)
    global_safety_warnings: List[Dict[str, Any]] = field(default_factory=list)


class BaseParser(ABC):
    """Strategy interface for local zero-egress PDF manual parsers."""

    name: str = "base"

    @abstractmethod
    def get_page_count(self, file_path: str) -> int:
        """Return total page count without parsing full document."""

    @abstractmethod
    def parse_page_range(
        self, file_path: str, page_start: int, page_end: int
    ) -> List[ParsedBlock]:
        """Parse an inclusive 1-based page range [page_start, page_end] into structured blocks."""
