"""Three-strategy electrical manual chunker with table header protection, parent caps, and block-level models.

Supported strategies (configured via DEFAULT_CHUNKING_STRATEGY or ablation runner):
  1. `structural` (default): Heading-bounded parents (<= max_parent_tokens), table-safe splitting
     with automatic header repetition, sentence-boundary children (target=320, max=450, min=80, overlap=1).
  2. `semantic_dynamic`: Structure-first protection + embedding cosine-similarity valley breakpoints
     for long prose sections (> 400 tokens).
  3. `fixed_baseline`: 500-char fixed sliding window with 50-char overlap (for baseline collection ablation).
"""

from __future__ import annotations

import math
import re
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from app.ingestion.model_matcher import ModelMatcher
from app.ingestion.parsers.base import ParsedBlock
from app.ingestion.safety_extractor import (
    SEVERITY_PRIORITY,
    SafetyWarningRecord,
    classify_safety_severity,
    detect_operation_tags,
    extract_safety_sentences,
    is_global_safety_section,
)


def estimate_tokens(text: str) -> int:
    """Conservative token estimator tuned for CJK + technical English when model tokenizer isn't loaded.

    Multilingual BPE/SentencePiece models typically use ~0.7-1.0 tokens per CJK char and ~0.35 per ASCII char.
    Using a slightly conservative count guarantees chunks never silently exceed 512 tokens.
    """
    if not text:
        return 0
    cjk = sum(1 for ch in text if "\u4e00" <= ch <= "\u9fff")
    other = len(text) - cjk
    return max(1, int(math.ceil(cjk * 1.05 + other * 0.42)))


# Sentence splitter that protects decimals (3.5kW) and electrical fault codes (E.OC1, E.04)
_SENTENCE_SPLIT_RE = re.compile(
    r"(?<=[。！？!?])\s*|(?<=[^A-Za-z0-9])\.\s+|\n+"
)


def split_sentences_safe(text: str) -> List[str]:
    """Split text into sentences without breaking `E.OC1`, `3.5kW`, or `1.2.3` codes."""
    raw = [s.strip() for s in _SENTENCE_SPLIT_RE.split(text) if s and s.strip()]
    return raw or ([text.strip()] if text.strip() else [])


def split_markdown_table_with_headers(
    table_md: str,
    max_tokens: int,
    token_counter: Callable[[str], int] = estimate_tokens,
) -> List[str]:
    """Split an oversized Markdown table by row groups while repeating the header+separator on EVERY slice."""
    lines = [ln for ln in table_md.splitlines() if ln.strip()]
    if len(lines) <= 3 or token_counter(table_md) <= max_tokens:
        return [table_md]

    header_lines = lines[:2]
    header_text = "\n".join(header_lines)
    header_tokens = token_counter(header_text)
    body_rows = lines[2:]

    slices: List[str] = []
    cur_rows: List[str] = []
    cur_tokens = header_tokens

    for row in body_rows:
        row_tokens = token_counter(row)
        if cur_rows and (cur_tokens + row_tokens > max_tokens):
            slices.append("\n".join(header_lines + cur_rows))
            cur_rows = [row]
            cur_tokens = header_tokens + row_tokens
        else:
            cur_rows.append(row)
            cur_tokens += row_tokens

    if cur_rows:
        slices.append("\n".join(header_lines + cur_rows))
    return slices


def _cosine_similarity(v1: Sequence[float], v2: Sequence[float]) -> float:
    dot = sum(a * b for a, b in zip(v1, v2))
    n1 = math.sqrt(sum(a * a for a in v1)) or 1e-12
    n2 = math.sqrt(sum(b * b for b in v2)) or 1e-12
    return dot / (n1 * n2)


@dataclass
class ChunkingResult:
    parents: List[Dict[str, Any]]
    children: List[Dict[str, Any]]
    global_safety_warnings: List[Dict[str, Any]]


class ElectricalManualChunker:
    """Produces parent_chunks (<= max_parent_tokens) & child_chunks (<= max_child_tokens <= 450)."""

    def __init__(
        self,
        strategy: str = "structural",
        max_parent_tokens: int = 900,
        target_child_tokens: int = 320,
        max_child_tokens: int = 450,
        min_child_tokens: int = 80,
        overlap_sentences: int = 1,
        token_counter: Optional[Callable[[str], int]] = None,
        embed_fn: Optional[Callable[[List[str]], List[List[float]]]] = None,
    ) -> None:
        if max_parent_tokens > 1200:
            raise ValueError("max_parent_tokens cannot exceed 1200.")
        if max_child_tokens > 450:
            raise ValueError("max_child_tokens cannot exceed 450 (leaves safety headroom under 512).")
        self.strategy = strategy
        self.max_parent_tokens = max_parent_tokens
        self.target_child_tokens = target_child_tokens
        self.max_child_tokens = max_child_tokens
        self.min_child_tokens = min_child_tokens
        self.overlap_sentences = overlap_sentences
        self.count_tokens = token_counter or estimate_tokens
        self.embed_fn = embed_fn

    def chunk_document(
        self,
        doc_id: str,
        file_name: str,
        brand: str,
        doc_models: Sequence[str],
        blocks: Sequence[ParsedBlock],
        model_matcher: Optional[ModelMatcher] = None,
    ) -> ChunkingResult:
        # Step 1: Extract document-level global safety warnings from preface/safety chapters
        global_warnings = self._extract_global_warnings(
            doc_id=doc_id,
            file_name=file_name,
            doc_models=doc_models,
            blocks=blocks,
            model_matcher=model_matcher,
        )

        if self.strategy == "fixed_baseline":
            return self._chunk_fixed_baseline(doc_id, brand, doc_models, blocks, global_warnings)

        # Step 2: Group blocks into section parents honoring max_parent_tokens hard cap
        parent_groups = self._build_parent_groups(blocks)

        parents: List[Dict[str, Any]] = []
        children: List[Dict[str, Any]] = []
        child_global_idx = 0

        for p_idx, group in enumerate(parent_groups):
            parent_id = f"{doc_id}:p:{p_idx}"
            section_path = group["section_path"]
            page_start = group["page_start"]
            page_end = group["page_end"]
            parent_content = group["content"].strip()
            if not parent_content:
                continue

            # Determine block-level applicable_models (only fallback to doc_models if section mentions none)
            applicable_models = self._resolve_block_models(
                f"{section_path}\n{parent_content}", doc_models, model_matcher
            )

            # Extract section safety warning & severity
            safety_hit = extract_safety_sentences(parent_content)
            has_warning = safety_hit is not None
            safety_sev = safety_hit[0] if safety_hit else None
            safety_text = safety_hit[1] if safety_hit else None

            # Enforce hard parent token limit (<= max_parent_tokens)
            p_tokens = self.count_tokens(parent_content)
            if p_tokens > self.max_parent_tokens:
                parent_content = self._truncate_to_token_budget(parent_content, self.max_parent_tokens)
                p_tokens = self.count_tokens(parent_content)

            parents.append(
                {
                    "parent_id": parent_id,
                    "doc_id": doc_id,
                    "chunk_index": p_idx,
                    "section_path": section_path,
                    "applicable_models": applicable_models,
                    "page_start": page_start,
                    "page_end": page_end,
                    "chunk_type": group["chunk_type"],
                    "has_safety_warning": has_warning,
                    "safety_severity": safety_sev,
                    "safety_warning_text": safety_text,
                    "token_count": min(p_tokens, self.max_parent_tokens),
                    "content": parent_content,
                    "metadata": {"brand": brand, "strategy": self.strategy},
                }
            )

            # Step 3: Split parent blocks into children (<= 450 tokens) with metadata prefix
            prefix = self._build_context_prefix(brand, applicable_models, section_path)
            prefix_tokens = self.count_tokens(prefix)
            effective_child_max = max(120, self.max_child_tokens - prefix_tokens - 8)
            effective_child_target = max(100, min(self.target_child_tokens - prefix_tokens, effective_child_max))

            child_texts = self._split_group_into_children(
                group["blocks"], effective_child_target, effective_child_max
            )

            for c_type, c_text, c_pstart, c_pend in child_texts:
                full_child = f"{prefix}\n{c_text}".strip() if prefix else c_text.strip()
                c_tokens = self.count_tokens(full_child)
                if c_tokens > self.max_child_tokens:
                    full_child = self._truncate_to_token_budget(full_child, self.max_child_tokens)
                    c_tokens = self.count_tokens(full_child)

                child_models = self._resolve_block_models(
                    f"{section_path}\n{c_text}", applicable_models, model_matcher
                )
                children.append(
                    {
                        "chunk_id": f"{doc_id}:c:{child_global_idx}",
                        "parent_id": parent_id,
                        "doc_id": doc_id,
                        "chunk_index": child_global_idx,
                        "applicable_models": child_models,
                        "page_start": c_pstart,
                        "page_end": c_pend,
                        "chunk_type": c_type,
                        "has_safety_warning": has_warning or (classify_safety_severity(c_text) is not None),
                        "token_count": min(c_tokens, self.max_child_tokens),
                        "content": full_child,
                        "metadata": {"section_path": section_path, "strategy": self.strategy},
                    }
                )
                child_global_idx += 1

        return ChunkingResult(
            parents=parents,
            children=children,
            global_safety_warnings=global_warnings,
        )

    def _extract_global_warnings(
        self,
        doc_id: str,
        file_name: str,
        doc_models: Sequence[str],
        blocks: Sequence[ParsedBlock],
        model_matcher: Optional[ModelMatcher],
    ) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        seen = set()
        for blk in blocks:
            in_global_sec = is_global_safety_section(blk.section_path) or blk.page_num <= 4
            if not in_global_sec:
                continue
            hit = extract_safety_sentences(blk.content)
            if not hit:
                continue
            sev, text = hit
            if sev not in ("DANGER", "WARNING") and not is_global_safety_section(blk.section_path):
                continue
            norm = re.sub(r"\s+", "", text).lower()
            if norm in seen:
                continue
            seen.add(norm)
            models = self._resolve_block_models(text, doc_models, model_matcher)
            rec = SafetyWarningRecord(
                severity=sev,
                text=text,
                operation_tags=detect_operation_tags(text),
                applicable_models=models,
                source_type="global_preface",
                doc_id=doc_id,
                file_name=file_name,
                page_num=blk.page_num,
            )
            results.append(rec.to_dict())
        return results

    def _build_parent_groups(self, blocks: Sequence[ParsedBlock]) -> List[Dict[str, Any]]:
        """Group parsed blocks by section heading while strictly capping each parent at max_parent_tokens."""
        groups: List[Dict[str, Any]] = []
        cur_blocks: List[ParsedBlock] = []
        cur_section = ""
        cur_tokens = 0
        carried_warning: Optional[str] = None

        def flush() -> None:
            nonlocal cur_blocks, cur_tokens
            if not cur_blocks:
                return
            types = {b.block_type for b in cur_blocks}
            if types == {"table"}:
                ctype = "table"
            elif types == {"warning"}:
                ctype = "warning"
            elif len(types) > 1:
                ctype = "mixed"
            else:
                ctype = "text"

            content = "\n\n".join(b.content for b in cur_blocks if b.content.strip())
            # If this parent was split out of a long section that opened with a warning, keep pointer
            if carried_warning and carried_warning not in content and classify_safety_severity(content) is None:
                candidate = f"{carried_warning}\n\n{content}"
                if self.count_tokens(candidate) <= self.max_parent_tokens:
                    content = candidate

            groups.append(
                {
                    "section_path": cur_section,
                    "page_start": min(b.page_num for b in cur_blocks),
                    "page_end": max(b.page_num for b in cur_blocks),
                    "chunk_type": ctype,
                    "content": content,
                    "blocks": list(cur_blocks),
                }
            )
            cur_blocks = []
            cur_tokens = 0

        for blk in blocks:
            if blk.block_type == "heading":
                flush()
                cur_section = blk.section_path or blk.content
                carried_warning = None
                continue

            if blk.section_path and blk.section_path != cur_section and cur_blocks:
                flush()
                cur_section = blk.section_path
                carried_warning = None

            if not cur_section and blk.section_path:
                cur_section = blk.section_path

            # Remember leading section warning in case the section splits across multiple parents
            if blk.block_type == "warning" or blk.safety_severity in ("DANGER", "WARNING"):
                hit = extract_safety_sentences(blk.content)
                if hit:
                    carried_warning = hit[1]

            # Handle oversized table blocks by pre-splitting with repeated Markdown headers
            expanded_blocks: List[ParsedBlock] = []
            if blk.block_type == "table" and self.count_tokens(blk.content) > self.max_parent_tokens:
                for piece in split_markdown_table_with_headers(
                    blk.content, self.max_parent_tokens - 40, self.count_tokens
                ):
                    expanded_blocks.append(
                        ParsedBlock(
                            block_type="table",
                            content=piece,
                            page_num=blk.page_num,
                            section_path=blk.section_path,
                            safety_severity=blk.safety_severity,
                        )
                    )
            else:
                expanded_blocks.append(blk)

            for eb in expanded_blocks:
                t_cnt = self.count_tokens(eb.content)
                if cur_blocks and (cur_tokens + t_cnt > self.max_parent_tokens):
                    flush()
                # If a single prose block still exceeds max_parent_tokens, split along sentences
                if t_cnt > self.max_parent_tokens and eb.block_type != "table":
                    for seg in self._split_prose_by_sentence_budget(
                        eb.content, self.max_parent_tokens - 40, self.max_parent_tokens - 10
                    ):
                        sub_blk = ParsedBlock(
                            block_type=eb.block_type,
                            content=seg,
                            page_num=eb.page_num,
                            section_path=eb.section_path,
                            safety_severity=classify_safety_severity(seg),
                        )
                        cur_blocks = [sub_blk]
                        cur_tokens = self.count_tokens(seg)
                        flush()
                else:
                    cur_blocks.append(eb)
                    cur_tokens += t_cnt

        flush()
        return groups

    def _split_group_into_children(
        self,
        blocks: Sequence[ParsedBlock],
        target_tokens: int,
        max_tokens: int,
    ) -> List[Tuple[str, str, int, int]]:
        """Produce child slices (chunk_type, text, page_start, page_end) honoring tables & strategies."""
        children: List[Tuple[str, str, int, int]] = []
        prose_buf: List[ParsedBlock] = []

        def flush_prose() -> None:
            nonlocal prose_buf
            if not prose_buf:
                return
            merged = "\n".join(b.content for b in prose_buf)
            p_start = min(b.page_num for b in prose_buf)
            p_end = max(b.page_num for b in prose_buf)
            prose_buf = []

            if self.count_tokens(merged) <= max_tokens:
                children.append(("text", merged, p_start, p_end))
                return

            if (
                self.strategy == "semantic_dynamic"
                and self.embed_fn is not None
                and self.count_tokens(merged) > 400
            ):
                segs = self._split_prose_semantic_dynamic(merged, max_tokens)
            else:
                segs = self._split_prose_by_sentence_budget(merged, target_tokens, max_tokens)

            for seg in segs:
                children.append(("text", seg, p_start, p_end))

        for blk in blocks:
            if blk.block_type == "table":
                flush_prose()
                for piece in split_markdown_table_with_headers(blk.content, max_tokens, self.count_tokens):
                    children.append(("table", piece, blk.page_num, blk.page_num))
            elif blk.block_type == "warning":
                flush_prose()
                if self.count_tokens(blk.content) <= max_tokens:
                    children.append(("warning", blk.content, blk.page_num, blk.page_num))
                else:
                    for seg in self._split_prose_by_sentence_budget(blk.content, target_tokens, max_tokens):
                        children.append(("warning", seg, blk.page_num, blk.page_num))
            else:
                prose_buf.append(blk)

        flush_prose()
        return children

    def _split_prose_by_sentence_budget(
        self, text: str, target_tokens: int, max_tokens: int
    ) -> List[str]:
        """Structural sentence-boundary aggregation with overlap_sentences=1 and hard max_tokens."""
        sentences = split_sentences_safe(text)
        chunks: List[str] = []
        buf: List[str] = []
        buf_tokens = 0

        for sent in sentences:
            s_tok = self.count_tokens(sent)
            if s_tok > max_tokens:
                if buf:
                    chunks.append(" ".join(buf))
                    buf = []
                    buf_tokens = 0
                chunks.append(self._truncate_to_token_budget(sent, max_tokens))
                continue

            if buf and (buf_tokens + s_tok > max_tokens or (buf_tokens >= target_tokens and buf_tokens + s_tok > target_tokens)):
                chunks.append(" ".join(buf))
                overlap = buf[-self.overlap_sentences :] if self.overlap_sentences > 0 else []
                # Prevent overlap from blowing max_tokens
                while overlap and self.count_tokens(" ".join(overlap)) + s_tok > max_tokens:
                    overlap = overlap[1:]
                buf = overlap + [sent]
                buf_tokens = self.count_tokens(" ".join(buf))
            else:
                buf.append(sent)
                buf_tokens += s_tok

        if buf:
            final_text = " ".join(buf)
            if chunks and self.count_tokens(final_text) < self.min_child_tokens:
                merged = chunks[-1] + " " + final_text
                if self.count_tokens(merged) <= max_tokens:
                    chunks[-1] = merged
                else:
                    chunks.append(final_text)
            else:
                chunks.append(final_text)
        return chunks

    def _split_prose_semantic_dynamic(self, text: str, max_tokens: int) -> List[str]:
        """Dynamic semantic valley splitting using sliding sentence-window embedding cosine similarity."""
        sentences = split_sentences_safe(text)
        if len(sentences) <= 3 or self.embed_fn is None:
            return self._split_prose_by_sentence_budget(text, self.target_child_tokens, max_tokens)

        # Build 2-sentence windows to smooth noisy single-sentence embeddings
        windows = [
            " ".join(sentences[max(0, i - 1) : min(len(sentences), i + 2)])
            for i in range(len(sentences))
        ]
        embeddings = self.embed_fn(windows)
        sims = [_cosine_similarity(embeddings[i], embeddings[i + 1]) for i in range(len(embeddings) - 1)]

        # Dynamic valley threshold: lowest 20th percentile similarity
        sorted_sims = sorted(sims)
        cutoff_idx = max(0, int(len(sorted_sims) * 0.20))
        valley_threshold = sorted_sims[cutoff_idx]

        chunks: List[str] = []
        buf: List[str] = [sentences[0]]
        buf_tokens = self.count_tokens(sentences[0])

        for i in range(1, len(sentences)):
            sent = sentences[i]
            s_tok = self.count_tokens(sent)
            is_valley = sims[i - 1] <= valley_threshold

            must_split = buf_tokens + s_tok > max_tokens
            semantic_split = is_valley and buf_tokens >= self.min_child_tokens

            if must_split or semantic_split:
                chunks.append(" ".join(buf))
                buf = [sent]
                buf_tokens = s_tok
            else:
                buf.append(sent)
                buf_tokens += s_tok

        if buf:
            chunks.append(" ".join(buf))
        return chunks

    def _chunk_fixed_baseline(
        self,
        doc_id: str,
        brand: str,
        doc_models: Sequence[str],
        blocks: Sequence[ParsedBlock],
        global_warnings: List[Dict[str, Any]],
    ) -> ChunkingResult:
        """Control group: fixed 500-char sliding window with 50-char overlap (for ablation only)."""
        full_parts: List[Tuple[int, str]] = [(b.page_num, b.content) for b in blocks if b.content.strip()]
        parents: List[Dict[str, Any]] = []
        children: List[Dict[str, Any]] = []

        # Flatten with page tracking
        flat_text = ""
        char_pages: List[int] = []
        for pnum, txt in full_parts:
            seg = txt + "\n"
            flat_text += seg
            char_pages.extend([pnum] * len(seg))

        window = 500
        overlap = 50
        step = window - overlap
        idx = 0
        pos = 0
        while pos < len(flat_text):
            end = min(len(flat_text), pos + window)
            piece = flat_text[pos:end].strip()
            if piece:
                p_start = char_pages[pos]
                p_end = char_pages[end - 1]
                tok = min(self.count_tokens(piece), self.max_child_tokens)
                pid = f"{doc_id}:bp:{idx}"
                cid = f"{doc_id}:bc:{idx}"
                parents.append(
                    {
                        "parent_id": pid,
                        "doc_id": doc_id,
                        "chunk_index": idx,
                        "section_path": "",
                        "applicable_models": list(doc_models),
                        "page_start": p_start,
                        "page_end": p_end,
                        "chunk_type": "text",
                        "has_safety_warning": False,
                        "safety_severity": None,
                        "safety_warning_text": None,
                        "token_count": min(tok, self.max_parent_tokens),
                        "content": piece,
                        "metadata": {"brand": brand, "strategy": "fixed_baseline"},
                    }
                )
                children.append(
                    {
                        "chunk_id": cid,
                        "parent_id": pid,
                        "doc_id": doc_id,
                        "chunk_index": idx,
                        "applicable_models": list(doc_models),
                        "page_start": p_start,
                        "page_end": p_end,
                        "chunk_type": "text",
                        "has_safety_warning": False,
                        "token_count": tok,
                        "content": piece,
                        "metadata": {"strategy": "fixed_baseline"},
                    }
                )
                idx += 1
            if end >= len(flat_text):
                break
            pos += step

        return ChunkingResult(parents=parents, children=children, global_safety_warnings=global_warnings)

    @staticmethod
    def _resolve_block_models(
        text: str,
        fallback_models: Sequence[str],
        model_matcher: Optional[ModelMatcher],
    ) -> List[str]:
        if model_matcher is not None:
            matched = model_matcher.extract_models(text)
            if matched:
                return matched
        return list(fallback_models)

    @staticmethod
    def _build_context_prefix(brand: str, models: Sequence[str], section_path: str) -> str:
        parts = [p for p in [brand, "/".join(models[:4]), section_path] if p]
        return f"[{' | '.join(parts)}]" if parts else ""

    def _truncate_to_token_budget(self, text: str, max_tokens: int) -> str:
        if self.count_tokens(text) <= max_tokens:
            return text
        lo, hi = 0, len(text)
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self.count_tokens(text[:mid]) <= max_tokens:
                lo = mid
            else:
                hi = mid - 1
        return text[:lo].rstrip()
