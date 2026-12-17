"""Sandboxed asynchronous ingestion pipeline: 50-page batch parsing with 300s per-batch timeout & reconciliation."""

from __future__ import annotations

import asyncio
import json
import logging
import multiprocessing
import os
import queue
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from app.core.config import Settings
from app.core.metrics import INGESTION_JOBS_TOTAL
from app.core.security import OutboundGuard
from app.ingestion.chunker import ElectricalManualChunker
from app.ingestion.model_matcher import ModelMatcher
from app.ingestion.multimodal import (
    DisabledVlmProvider,
    NoopOcrProvider,
    build_ocr_provider,
    build_vlm_provider,
    resolve_page_three_tier,
    should_trigger_ocr,
)
from app.ingestion.normalizer import inspect_pdf_and_clean_blocks
from app.ingestion.parsers.base import ParsedBlock
from app.ingestion.parsers.docling_parser import get_parser
from app.ingestion.tokenizer import ElectricalTokenizer
from app.retrieval.model_client import ModelServiceClient
from app.storage.postgres import PostgresRepository
from app.storage.qdrant_store import QdrantHybridStore

logger = logging.getLogger(__name__)


def _parse_batch_in_subprocess(
    file_path: str, engine: str, page_start: int, page_end: int, out_queue: Any
) -> None:
    """Subprocess entry point isolating untrusted PDF parsing with OS memory/timeout boundaries."""
    try:
        parser = get_parser(engine)
        blocks = parser.parse_page_range(file_path, page_start, page_end)
        serialized = [
            {
                "block_type": b.block_type,
                "content": b.content,
                "page_num": b.page_num,
                "section_path": b.section_path,
                "heading_level": b.heading_level,
                "safety_severity": b.safety_severity,
                "metadata": b.metadata,
            }
            for b in blocks
        ]
        out_queue.put(("ok", serialized))
    except Exception as exc:  # pragma: no cover
        out_queue.put(("err", repr(exc)))


def parse_pdf_batch_isolated(
    file_path: str, engine: str, page_start: int, page_end: int, timeout_sec: int = 300
) -> List[ParsedBlock]:
    """Run a 50-page PDF batch inside a killable subprocess with hard per-batch timeout."""
    ctx = multiprocessing.get_context("spawn")
    q: Any = ctx.Queue()
    proc = ctx.Process(
        target=_parse_batch_in_subprocess,
        args=(file_path, engine, page_start, page_end, q),
        daemon=True,
    )
    proc.start()
    deadline = time.monotonic() + float(timeout_sec)
    result_item: Optional[tuple] = None
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            # Drain queue BEFORE joining to avoid Linux >64KB pipe buffer deadlock
            result_item = q.get(timeout=min(0.5, remaining))
            break
        except queue.Empty:
            if not proc.is_alive():
                try:
                    result_item = q.get_nowait()
                except queue.Empty:
                    result_item = None
                break

    if result_item is None:
        if proc.is_alive():
            proc.terminate()
            proc.join(timeout=5)
            if proc.is_alive():
                proc.kill()
            raise TimeoutError(
                f"PDF batch [{page_start}-{page_end}] exceeded {timeout_sec}s hard sandbox timeout."
            )
        proc.join(timeout=5)
        raise RuntimeError(
            f"PDF batch [{page_start}-{page_end}] exited unexpectedly (code={proc.exitcode})."
        )

    proc.join(timeout=5)
    if proc.is_alive():
        proc.terminate()
        proc.join(timeout=2)
        if proc.is_alive():
            proc.kill()
    status, payload = result_item
    if status != "ok":
        raise RuntimeError(f"PDF batch [{page_start}-{page_end}] parse error: {payload}")
    return [ParsedBlock(**item) for item in payload]


class IngestionPipeline:
    """Executes end-to-end document ingestion, PG-to-Qdrant reindexing, and reconciliation."""

    def __init__(
        self,
        settings: Settings,
        pg: PostgresRepository,
        qdrant: QdrantHybridStore,
        model_client: ModelServiceClient,
    ) -> None:
        self.settings = settings
        self.pg = pg
        self.qdrant = qdrant
        self.model_client = model_client
        self.tokenizer = ElectricalTokenizer()

    async def process_job(self, job: Dict[str, Any]) -> None:
        job_id = job["job_id"]
        doc_id = job["doc_id"]
        job_type = job["job_type"]
        target_collection = job["target_collection"]

        try:
            if job_type == "reindex":
                await self._reindex_from_pg(job_id, doc_id, target_collection)
                return

            # Load document metadata
            assert self.pg.pool is not None
            async with self.pg.pool.connection() as conn:
                async with conn.cursor() as cur:
                    await cur.execute("SELECT * FROM documents WHERE doc_id = %s", (doc_id,))
                    doc = await cur.fetchone()
                    if not doc:
                        raise ValueError(f"Document {doc_id} not found.")
                    await cur.execute(
                        "UPDATE documents SET status = 'parsing', updated_at = NOW() WHERE doc_id = %s",
                        (doc_id,),
                    )
                await conn.commit()

            file_path = doc["file_path"]
            parser = get_parser(doc["parser_used"])
            total_pages = await asyncio.to_thread(parser.get_page_count, file_path)
            if total_pages <= 0:
                raise ValueError("PDF 页数为 0，无法解析。")

            # Step 1: Parse in 50-page batches (each gets its own 300s hard timeout!)
            batch_size = self.settings.pdf_page_batch_size
            all_blocks: List[ParsedBlock] = []
            for p_start in range(1, total_pages + 1, batch_size):
                p_end = min(total_pages, p_start + batch_size - 1)
                await self.pg.update_job_progress(
                    job_id,
                    stage=f"parsing_pages_{p_start}_{p_end}",
                    progress_pct=min(55, int((p_start - 1) / max(1, total_pages) * 55)),
                )
                batch_blocks = await asyncio.to_thread(
                    parse_pdf_batch_isolated,
                    file_path,
                    doc["parser_used"],
                    p_start,
                    p_end,
                    self.settings.pdf_batch_timeout_sec,
                )
                all_blocks.extend(batch_blocks)
                await self.pg.update_job_progress(
                    job_id,
                    stage=f"parsed_up_to_{p_end}",
                    progress_pct=min(60, int(p_end / max(1, total_pages) * 60)),
                    last_completed_page=p_end,
                )

            # Step 1.5 (V2): Extract printed page labels + diagram_pages & clean cross-page headers/footers
            await self.pg.update_job_progress(job_id, stage="normalizing_pages", progress_pct=62)
            all_blocks, page_label_map, diagram_pages = await asyncio.to_thread(
                inspect_pdf_and_clean_blocks,
                file_path,
                all_blocks,
            )
            from psycopg.types.json import Jsonb

            async with self.pg.pool.connection() as conn:
                async with conn.cursor() as cur:
                    await cur.execute(
                        """
                        UPDATE documents
                        SET page_label_map = %s,
                            diagram_pages = %s,
                            parser_version = 'v2.2_normalizer',
                            updated_at = NOW()
                        WHERE doc_id = %s
                        """,
                        (Jsonb(page_label_map), diagram_pages, doc_id),
                    )
                await conn.commit()

            # Step 1.6 (V2.2): 3-tier fallback (PDF native -> CPU OCR -> VLM) ONLY for sparse/scanned pages
            if self.settings.enable_ocr_fallback or self.settings.enable_offline_vlm_caption:
                guard = OutboundGuard.from_settings(self.settings)
                ocr_prov = build_ocr_provider(self.settings, guard)
                vlm_prov = build_vlm_provider(self.settings, guard)
                if not (isinstance(ocr_prov, NoopOcrProvider) and isinstance(vlm_prov, DisabledVlmProvider)):
                    text_by_page: Dict[int, str] = {}
                    for blk in all_blocks:
                        pno = int(getattr(blk, "page_num", 0) or 0)
                        if pno > 0:
                            text_by_page[pno] = (text_by_page.get(pno, "") + "\n" + str(getattr(blk, "content", ""))).strip()
                    sparse_pages = [
                        p for p in range(1, total_pages + 1)
                        if should_trigger_ocr(text_by_page.get(p, ""), self.settings.ocr_min_native_chars)
                    ]
                    if sparse_pages:
                        from app.preview.renderer import render_pdf_page_sync

                        def _render_for_fallback(pno: int, dpi: int) -> bytes:
                            b, _ = render_pdf_page_sync(
                                pdf_path=file_path,
                                pdf_page_index=pno,
                                dpi=dpi,
                                output_format="jpeg",
                            )
                            return b

                        ocr_cache: Dict[str, Any] = {}
                        for sp in sparse_pages[:40]:
                            tier_res = await resolve_page_three_tier(
                                page_num=sp,
                                native_text=text_by_page.get(sp, ""),
                                render_image_fn=_render_for_fallback,
                                ocr_provider=ocr_prov,
                                vlm_provider=vlm_prov,
                                doc_id=doc_id,
                                min_native_chars=self.settings.ocr_min_native_chars,
                                ocr_confidence_threshold=self.settings.ocr_confidence_threshold,
                                ocr_cache=ocr_cache,
                            )
                            if tier_res.text and tier_res.tier_used != "pdf_native":
                                all_blocks.append(
                                    ParsedBlock(
                                        block_type="text",
                                        content=tier_res.text,
                                        page_num=sp,
                                        section_path=f"第{sp}页（{tier_res.tier_used}）",
                                    )
                                )

            # Step 2: Load device model dict & chunk document
            await self.pg.update_job_progress(job_id, stage="chunking", progress_pct=65)
            dict_rows = await self.pg.list_device_models_dict()
            matcher = ModelMatcher.from_dict_rows(dict_rows)

            chunker = ElectricalManualChunker(
                strategy=doc["chunking_strategy"],
                max_parent_tokens=self.settings.max_parent_tokens,
            )
            chunk_result = await asyncio.to_thread(
                chunker.chunk_document,
                doc_id,
                doc["file_name"],
                doc["brand"],
                doc["device_models"],
                all_blocks,
                matcher,
            )

            # Verify child token counts against actual Embedding model tokenizer (<= 512 safety check)
            if chunk_result.children:
                child_texts = [c["content"] for c in chunk_result.children]
                exact_counts = await self.model_client.count_tokens(child_texts, input_type="passage")
                for c, cnt in zip(chunk_result.children, exact_counts):
                    if cnt > 480:
                        # Hard safety trim to guarantee zero silent 512-token truncation
                        ratio = 450.0 / cnt
                        c["content"] = c["content"][: max(100, int(len(c["content"]) * ratio))]
                        c["token_count"] = 450
                    else:
                        c["token_count"] = min(cnt, 450)

            # Step 3: Transition to indexing, compute dense + electrical sparse vectors & upsert Qdrant
            async with self.pg.pool.connection() as conn:
                async with conn.cursor() as cur:
                    await cur.execute(
                        "UPDATE documents SET status = 'indexing', updated_at = NOW() WHERE doc_id = %s",
                        (doc_id,),
                    )
                await conn.commit()

            await self.pg.update_job_progress(job_id, stage="embedding_and_indexing", progress_pct=78)
            await self._embed_and_upsert_qdrant(
                target_collection=target_collection,
                doc_id=doc_id,
                brand=doc["brand"],
                children=chunk_result.children,
            )

            # Step 4: Persist parent_chunks + child_chunks & atomically activate version in PG
            await self.pg.update_job_progress(job_id, stage="activating", progress_pct=92)
            await self.pg.save_chunks_and_activate_document(
                doc_id=doc_id,
                doc_family_id=doc["doc_family_id"],
                page_count=total_pages,
                global_safety_warnings=chunk_result.global_safety_warnings,
                parents=chunk_result.parents,
                children=chunk_result.children,
            )

            await self.pg.update_job_progress(
                job_id, stage="completed", progress_pct=100, status="completed"
            )
            INGESTION_JOBS_TOTAL.labels(status="ready").inc()
            logger.info(
                "Document ingested successfully (doc_id=%s, pages=%d, chunks=%d)",
                doc_id,
                total_pages,
                len(chunk_result.children),
                extra={"action": "ingest_complete"},
            )
        except Exception as exc:
            logger.exception("Ingestion job failed: %s", exc)
            next_status = "dead_letter" if job["attempts"] >= job["max_attempts"] else "failed"
            await self.pg.update_job_progress(
                job_id,
                stage="failed",
                progress_pct=job.get("progress_pct", 0),
                status=next_status,
                error_message=str(exc)[:1000],
            )
            assert self.pg.pool is not None
            async with self.pg.pool.connection() as conn:
                async with conn.cursor() as cur:
                    await cur.execute(
                        "UPDATE documents SET status = 'failed', updated_at = NOW() WHERE doc_id = %s",
                        (doc_id,),
                    )
                await conn.commit()
            INGESTION_JOBS_TOTAL.labels(status=next_status).inc()

    async def _embed_and_upsert_qdrant(
        self,
        target_collection: str,
        doc_id: str,
        brand: str,
        children: Sequence[Dict[str, Any]],
    ) -> None:
        if not children:
            return
        dense_vectors: List[List[float]] = []
        sparse_vectors = []
        batch_size = 32
        for i in range(0, len(children), batch_size):
            batch = children[i : i + batch_size]
            texts = [c["content"] for c in batch]
            vecs = await self.model_client.embed(texts, input_type="passage")
            dense_vectors.extend(vecs)
            for t in texts:
                sparse_vectors.append(self.tokenizer.encode_sparse(t))

        await self.qdrant.delete_by_doc_id(target_collection, doc_id)
        await self.qdrant.upsert_chunks(
            collection_or_alias=target_collection,
            doc_id=doc_id,
            brand=brand,
            chunks=children,
            dense_vectors=dense_vectors,
            sparse_vectors=sparse_vectors,
        )

    async def _reindex_from_pg(self, job_id: str, doc_id: str, target_collection: str) -> None:
        """Rebuild Qdrant points directly from PostgreSQL child_chunks without re-parsing PDF."""
        assert self.pg.pool is not None
        async with self.pg.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT brand FROM documents WHERE doc_id = %s", (doc_id,))
                doc = await cur.fetchone()
                await cur.execute(
                    "SELECT * FROM child_chunks WHERE doc_id = %s ORDER BY chunk_index ASC",
                    (doc_id,),
                )
                children = [dict(r) for r in await cur.fetchall()]
        if doc and children:
            await self._embed_and_upsert_qdrant(target_collection, doc_id, doc["brand"], children)
        await self.pg.update_job_progress(job_id, stage="reindexed", progress_pct=100, status="completed")

    async def reconcile_and_purge(self) -> Dict[str, int]:
        """Periodic reconciler: clean soft-deleted Qdrant points & purge tombstones past 180-day retention."""
        cleaned_qdrant = 0
        purged_docs = 0
        assert self.pg.pool is not None
        async with self.pg.pool.connection() as conn:
            async with conn.cursor() as cur:
                # 1. Ensure all soft_deleted docs have zero residual points in Qdrant
                await cur.execute("SELECT doc_id FROM documents WHERE status = 'soft_deleted'")
                soft_deleted = [r["doc_id"] for r in await cur.fetchall()]
                for did in soft_deleted:
                    await self.qdrant.delete_by_doc_id(self.settings.qdrant_prod_alias, did)
                    cleaned_qdrant += 1

                # 2. Physically purge tombstones past their 180-day purge_after date
                await cur.execute(
                    """
                    SELECT doc_id, file_path FROM documents
                    WHERE status = 'soft_deleted' AND purge_after <= NOW()
                    """
                )
                due_purge = await cur.fetchall()
                for row in due_purge:
                    fpath = Path(row["file_path"])
                    if fpath.exists():
                        try:
                            os.remove(fpath)
                        except OSError:
                            logger.warning("Failed to remove expired PDF file: %s", fpath)
                    await cur.execute("DELETE FROM parent_chunks WHERE doc_id = %s", (row["doc_id"],))
                    await cur.execute(
                        "UPDATE documents SET status = 'purged', updated_at = NOW() WHERE doc_id = %s",
                        (row["doc_id"],),
                    )
                    purged_docs += 1
            await conn.commit()

        return {"cleaned_qdrant": cleaned_qdrant, "purged_docs": purged_docs}
