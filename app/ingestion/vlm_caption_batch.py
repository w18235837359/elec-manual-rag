"""V2.2 Offline Cold-Load VLM Diagram Captioning Batch Runner (6 GB VRAM friendly).

Usage:
  # 1) Dry-run without any VLM model (inspect how many diagrams will be extracted):
  python -m app.ingestion.vlm_caption_batch --pdf /data/uploads/doc_xxx.pdf --doc-id doc_xxx --dry-run

  # 2) Run actual offline batch with PG resumable checkpointing once local Apache-2.0 VLM is ready:
  ENABLE_OFFLINE_VLM_CAPTION=true python -m app.ingestion.vlm_caption_batch --pdf ... --doc-id ... --persist
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, List, Optional, Sequence, Set, Tuple

from app.core.config import get_settings
from app.core.security import FieldCipher, OutboundGuard
from app.ingestion.multimodal import (
    DiagramCaptionResult,
    VlmCaptionProvider,
    build_vlm_provider,
)
from app.preview.renderer import detect_diagram_bboxes, render_pdf_page_sync

logger = logging.getLogger(__name__)

PersistCaptionCallback = Callable[
    [DiagramCaptionResult, Tuple[float, float, float, float]],
    Awaitable[None],
]


@dataclass(frozen=True)
class DiagramBatchSummary:
    doc_id: str
    scanned_pages: int
    detected_diagrams: int
    skipped_existing: int
    captioned_count: int
    dry_run: bool
    results: List[DiagramCaptionResult]
    indexed_count: int = 0


async def index_diagram_captions_to_qdrant(
    doc_id: str,
    pg: Any,
    qdrant: Any,
    model_client: Any,
    collection_alias: str,
) -> int:
    """Embed PG `diagram_captions (status='ready')` with dense+sparse vectors and upsert to Qdrant.

    Strictly tags `source_modality='diagram_caption'` and uses high `chunk_index` offset (>= 900000)
    so caption vectors never collide with native text chunks and stay retrieval-only.
    """
    from app.ingestion.tokenizer import ElectricalTokenizer

    rows = await pg.list_ready_diagram_captions(doc_id)
    if not rows:
        return 0

    tokenizer = ElectricalTokenizer()
    texts = [str(r["caption_text"]) for r in rows]
    dense_vecs = await model_client.embed(texts, input_type="passage")
    sparse_vecs = [tokenizer.encode_sparse(t) for t in texts]

    brand = str(rows[0].get("brand") or "")
    chunk_dicts = []
    for r in rows:
        pno = int(r["pdf_page_index"])
        didx = int(r["diagram_index"])
        chunk_dicts.append(
            {
                "chunk_id": str(r["caption_id"]),
                "parent_id": str(r.get("linked_parent_id") or f"diag_parent:{doc_id}:p{pno}"),
                "chunk_index": 900000 + pno * 100 + didx,
                "applicable_models": list(r.get("device_models") or []),
                "chunk_type": "diagram_caption",
                "source_modality": "diagram_caption",
                "page_start": pno,
                "page_end": pno,
                "has_safety_warning": False,
                "content": str(r["caption_text"]),
            }
        )

    upserted = await qdrant.upsert_chunks(
        collection_or_alias=collection_alias,
        doc_id=doc_id,
        brand=brand,
        chunks=chunk_dicts,
        dense_vectors=dense_vecs,
        sparse_vectors=sparse_vecs,
    )
    await pg.mark_diagram_captions_indexed([str(r["caption_id"]) for r in rows])
    return upserted


async def run_offline_vlm_caption_batch(
    pdf_path: str,
    doc_id: str,
    vlm_provider: VlmCaptionProvider,
    pages: Optional[Sequence[int]] = None,
    existing_keys: Optional[Set[Tuple[int, int]]] = None,
    dry_run: bool = False,
    max_diagrams: int = 200,
    bbox_detector: Callable[[str, int], List[Tuple[float, float, float, float]]] = detect_diagram_bboxes,
    crop_renderer: Optional[Callable[[str, int, int], bytes]] = None,
    on_caption_saved: Optional[PersistCaptionCallback] = None,
) -> DiagramBatchSummary:
    """Scan PDF pages for diagrams, crop them cleanly, and caption inside a single cold-load VRAM session.

    - Supports resumable execution via `existing_keys={(pdf_page_index, diagram_index)}` & `on_caption_saved`.
    - Wraps VLM inference inside `async with vlm_provider.cold_load_session()` so 6 GB VRAM is
      ALWAYS released via `unload()` even on mid-batch errors.
    """
    existing = set(existing_keys or set())
    target_pages = list(pages) if pages is not None else _list_all_pdf_pages(pdf_path)

    jobs: List[Tuple[int, int, Tuple[float, float, float, float]]] = []
    skipped = 0
    for pno in target_pages:
        boxes = bbox_detector(pdf_path, pno)
        for idx, bbox in enumerate(boxes):
            if (pno, idx) in existing:
                skipped += 1
                continue
            jobs.append((pno, idx, bbox))
            if len(jobs) >= max_diagrams:
                break
        if len(jobs) >= max_diagrams:
            break

    if dry_run or not jobs:
        return DiagramBatchSummary(
            doc_id=doc_id,
            scanned_pages=len(target_pages),
            detected_diagrams=len(jobs) + skipped,
            skipped_existing=skipped,
            captioned_count=0,
            dry_run=dry_run,
            results=[],
        )

    def _default_crop(path: str, pno: int, didx: int) -> bytes:
        img_bytes, _ = render_pdf_page_sync(
            pdf_path=path,
            pdf_page_index=pno,
            dpi=200,
            mode="diagram",
            diagram_index=didx,
            output_format="webp",
        )
        return img_bytes

    render_fn = crop_renderer or _default_crop
    results: List[DiagramCaptionResult] = []

    async with vlm_provider.cold_load_session() as vlm:
        for pno, didx, bbox in jobs:
            img_bytes = render_fn(pdf_path, pno, didx)
            cap = await vlm.caption_diagram(
                image_bytes=img_bytes,
                doc_id=doc_id,
                pdf_page_index=pno,
                diagram_index=didx,
            )
            if on_caption_saved is not None:
                await on_caption_saved(cap, bbox)
            results.append(cap)

    return DiagramBatchSummary(
        doc_id=doc_id,
        scanned_pages=len(target_pages),
        detected_diagrams=len(jobs) + skipped,
        skipped_existing=skipped,
        captioned_count=len(results),
        dry_run=False,
        results=results,
    )


def _list_all_pdf_pages(pdf_path: str) -> List[int]:
    import pypdfium2 as pdfium

    doc = pdfium.PdfDocument(pdf_path)
    try:
        return list(range(1, len(doc) + 1))
    finally:
        doc.close()


async def _run_cli(args: argparse.Namespace) -> DiagramBatchSummary:
    settings = get_settings()
    guard = OutboundGuard.from_settings(settings)
    vlm = build_vlm_provider(settings, guard)

    existing_keys: Set[Tuple[int, int]] = set()
    on_saved: Optional[PersistCaptionCallback] = None
    pg = None
    if args.persist:
        from app.storage.postgres import PostgresRepository

        pg = PostgresRepository(settings, FieldCipher.from_settings(settings))
        await pg.open()
        existing_keys = await pg.list_existing_diagram_caption_keys(args.doc_id)

        async def _save_cb(cap: DiagramCaptionResult, bbox: Tuple[float, float, float, float]) -> None:
            assert pg is not None
            await pg.upsert_diagram_caption(
                doc_id=cap.doc_id,
                pdf_page_index=cap.pdf_page_index,
                diagram_index=cap.diagram_index,
                bbox=bbox,
                caption_text=cap.caption_text,
                vlm_model=cap.vlm_model,
            )

        on_saved = _save_cb

    try:
        summary = await run_offline_vlm_caption_batch(
            pdf_path=args.pdf,
            doc_id=args.doc_id,
            vlm_provider=vlm,
            existing_keys=existing_keys,
            dry_run=args.dry_run,
            max_diagrams=args.limit,
            on_caption_saved=on_saved,
        )
        indexed_cnt = 0
        if args.index and not args.dry_run and pg is not None:
            from app.retrieval.model_client import ModelServiceClient
            from app.storage.qdrant_store import QdrantHybridStore

            qdrant = QdrantHybridStore(settings, guard)
            model_client = ModelServiceClient(settings, guard)
            await qdrant.open()
            try:
                indexed_cnt = await index_diagram_captions_to_qdrant(
                    doc_id=args.doc_id,
                    pg=pg,
                    qdrant=qdrant,
                    model_client=model_client,
                    collection_alias=settings.qdrant_prod_alias,
                )
            finally:
                await model_client.close()
                await qdrant.close()
        return DiagramBatchSummary(
            doc_id=summary.doc_id,
            scanned_pages=summary.scanned_pages,
            detected_diagrams=summary.detected_diagrams,
            skipped_existing=summary.skipped_existing,
            captioned_count=summary.captioned_count,
            dry_run=summary.dry_run,
            results=summary.results,
            indexed_count=indexed_cnt,
        )
    finally:
        if pg is not None:
            await pg.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Offline cold-load VLM diagram captioning batch tool (V2.2)")
    parser.add_argument("--pdf", required=True, help="Local path to PDF manual")
    parser.add_argument("--doc-id", required=True, help="Target document ID")
    parser.add_argument("--dry-run", action="store_true", help="Detect diagrams only without loading VLM")
    parser.add_argument("--persist", action="store_true", help="Read checkpoints & persist captions into PG diagram_captions")
    parser.add_argument("--index", action="store_true", help="Also embed & upsert ready diagram captions into Qdrant")
    parser.add_argument("--limit", type=int, default=50, help="Max diagrams to process in one batch")
    args = parser.parse_args()

    summary = asyncio.run(_run_cli(args))
    print(
        json.dumps(
            {
                "doc_id": summary.doc_id,
                "scanned_pages": summary.scanned_pages,
                "detected_diagrams": summary.detected_diagrams,
                "skipped_existing": summary.skipped_existing,
                "captioned_count": summary.captioned_count,
                "indexed_count": summary.indexed_count,
                "dry_run": summary.dry_run,
            },
            ensure_ascii=False,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
