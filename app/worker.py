"""Standalone sandboxed background worker consuming PostgreSQL SKIP LOCKED ingestion queue."""

from __future__ import annotations

import asyncio
import logging
import os
import signal
import socket
import time

from app.core.config import get_settings
from app.core.metrics import configure_logging
from app.core.security import FieldCipher, OutboundGuard
from app.ingestion.pipeline import IngestionPipeline
from app.retrieval.model_client import ModelServiceClient
from app.storage.postgres import PostgresRepository
from app.storage.qdrant_store import QdrantHybridStore

logger = logging.getLogger(__name__)


async def run_worker() -> None:
    settings = get_settings()
    configure_logging()
    worker_id = f"{socket.gethostname()}:{os.getpid()}"
    logger.info("Starting sandboxed rag-worker (%s)", worker_id)

    guard = OutboundGuard.from_settings(settings)
    cipher = FieldCipher.from_settings(settings)
    pg = PostgresRepository(settings, cipher)
    qdrant = QdrantHybridStore(settings, guard)
    model_client = ModelServiceClient(settings, guard)

    await pg.open()
    await qdrant.open()
    await qdrant.ensure_collection_and_alias(settings.qdrant_prod_alias)
    await qdrant.ensure_collection_and_alias(settings.qdrant_baseline_alias)

    pipeline = IngestionPipeline(settings, pg, qdrant, model_client)
    stop_event = asyncio.Event()

    def _handle_stop(*_: object) -> None:
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            asyncio.get_running_loop().add_signal_handler(sig, _handle_stop)
        except NotImplementedError:  # Windows event loop
            pass

    last_reconcile = 0.0
    try:
        while not stop_event.is_set():
            job = await pg.claim_next_ingestion_job(worker_id=worker_id, visibility_timeout_minutes=10)
            if job is not None:
                await pipeline.process_job(job)
                continue

            # Run reconciler every 10 minutes while idle
            now = time.monotonic()
            if now - last_reconcile >= 600:
                stats = await pipeline.reconcile_and_purge()
                logger.info("Reconciler sweep completed: %s", stats)
                last_reconcile = now

            try:
                await asyncio.wait_for(stop_event.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                pass
    finally:
        await model_client.close()
        await qdrant.close()
        await pg.close()
        logger.info("rag-worker stopped cleanly.")


if __name__ == "__main__":
    asyncio.run(run_worker())
