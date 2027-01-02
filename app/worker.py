"""独立的沙盒后台工作者，消费 PostgreSQL 的 SKIP LOCKED 数据接收队列。"""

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
    await qdrant.ensure_collection_and_alias(settings.qdrant_baseline_alias) #启动和初始化 生产库和实验对照库

    pipeline = IngestionPipeline(settings, pg, qdrant, model_client)
    stop_event = asyncio.Event()

    def _handle_stop(*_: object) -> None:
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM): #注册关机信号监听
        try:
            asyncio.get_running_loop().add_signal_handler(sig, _handle_stop) #收到信号 优雅停机
        except NotImplementedError:  # Windows event loop
            pass

    last_reconcile = 0.0
    try:
        while not stop_event.is_set(): #只要不是关闭
            # 优先消费事务性 Outbox（快速清理软删向量或自愈缺失点，保证 PG <-> Qdrant 最终一致）
            outbox_job = await pg.claim_next_index_outbox_job(worker_id=worker_id, visibility_timeout_minutes=5)
            if outbox_job is not None:
                await pipeline.process_index_outbox_job(outbox_job)
                continue

            job = await pg.claim_next_ingestion_job(worker_id=worker_id, visibility_timeout_minutes=10) # 调PG库的队列抢任务 10分钟卡死回收
            if job is not None: #工作进程存在
                await pipeline.process_job(job)
                continue

            # 超过10分钟空闲清理 处理孤儿向量 保证双库一致
            now = time.monotonic()
            if now - last_reconcile >= 600:
                stats = await pipeline.reconcile_and_purge()
                logger.info("Reconciler sweep completed: %s", stats)
                last_reconcile = now
            #空闲轮询为2秒
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                pass
    finally: #不管正常还是异常
        await model_client.close()
        await qdrant.close()
        await pg.close()
        logger.info("rag-worker stopped cleanly.")


if __name__ == "__main__":
    asyncio.run(run_worker())
