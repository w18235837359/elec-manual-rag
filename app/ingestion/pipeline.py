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

# 拿文件
def _parse_batch_in_subprocess(
    file_path: str, engine: str, page_start: int, page_end: int, out_queue: Any
) -> None:
    """辅助函数 拿到文件 解析 如果有返回ok+字段列表 没有返回err+错误信息"""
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

# 批量解析(沙箱)
def parse_pdf_batch_isolated(
    file_path: str, engine: str, page_start: int, page_end: int, timeout_sec: int = 300
) -> List[ParsedBlock]:
    # 起子进程  父进程退出 子进程跟着死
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
        remaining = deadline - time.monotonic() #还剩下多少秒
        if remaining <= 0: #超过最大时间
            break
        try:
            # Drain queue BEFORE joining to avoid Linux >64KB pipe buffer deadlock
            result_item = q.get(timeout=min(0.5, remaining)) # 读队列
            break
        except queue.Empty: #队列 没有
            if not proc.is_alive(): # 子进程已经死
                try:
                    result_item = q.get_nowait() # 最后获取一次
                except queue.Empty:
                    result_item = None # 没有结果
                break

    if result_item is None: # 如果没有结果
        if proc.is_alive(): # 子进程还在
            proc.terminate() #自己退出
            proc.join(timeout=5) #等5秒
            if proc.is_alive():
                proc.kill()
            raise TimeoutError(
                f"PDF batch [{page_start}-{page_end}] exceeded {timeout_sec}s hard sandbox timeout."
            )
        proc.join(timeout=5)
        raise RuntimeError( #运行出错
            f"PDF batch [{page_start}-{page_end}] exited unexpectedly (code={proc.exitcode})."
        )

    proc.join(timeout=5)
    if proc.is_alive(): #有结果 但子进程还在
        proc.terminate()
        proc.join(timeout=2)
        if proc.is_alive():
            proc.kill()
    status, payload = result_item # 拿到辅助函数返回的状态和值
    if status != "ok":
        raise RuntimeError(f"PDF batch [{page_start}-{page_end}] parse error: {payload}")
    return [ParsedBlock(**item) for item in payload]

# 主类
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
    # 主函数
    async def process_job(self, job: Dict[str, Any]) -> None:
        job_id = job["job_id"] # 工作id
        doc_id = job["doc_id"]
        job_type = job["job_type"]
        target_collection = job["target_collection"] # 目标集合

        try:
            if job_type == "reindex": # 重建
                await self._reindex_from_pg(job_id, doc_id, target_collection)
                return

            # 读取数据库的记录
            assert self.pg.pool is not None # 连接数据池不为空
            async with self.pg.pool.connection() as conn: # 连接
                async with conn.cursor() as cur: # 游标
                    await cur.execute("SELECT * FROM documents WHERE doc_id = %s", (doc_id,))
                    doc = await cur.fetchone()
                    if not doc:
                        raise ValueError(f"Document {doc_id} not found.")
                    await cur.execute(
                        "UPDATE documents SET status = 'parsing', updated_at = NOW() WHERE doc_id = %s",
                        (doc_id,),
                    ) #更新状态为解析
                await conn.commit()

            file_path = doc["file_path"]
            parser = get_parser(doc["parser_used"])
            total_pages = await asyncio.to_thread(parser.get_page_count, file_path)
            if total_pages <= 0:
                raise ValueError("PDF 页数为 0，无法解析。")

            # Step 1:每次解析 50 页（每批都有自己的 300 秒硬超时！）
            batch_size = self.settings.pdf_page_batch_size #解析页数
            all_blocks: List[ParsedBlock] = []
            for p_start in range(1, total_pages + 1, batch_size):
                p_end = min(total_pages, p_start + batch_size - 1) # 对比总页数和解析页数
                await self.pg.update_job_progress(
                    job_id,
                    stage=f"parsing_pages_{p_start}_{p_end}",
                    progress_pct=min(55, int((p_start - 1) / max(1, total_pages) * 55)),
                ) #更新状态进度
                batch_blocks = await asyncio.to_thread( # 给到沙箱线程中
                    parse_pdf_batch_isolated,
                    file_path,
                    doc["parser_used"],
                    p_start,
                    p_end,
                    self.settings.pdf_batch_timeout_sec,
                )
                all_blocks.extend(batch_blocks) #摊开塞进去
                await self.pg.update_job_progress( # 更新工作状态
                    job_id,
                    stage=f"parsed_up_to_{p_end}",
                    progress_pct=min(60, int(p_end / max(1, total_pages) * 60)),
                    last_completed_page=p_end,
                )

            # Step 1.5 (V2): 清理页脚页眉 提取标签和页面
            await self.pg.update_job_progress(job_id, stage="normalizing_pages", progress_pct=62) #页面标准化
            all_blocks, page_label_map, diagram_pages = await asyncio.to_thread( #块 物理页-印刷页的映射 哪些页含图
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
                    )# 归一化
                await conn.commit()

            # Step 1.6 (V2.2):三级回退
            if self.settings.enable_ocr_fallback or self.settings.enable_offline_vlm_caption: #开启OCR才进行
                guard = OutboundGuard.from_settings(self.settings)
                ocr_prov = build_ocr_provider(self.settings, guard)
                vlm_prov = build_vlm_provider(self.settings, guard)
                if not (isinstance(ocr_prov, NoopOcrProvider) and isinstance(vlm_prov, DisabledVlmProvider)):# 如果空实现 跳过 否继续
                    text_by_page: Dict[int, str] = {}
                    for blk in all_blocks:
                        pno = int(getattr(blk, "page_num", 0) or 0)
                        if pno > 0:
                            text_by_page[pno] = (text_by_page.get(pno, "") + "\n" + str(getattr(blk, "content", ""))).strip() #拼接成 页码-原生文本的字典
                    sparse_pages = [
                        p for p in range(1, total_pages + 1)
                        if should_trigger_ocr(text_by_page.get(p, ""), self.settings.ocr_min_native_chars)
                    ] #找出稀疏页 如果页面文本数低于阈值 需要OCR回退的页
                    if sparse_pages:
                        from app.preview.renderer import render_pdf_page_sync

                        def _render_for_fallback(pno: int, dpi: int) -> bytes:
                            b, _ = render_pdf_page_sync(
                                pdf_path=file_path,
                                pdf_page_index=pno,
                                dpi=dpi,
                                output_format="jpeg",
                            )
                            return b # 渲染成JPEG字节

                        ocr_cache: Dict[str, Any] = {}
                        for sp in sparse_pages[:40]: #防熔断上线 最多处理40页 后续优化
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
                            ) #按照PDF 原生文本 → OCR → VLM 三级回退
                            if tier_res.text and tier_res.tier_used != "pdf_native": # 结果追加会blocks
                                all_blocks.append(
                                    ParsedBlock(
                                        block_type="text",
                                        content=tier_res.text,
                                        page_num=sp,
                                        section_path=f"第{sp}页（{tier_res.tier_used}）",
                                    )
                                )

            # Step 2: 获取型号字典和切块
            await self.pg.update_job_progress(job_id, stage="chunking", progress_pct=65) #更新切块状态
            dict_rows = await self.pg.list_device_models_dict() #拉取到设备型号字典
            matcher = ModelMatcher.from_dict_rows(dict_rows) #型号匹配器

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
            ) #执行切块 返回父子结构

            # 使用模型分词器 效验子块token
            if chunk_result.children: #如果有子块
                child_texts = [c["content"] for c in chunk_result.children]
                exact_counts = await self.model_client.count_tokens(child_texts, input_type="passage") #调用真实embedding模型的tokenizer精确数量
                for c, cnt in zip(chunk_result.children, exact_counts):
                    if cnt > 480: #如果大于480
                        # Hard safety trim to guarantee zero silent 512-token truncation
                        ratio = 450.0 / cnt #压在450
                        c["content"] = c["content"][: max(100, int(len(c["content"]) * ratio))] #至少保留100个字符
                        c["token_count"] = 450
                    else:
                        c["token_count"] = min(cnt, 450) #计数 最大450

            # Step 3: 切换到索引状态 计算稠密向量+电气稀疏向量，写入Qdrant数据库
            async with self.pg.pool.connection() as conn:
                async with conn.cursor() as cur:
                    await cur.execute(
                        "UPDATE documents SET status = 'indexing', updated_at = NOW() WHERE doc_id = %s", #更新索引状态
                        (doc_id,),
                    )
                await conn.commit()

            await self.pg.update_job_progress(job_id, stage="embedding_and_indexing", progress_pct=78)
            await self._embed_and_upsert_qdrant(
                target_collection=target_collection,
                doc_id=doc_id,
                brand=doc["brand"],
                children=chunk_result.children,
            )# 计算稠密+稀疏向量 更新到Qdrant

            # Step 4: 父子块备份+可变数据存入PostgreSQL库
            await self.pg.update_job_progress(job_id, stage="activating", progress_pct=92) #更新激活状态
            await self.pg.save_chunks_and_activate_document(
                doc_id=doc_id,
                doc_family_id=doc["doc_family_id"],
                page_count=total_pages,
                global_safety_warnings=chunk_result.global_safety_warnings,
                parents=chunk_result.parents, # 父块
                children=chunk_result.children, # 子块
            ) #写入PG库中 激活文档版本

            await self.pg.update_job_progress(
                job_id, stage="completed", progress_pct=100, status="completed" #更新完成状态
            )
            INGESTION_JOBS_TOTAL.labels(status="ready").inc() #计数器+1(监控用)
            logger.info(
                "Document ingested successfully (doc_id=%s, pages=%d, chunks=%d)",
                doc_id,
                total_pages,
                len(chunk_result.children),
                extra={"action": "ingest_complete"},
            )# 日志 提取成功
        except Exception as exc: #如果失败
            logger.exception("Ingestion job failed: %s", exc) # 记完整堆栈
            next_status = "dead_letter" if job["attempts"] >= job["max_attempts"] else "failed" #尝试次数大于最大次数 标记死信 否则重试
            await self.pg.update_job_progress(
                job_id,
                stage="failed",
                progress_pct=job.get("progress_pct", 0),
                status=next_status,
                error_message=str(exc)[:1000],
            )# 更新为失败状态 截断到1000
            assert self.pg.pool is not None
            async with self.pg.pool.connection() as conn:
                async with conn.cursor() as cur:
                    await cur.execute(
                        "UPDATE documents SET status = 'failed', updated_at = NOW() WHERE doc_id = %s",
                        (doc_id,),
                    ) #把状态改成失败
                await conn.commit()
            INGESTION_JOBS_TOTAL.labels(status=next_status).inc() #计数加一

    async def _embed_and_upsert_qdrant(
        self,
        target_collection: str,
        doc_id: str,
        brand: str,
        children: Sequence[Dict[str, Any]],
    ) -> None:
        if not children:
            return #没有子块就直接返回
        dense_vectors: List[List[float]] = []
        sparse_vectors = []
        batch_size = 32
        for i in range(0, len(children), batch_size): #每批32个
            batch = children[i : i + batch_size]
            texts = [c["content"] for c in batch]
            vecs = await self.model_client.embed(texts, input_type="passage") #得到稠密向量
            dense_vectors.extend(vecs)
            for t in texts:
                sparse_vectors.append(self.tokenizer.encode_sparse(t)) # 得到稀疏向量

        await self.qdrant.delete_by_doc_id(target_collection, doc_id) #删除之前存的旧向量 避免重复脏数据
        await self.qdrant.upsert_chunks(
            collection_or_alias=target_collection,
            doc_id=doc_id,
            brand=brand,
            chunks=children,
            dense_vectors=dense_vectors, # 稠密语义向量
            sparse_vectors=sparse_vectors, # 电气稀疏向量
        ) #写入Qdrant库

    async def _reindex_from_pg(self, job_id: str, doc_id: str, target_collection: str) -> None:
        """从PG库中读取直接重建Qdrant 不重新解析"""
        assert self.pg.pool is not None #连接池存在
        async with self.pg.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT brand FROM documents WHERE doc_id = %s", (doc_id,)) #查询品牌字段
                doc = await cur.fetchone()
                await cur.execute(
                    "SELECT * FROM child_chunks WHERE doc_id = %s ORDER BY chunk_index ASC", #查所有的子块 按照索引升序排序
                    (doc_id,),
                )
                children = [dict(r) for r in await cur.fetchall()] #取所有变成列表字典
        if doc and children: #doc 字块非空才继续
            await self._embed_and_upsert_qdrant(target_collection, doc_id, doc["brand"], children) #调用函数
        await self.pg.update_job_progress(job_id, stage="reindexed", progress_pct=100, status="completed") #不管是否非空 都继续更新

    async def process_index_outbox_job(self, job: Dict[str, Any]) -> None:
        """Idempotently relay one Transactional Outbox task (delete / upsert) to Qdrant."""
        job_id = str(job["job_id"])
        doc_id = str(job["doc_id"])
        op = str(job["op"])
        try:
            if op == "delete":
                await self.qdrant.delete_by_doc_id(self.settings.qdrant_prod_alias, doc_id)
                logger.info("Outbox delete completed: job=%s doc_id=%s", job_id, doc_id)
            elif op == "upsert":
                rows = await self.pg.get_child_chunks_for_doc(doc_id)
                if not rows:
                    await self.qdrant.delete_by_doc_id(self.settings.qdrant_prod_alias, doc_id)
                else:
                    texts = [str(r["content"]) for r in rows]
                    dense_vecs: List[List[float]] = []
                    for i in range(0, len(texts), 64):
                        dense_vecs.extend(await self.model_client.embed(texts[i : i + 64], input_type="passage"))
                    items: List[Dict[str, Any]] = []
                    for r, vec in zip(rows, dense_vecs):
                        items.append(
                            {
                                "point_id": str(r["qdrant_point_id"]),
                                "dense_vector": vec,
                                "sparse_vector": self.tokenizer.encode_sparse(str(r["content"])),
                                "payload": {
                                    "doc_id": str(r["doc_id"]),
                                    "parent_id": str(r["parent_id"]),
                                    "child_id": str(r["child_id"]),
                                    "page_start": int(r.get("page_start") or 1),
                                    "page_end": int(r.get("page_end") or r.get("page_start") or 1),
                                    "section_path": str(r.get("section_path") or ""),
                                    "brand": str(r.get("brand") or ""),
                                    "applicable_models": list(r.get("applicable_models") or []),
                                    "snippet": str(r["content"])[:800],
                                    "chunk_index": int(r.get("chunk_index") or 0),
                                    "doc_version": str(r.get("doc_version") or ""),
                                },
                            }
                        )
                    await self.qdrant.delete_by_doc_id(self.settings.qdrant_prod_alias, doc_id)
                    await self.qdrant.upsert_child_points(self.settings.qdrant_prod_alias, items)
                    logger.info("Outbox upsert self-healed %d points: job=%s doc_id=%s", len(items), job_id, doc_id)
            await self.pg.complete_index_outbox_job(job_id)
        except Exception as exc:
            logger.warning("Outbox job %s (%s doc=%s) failed; scheduling backoff retry: %s", job_id, op, doc_id, exc)
            await self.pg.fail_index_outbox_job(job_id, str(exc))

    async def reconcile_and_purge(self) -> Dict[str, int]:
        """双向一致性对账：清理软删除/失败孤儿点 + 比对生效文档 chunk 数自动补缺失 + 清理过期墓碑。"""
        cleaned_qdrant = 0
        repaired_missing = 0
        purged_docs = 0
        assert self.pg.pool is not None
        async with self.pg.pool.connection() as conn:
            async with conn.cursor() as cur:
                # 1. 确保 Qdrant 中所有已软删除或入库失败的文档没有残留任何孤儿点
                await cur.execute("SELECT doc_id FROM documents WHERE status IN ('soft_deleted', 'failed')")
                orphan_docs = [r["doc_id"] for r in await cur.fetchall()]
                for did in orphan_docs:
                    await self.qdrant.delete_by_doc_id(self.settings.qdrant_prod_alias, did)
                    cleaned_qdrant += 1

                # 2. 双向核对：比对所有生效手册的 PG child_chunks 数量与 Qdrant 实际点数，缺失则入 Outbox 自愈
                await cur.execute(
                    """
                    SELECT d.doc_id, d.doc_version, d.content_hash, COUNT(c.child_id) AS expected_cnt
                      FROM documents d
                      LEFT JOIN child_chunks c ON c.doc_id = d.doc_id
                     WHERE d.is_active = TRUE AND d.status = 'ready'
                     GROUP BY d.doc_id, d.doc_version, d.content_hash
                    """
                )
                active_docs = list(await cur.fetchall())

                # 3. 物理清除超过 180 天保留期的墓碑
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

        for row in active_docs:
            did = str(row["doc_id"])
            expected = int(row["expected_cnt"] or 0)
            if expected <= 0:
                continue
            try:
                actual = await self.qdrant.count_by_doc_id(self.settings.qdrant_prod_alias, did)
            except Exception as exc:
                logger.warning("Reconciler Qdrant count failed for doc=%s: %s", did, exc)
                continue
            if actual != expected:
                logger.warning(
                    "Reconciler detected drift for doc=%s (PG=%d vs Qdrant=%d); enqueuing outbox upsert",
                    did,
                    expected,
                    actual,
                )
                jid = await self.pg.enqueue_index_outbox(
                    doc_id=did,
                    op="upsert",
                    doc_version=str(row.get("doc_version") or ""),
                    content_hash=str(row.get("content_hash") or ""),
                )
                if jid:
                    repaired_missing += 1

        return {
            "cleaned_qdrant": cleaned_qdrant,
            "repaired_missing": repaired_missing,
            "purged_docs": purged_docs,
        }
