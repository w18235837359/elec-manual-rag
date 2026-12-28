"""全库蓝绿零停机重索引脚本（PG child_chunks 备份 -> Qdrant 新物理集合 -> Alias 原子切换）。

用法（在 rag-app 容器内运行）：
1. 用新 Embedding 模型全库重算向量并原子切换到 _v2：
   docker compose exec rag-app python scripts/blue_green_reindex.py --target-collection manual_chunks_prod_v2

2. 万一需要 1 秒回滚到旧集合 _v1（不重算向量）：
   docker compose exec rag-app python scripts/blue_green_reindex.py --swap-only manual_chunks_prod_v1
"""

from __future__ import annotations

import argparse
import asyncio
import sys
import time
from pathlib import Path
from typing import List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.core.config import get_settings
from app.core.security import FieldCipher, OutboundGuard
from app.ingestion.tokenizer import ElectricalTokenizer
from app.retrieval.model_client import ModelServiceClient
from app.storage.postgres import PostgresRepository
from app.storage.qdrant_store import QdrantHybridStore


async def _run(target_collection: str, swap_only: str) -> None:
    settings = get_settings()
    guard = OutboundGuard.from_settings(settings)
    cipher = FieldCipher.from_settings(settings)
    alias_name = settings.qdrant_prod_alias

    pg = PostgresRepository(settings, cipher)
    qdrant = QdrantHybridStore(settings, guard)
    model_client = ModelServiceClient(settings, guard)
    tokenizer = ElectricalTokenizer()

    await pg.open()
    await qdrant.open()
    try:
        if swap_only:
            exists = await qdrant.client.collection_exists(swap_only)  # type: ignore[union-attr]
            if not exists:
                raise RuntimeError(f"目标集合不存在，无法切换: {swap_only}")
            await qdrant.swap_alias(alias_name, swap_only)
            print(f"[OK] 已原子切换 Alias: {alias_name} -> {swap_only}")
            return

        # 1. 确认 model-service 当前加载的新模型
        health = await model_client.health()
        print(
            f"[1/4] model-service 就绪 | Embedding={health.get('embedding_model')} "
            f"| Device={health.get('embedding_device')}"
        )

        # 2. 创建新的物理集合（不改动当前线上 Alias）
        assert qdrant.client is not None
        exists = await qdrant.client.collection_exists(target_collection)
        if not exists:
            from qdrant_client import models as qmodels

            await qdrant.client.create_collection(
                collection_name=target_collection,
                vectors_config={
                    qdrant.DENSE_NAME: qmodels.VectorParams(
                        size=settings.embedding_dim,
                        distance=qmodels.Distance.COSINE,
                    )
                },
                sparse_vectors_config={
                    qdrant.SPARSE_NAME: qmodels.SparseVectorParams(
                        modifier=qmodels.Modifier.IDF,
                    )
                },
            )
            for field_name in ("doc_id", "brand", "applicable_models", "chunk_type"):
                await qdrant.client.create_payload_index(
                    collection_name=target_collection,
                    field_name=field_name,
                    field_schema=qmodels.PayloadSchemaType.KEYWORD,
                )
            print(f"[2/4] 已创建新物理集合与 Payload 索引: {target_collection}")
        else:
            print(f"[2/4] 物理集合已存在，将幂等覆盖写入: {target_collection}")

        # 3. 从 PG 读取所有生效文档的 child_chunks 重算双路向量
        t0 = time.monotonic()
        assert pg.pool is not None
        async with pg.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT doc_id, file_name, brand
                    FROM documents
                    WHERE status = 'ready' AND is_active = TRUE
                    ORDER BY created_at ASC
                    """
                )
                docs = [dict(r) for r in await cur.fetchall()]

        print(f"[3/4] 从 PG 发现 {len(docs)} 份生效手册，开始免 PDF 解析直接重算双路向量...")
        total_points = 0
        for idx, doc in enumerate(docs, start=1):
            doc_id = doc["doc_id"]
            brand = doc["brand"]
            async with pg.pool.connection() as conn:
                async with conn.cursor() as cur:
                    await cur.execute(
                        "SELECT * FROM child_chunks WHERE doc_id = %s ORDER BY chunk_index ASC",
                        (doc_id,),
                    )
                    children = [dict(r) for r in await cur.fetchall()]

            if not children:
                continue

            dense_vecs: List[List[float]] = []
            sparse_vecs: List[Tuple[List[int], List[float]]] = []
            for i in range(0, len(children), 32):
                batch = children[i : i + 32]
                texts = [c["content"] for c in batch]
                vecs = await model_client.embed(texts, input_type="passage")
                dense_vecs.extend(vecs)
                for t in texts:
                    sparse_vecs.append(tokenizer.encode_sparse(t))

            n_written = await qdrant.upsert_chunks(
                collection_or_alias=target_collection,
                doc_id=doc_id,
                brand=brand,
                chunks=children,
                dense_vectors=dense_vecs,
                sparse_vectors=sparse_vecs,
            )
            total_points += n_written
            print(f"    [{idx}/{len(docs)}] {doc['file_name']} -> 写入 {n_written} 块")

        # 4. 原子切换 Alias
        await qdrant.swap_alias(alias_name, target_collection)
        elapsed = round(time.monotonic() - t0, 2)
        print(
            f"\n[4/4] 蓝绿切换完成！Alias '{alias_name}' -> '{target_collection}' "
            f"| 共重索引 {total_points} 块 | 耗时 {elapsed}s"
        )
        print("提示：旧集合保留未删，如需 1 秒回滚可运行：--swap-only manual_chunks_prod_v1")
    finally:
        await model_client.close()
        await qdrant.close()
        await pg.close()


def main() -> None:
    ap = argparse.ArgumentParser(description="PG -> Qdrant 全库蓝绿零停机重索引与 Alias 原子切换")
    ap.add_argument("--target-collection", type=str, default="manual_chunks_prod_v2")
    ap.add_argument("--swap-only", type=str, default="", help="仅切换 Alias（用于 1 秒回滚，如 manual_chunks_prod_v1）")
    args = ap.parse_args()
    asyncio.run(_run(args.target_collection, args.swap_only))


if __name__ == "__main__":
    main()
