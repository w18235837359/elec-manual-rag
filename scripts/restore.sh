#!/usr/bin/env bash
# Encrypted Restore Script (RTO <= 4h target) + Mandatory Post-Restore PG-to-Qdrant Reconciliation
# Usage: ./scripts/restore.sh <encrypted_backup.tar.age> <private_key_file>

set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "用法: $0 <backup.tar.age> <age_identity_private_key>"
  exit 1
fi

BACKUP_FILE="$1"
KEY_FILE="$2"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# shellcheck disable=SC1091
source .env

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "[1/4] 解密并解包三合一备份..."
age -d -i "$KEY_FILE" -o "${WORK_DIR}/bundle.tar" "$BACKUP_FILE"
tar -xf "${WORK_DIR}/bundle.tar" -C "$WORK_DIR"

echo "[2/4] 恢复 PostgreSQL 数据库..."
docker compose exec -T postgres pg_restore -U "${POSTGRES_OWNER_USER:-schema_owner}" -d "${POSTGRES_DB:-elec_rag}" --clean --if-exists < "${WORK_DIR}/postgres.dump"

echo "[3/4] 恢复原始上传 PDF 卷..."
docker compose exec -T rag-app tar -xzf - -C /data < "${WORK_DIR}/uploads.tar.gz"

echo "[4/4] 执行强一致对账任务（修补 PG 与 Qdrant 快照时间差）..."
docker compose exec -T rag-worker python -c "
import asyncio
from app.core.config import get_settings
from app.core.security import FieldCipher, OutboundGuard
from app.ingestion.pipeline import IngestionPipeline
from app.retrieval.model_client import ModelServiceClient
from app.storage.postgres import PostgresRepository
from app.storage.qdrant_store import QdrantHybridStore

async def main():
    s = get_settings()
    g, c = OutboundGuard.from_settings(s), FieldCipher.from_settings(s)
    pg, qd, mc = PostgresRepository(s, c), QdrantHybridStore(s, g), ModelServiceClient(s, g)
    await pg.open(); await qd.open()
    stats = await IngestionPipeline(s, pg, qd, mc).reconcile_and_purge()
    print('Reconcile stats:', stats)
    await mc.close(); await qd.close(); await pg.close()

asyncio.run(main())
"
echo "[OK] 恢复与对账全部完成。"
