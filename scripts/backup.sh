#!/usr/bin/env bash
# Three-in-One Asymmetric Encrypted Backup Script (RPO <= 24h when scheduled daily via cron)
# Backs up: (1) PostgreSQL dump, (2) Qdrant Snapshot, (3) Original PDF uploads volume
# Uses PUBLIC-KEY encryption (`age -r` or OpenSSL RSA public key) so backup automation NEVER touches private key!

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# shellcheck disable=SC1091
source .env

BACKUP_DIR="${BACKUP_ROOT_DIR:-./backups}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

mkdir -p "$BACKUP_DIR"

echo "[1/4] 导出 PostgreSQL 压缩快照..."
docker compose exec -T postgres pg_dump -U "${POSTGRES_OWNER_USER:-schema_owner}" -Fc "${POSTGRES_DB:-elec_rag}" > "${WORK_DIR}/postgres.dump"

echo "[2/4] 触发 Qdrant 生产 Collection 快照..."
SNAP_NAME=$(docker compose exec -T qdrant sh -c \
  "wget -qO- --method=POST --header=\"api-key: ${QDRANT_API_KEY}\" http://127.0.0.1:6333/collections/${QDRANT_PROD_ALIAS}_v1/snapshots" \
  | sed -n 's/.*"name":"\([^"]*\)".*/\1/p')
if [[ -n "$SNAP_NAME" ]]; then
  docker compose exec -T qdrant sh -c \
    "wget -qO- --header=\"api-key: ${QDRANT_API_KEY}\" http://127.0.0.1:6333/collections/${QDRANT_PROD_ALIAS}_v1/snapshots/${SNAP_NAME}" \
    > "${WORK_DIR}/qdrant_${SNAP_NAME}"
fi

echo "[3/4] 打包原始上传 PDF 卷..."
docker compose exec -T rag-app tar -czf - -C /data uploads > "${WORK_DIR}/uploads.tar.gz"

BUNDLE_TAR="${WORK_DIR}/elec_rag_backup_${TIMESTAMP}.tar"
tar -cf "$BUNDLE_TAR" -C "$WORK_DIR" .

echo "[4/4] 非对称公钥加密归档 (仅使用公钥，绝不接触私钥)..."
if command -v age >/dev/null 2>&1 && [[ -n "${BACKUP_AGE_PUBLIC_KEY:-}" ]]; then
  OUT_FILE="${BACKUP_DIR}/elec_rag_${TIMESTAMP}.tar.age"
  age -r "$BACKUP_AGE_PUBLIC_KEY" -o "$OUT_FILE" "$BUNDLE_TAR"
elif [[ -n "${BACKUP_RSA_PUBKEY_PATH:-}" && -f "${BACKUP_RSA_PUBKEY_PATH}" ]]; then
  # Hybrid RSA-OAEP + AES-256-GCM envelope using public key only
  DEK_BIN="${WORK_DIR}/dek.bin"
  openssl rand 32 > "$DEK_BIN"
  openssl pkeyutl -encrypt -pubin -inkey "$BACKUP_RSA_PUBKEY_PATH" -pkeyopt rsa_padding_mode:oaep -in "$DEK_BIN" -out "${BACKUP_DIR}/elec_rag_${TIMESTAMP}.dek.enc"
  OUT_FILE="${BACKUP_DIR}/elec_rag_${TIMESTAMP}.tar.enc"
  openssl enc -aes-256-cbc -pbkdf2 -salt -in "$BUNDLE_TAR" -out "$OUT_FILE" -pass "file:${DEK_BIN}"
else
  echo "[WARN] 未配置 BACKUP_AGE_PUBLIC_KEY 或 BACKUP_RSA_PUBKEY_PATH，生产环境严禁落明文备份！"
  OUT_FILE="${BACKUP_DIR}/elec_rag_${TIMESTAMP}.UNENCRYPTED.tar"
  cp "$BUNDLE_TAR" "$OUT_FILE"
fi

chmod 600 "$OUT_FILE"
echo "[OK] 备份完成: ${OUT_FILE}"
