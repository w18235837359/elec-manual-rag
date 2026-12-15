#!/usr/bin/env bash
# Export Air-Gapped Offline Deployment Bundle (Images with digests + Local HF Models)
set -euo pipefail

OUT_DIR="${1:-./offline_bundle}"
mkdir -p "$OUT_DIR"

echo "[1/3] 构建本地应用与模型服务镜像..."
docker compose build rag-app model-service

echo "[2/3] 导出容器镜像 tar 包并记录不可变 Digest..."
IMAGES=$(docker compose config --images | sort -u)
docker image inspect --format='{{index .RepoDigests 0}} ({{.Id}})' $IMAGES > "${OUT_DIR}/image_digests.txt" 2>/dev/null || true
docker save $IMAGES | gzip > "${OUT_DIR}/elec_rag_images.tar.gz"

echo "[3/3] 打包本地模型权重缓存卷..."
docker run --rm -v elec-manual-rag_hf_models_cache:/models:ro -v "$(pwd)/${OUT_DIR}:/out" alpine \
  tar -czf /out/hf_models_cache.tar.gz -C /models . || echo "[WARN] 请先预拉取 HF 模型权重后再打包。"

echo "[OK] 离线包已输出至 ${OUT_DIR}。内网导入后保持 .env 中 HF_HUB_OFFLINE=1 即可零外网运行。"
