# 企业内网电气设备说明书生产级 RAG 系统 (`elec-manual-rag` · v2.2.0)

面向工业电气设备说明书（变频器、PLC、断路器、伺服驱动器等）场景设计的**全本地私有化、自研垂类蒸馏 Embedding、三员分立权限受控、安全警示代码级置顶、沙箱原图双水印阅览、三层多模态识图兜底**的企业级 RAG 平台。

> **配套开源垂类向量模型（ModelScope）**：[`wenshijie/elec-e5-small-v1`](https://modelscope.cn/models/wenshijie/elec-e5-small-v1)  
> 基于 17 本多品牌权威电气手册切书 + `BAAI/bge-reranker-v2-m3` Cross-Encoder Listwise KL 散度知识蒸馏微调（118M / 384 维，纯 CPU 10~30ms，0 显存占用），通过 **PG 备份重索引 + Qdrant Alias 蓝绿零停机切换**无缝上线。

---

## 核心实测指标

### 1. 垂类 Embedding 知识蒸馏与 5,146 块大库四组消融盲测（3 本全新跨品牌未见手册 · 120 题）

| 检索方案（无 Rerank 粗召回对比） | 向量维度 | `Recall@5` | `CR@3` | `MRR@5` | 相对基线 `MRR@5` 提升 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| 原生 `intfloat/multilingual-e5-small`（纯向量基线） | 384 | `46.67%` | `42.50%` | `0.3924` | — |
| 纯电气稀疏（自研 `elec_v1` 分词器 + Qdrant 同款 IDF） | Sparse | `51.67%` | `45.83%` | `0.3490` | `-11.1%` |
| **自研蒸馏 `wenshijie/elec-e5-small-v1`（纯向量）** | **384** | **`67.50%`**（+20.83%） | **`65.00%`**（+22.50%） | **`0.5638`** | **`+43.7%`** |
| **自研蒸馏 + `elec_v1` 电气稀疏 RRF (`k=60`)** | **384 + Sparse** | **`70.00%`**（**+23.33%**） | **`66.67%`**（**+24.17%**） | **`0.5649`** | **`+44.0%`** |

> **逐题净收益分析**：与通用 BM25 在规范文档上容易帮倒忙不同，领域定制 `elec_v1` 稀疏 + RRF 相比纯蒸馏向量在 Top-5 **净修好 +3 题（修好 5 题 / 仅弄坏 2 题）**，将粗召回 `Recall@5` 推升至 `70.00%`；同时因 1:1 RRF 造成 16 题排名微升 / 16 题微降，线上紧接 `bge-reranker-base` 精排将最终排序收口至 Top-1。

### 2. 系统端到端同库控制变量消融（内置评测飞轮看板实测）

| 实验组 | `Recall@5` | `CR@3` | `MRR@5` | 防串台 / 警示保留 | 拒答 / 误拒 (FRR) | 校验器 TPR / FPR | 门禁验收 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `fixed_baseline_dense_only`（纯向量基线） | `100.0%` | `80.0%` | `0.850` | `100.0% / 100.0%` | `100.0% / 0.0%` | `100.0% / 0.0%` | `FAIL` |
| **`prod_hybrid_rerank`（双路 RRF + 精排）** | **`100.0%`** | **`100.0%`** | **`0.900`** | **`100.0% / 100.0%`** | **`100.0% / 0.0%`** | **`100.0% / 0.0%`** | **`PASS`** |

---

## 核心架构特性

### 1. 双网络隔离与企业级安全底座（V1.0）
* **双网络与零外泄**：`frontend_net` + `backend_net (internal: true)` 隔离部署，PostgreSQL 与 Qdrant 不对局域网暴露端口，Qdrant 强制 API Key；外呼守卫 `OutboundGuard` 严格限制白名单目标。
* **三员分立与 4 级密级**：`sys_admin` / `sec_admin` / `auditor` / `doc_admin` / `rd_eng` / `field_eng` / `eval_bot` 权限体系（启动门禁 + DB 约束禁止超管），覆盖 `L1_PUBLIC` ~ `L4_RESTRICTED`。
* **PG 唯一权限真源**：密级与受控部门挂在 `document_families` 文档族上（堵住回滚降密与发新版降密），每次检索由 PG 无缓存直查生成 `allowed_doc_ids` 白名单注入 Qdrant 过滤，Qdrant 仅存不可变 Payload。
* **防绕过与加密留痕**：`L4` 双人审批（`CHECK (granted_by <> user_id)`）、按 `doc_family_id` 授权（发新版不丢权限）、`messages` 与 `query_traces` 对 `L3/L4` 载荷启用 AES-256-GCM 加密且读取历史实时重检权限。
* **不可篡改审计链**：`admin_audit_logs` 采用非 Owner 业务账号禁止 `UPDATE/DELETE` + PG `advisory_xact_lock` 串行 SHA-256 哈希链。

### 2. 电气领域专用入库、去噪与混合检索（V1.0 + V2.0）
* **100% 商用宽松协议**（MIT / Apache-2.0 / BSD，零 AGPL），按 50 页拆分子任务沙箱化异步入库（支持 500 页大手册断点续跑）。
* **页眉页脚去噪与安全警示免疫**：入库流水线内置 `normalizer`（仅在页面顶部/底部 12% 区域统计重复页眉页脚，安全警示块强制免疫）。
* **双向量混合检索 + Cross-Encoder 精排**：Dense（默认采用自研蒸馏 [`wenshijie/elec-e5-small-v1`](https://modelscope.cn/models/wenshijie/elec-e5-small-v1) / `multilingual-e5-small` 384 维纯 CPU 极速模型，显存充裕档可改配置无缝切换 `bge-m3`）+ Sparse（版本化电气定制分词器 `elec_v1`，保护 `E.OC1`、`S7-1200`、`X1-3`、`4-20mA` 等编码，Qdrant 服务端动态 `Modifier.IDF`）+ `BAAI/bge-reranker-base` 精排；显式多型号对比支持 `asyncio.gather` 并行子检索与每型号保底父块防截断；支持 PG `child_chunks` 免 PDF 重解析 + Qdrant Alias 蓝绿零停机切库（`scripts/blue_green_reindex.py`）。

### 3. 代码级安全护栏与低延迟推理（V1.0）
* **双源安全警示代码级置顶**：局部父块警示 + 按操作意图（接线/拆盖/维修/上电）自动关联手册文档级通用警示；`DANGER` 级强制展开不可折叠，`WARNING/CAUTION` 限 3 条防疲劳。
* **跨进程全局并发闸门**：基于 PG `llm_concurrency_slots` + `pg_advisory_xact_lock` 实现多 Worker 全局并发控制与排队，超时或 LLM 故障自动降级为 **Retrieval-Only 纯检索模式**。
* **生成后确定性参数与引用校验器**：支持单位换算（`0.5kW == 500W`）、范围符、全半角与中文数字规范化，提供 `standard` 流式打标与 `strict` 缓冲拦截双模式。

### 4. 沙箱原图预览、双层防拍水印与预览安全协议（V2.0）
* **零密钥独立沙箱 `preview-renderer`**：仅接入 `backend_net`，无数据库凭据与密钥、只读挂载 PDF 目录；基于 `pypdfium2` 300 DPI 真像素渲染（单页 ≤ 25 MP 内存保护）、512×512 网格瓦片与 `pdfplumber` 示意图区域自动裁剪（`mode=diagram`）。
* **明暗双水印与取证溯源**：明水印 + 64-bit DCT-QIM 盲水印（经 WebP `quality=94` 压缩后仍 100% 无损提取还原）；`preview_watermarks` Append-Only 存证，支持 `auditor` 按 `watermark_id` 发起取证溯源并记入审计。
* **防绕过安全协议**：30 秒短效 `X-Preview-Token`（独立密钥）+ 登录 Cookie `uid` 双重核验 + PG `pg_advisory_xact_lock` 原子限流 + `L3/L4` 禁缓存底图。
* **统一交互体验**：主页右侧精简为「原文切片 / 原图预览 / Trace 透视」三栏，支持鼠标滚轮真像素缩放、左键拖拉、全屏 300 DPI 大图弹窗，手册库每行支持一键「📖 阅览原图」。

### 5. 三层多模态兜底、现场传图与加密评测飞轮（V2.0 + V2.2）
* **三层兜底引擎（PDF 原生 → CPU `RapidOCR` → VLM）**：
  * 入库端对扫描页或稀疏文本页自动走 CPU `RapidOCR`（0 显存占用、150 DPI、15s 硬超时、SHA-256 跨版本缓存、低置信度隔离），必要时兜底 VLM；
  * 离线批注工具 `app/ingestion/vlm_caption_batch.py` 支持 **6GB 显存冷加载会话**（跑完必卸载释放显存）、断点续跑（`diagram_captions`）与双向量写入 Qdrant 生产库。
* **聊天现场识图（OCR + VLM 混合模式）**：聊天框支持「📷 传图 / `Ctrl+V` 贴图」（PNG/JPEG/WebP 魔数校验 ≤ 4 MB），自动缩放至 ≤ 768px 转 JPEG，本地 CPU `RapidOCR` 提取屏幕/铭牌精确字符 + 本地多模态模型（如 LM Studio `Qwen3.5-4B` Vision）融合识别后直通 RAG 检索，用户气泡固定展示原图并支持点击放大。
* **加密评测飞轮**：支持在反馈台账一键沉淀至评测回归集，严格隔离回归集（`regression`）与验收集（`holdout`），提供近重复去重（`eval/dedup.py`）与配对非劣效统计检验（`eval/paired_non_inferiority.py`）。

---

## 快速启动（RTX 3060 6GB 单机演示档）

### 1. 准备本地推理引擎（二选一）
* **方式 A：LM Studio（推荐，原生支持文本 + Vision 多模态识图）**
  * 加载支持视觉能力的 Apache-2.0 模型（如 `Qwen3.5-4B` Vision），开启 Local Server（默认 `http://localhost:1234`）。
  * 在 `.env` 中配置 `VLM_BASE_URL=http://host.docker.internal:1234`、`ENABLE_OFFLINE_VLM_CAPTION=true`、`ENABLE_OCR_FALLBACK=true`、`OCR_SERVICE_URL=local`。
* **方式 B：宿主机 Ollama**
  ```bash
  ollama pull qwen3:4b
  # 若显存余量充足（需严格 4096 上下文）：
  # ollama pull qwen3:8b
  ```

### 2. 启动 Docker 服务
```bash
cp .env.example .env
# Linux / macOS:
chmod +x scripts/*.sh
./scripts/start.sh --dev

# Windows PowerShell:
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d
```
* 如需独立 OCR 微服务容器：追加 `--profile ocr`。
* 如在 Linux GPU 服务器切换 **SGLang 容器推理（A 档）**：`./scripts/start.sh --profile sglang`。

### 3. 访问地址
* Web 统一主页：`http://localhost:8000`
* API 文档：`http://localhost:8000/docs`
* Qdrant 本地调试后台（仅 `--dev` 且绑定 `127.0.0.1`）：`http://127.0.0.1:6333/dashboard`

> 开发模式默认种子账号（生产环境必须设 `ALLOW_SEED_DEMO_USERS=false`）：
> `sysadmin / SysAdmin@2026!`、`secadmin / SecAdmin@2026!`、`auditor / Auditor@2026!`、`docadmin / DocAdmin@2026!`、`rd_eng / RdEng@2026!`、`field_eng / FieldEng@2026!`

---

## 离线图注、压测与自动化测试

```bash
# 1. 运行全量单元与安全防绕过测试（72 项）
python -m unittest discover -s tests -q
# 或使用 pytest：
pytest -v

# 2. V2.2 离线图注批处理与双向量入库（支持 --dry-run / --persist / --index）
python -m app.ingestion.vlm_caption_batch --doc-id <DOC_ID> --persist --index

# 3. 硬件压测摸底（实测 TTFT、解码速度、并发排队与降级率）
python scripts/benchmark_w1.py --base-url http://localhost:8000 --concurrency 1 --requests 10

# 4. Reranker 阈值标定（在验证集上寻优拒答/误拒平衡点）
python eval/calibrate_threshold.py --dataset eval/dataset.sample.json

# 5. 独立 Collection 消融评测（structural vs semantic_dynamic vs fixed_baseline）
python eval/run_ablation.py --dataset eval/dataset.sample.json

# 6. 更换 Embedding 模型后，从 PG 备份免 PDF 解析蓝绿零停机重索引并切换 Qdrant Alias
docker compose exec rag-app python scripts/blue_green_reindex.py --target-collection manual_chunks_prod_v2
# 如需 1 秒无损回滚至旧集合：
docker compose exec rag-app python scripts/blue_green_reindex.py --swap-only manual_chunks_prod_v1
```
