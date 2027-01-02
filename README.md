# 企业内网电气设备说明书生产级 RAG 系统 (`elec-manual-rag` · v2.7.0)

面向工业电气设备说明书（变频器、PLC、断路器、伺服驱动器等）场景设计的**私有化部署、自研垂类蒸馏 Embedding、三员分立权限受控、安全警示代码级置顶、沙箱原图双水印阅览、三轨道智能分级路由、独立安全网关受控 ReAct、电气端子拓扑图谱（Graph-in-PG）、事务性 Outbox 双向对账、过载降级梯子与按密级四级高可用容灾**的企业级 RAG 平台（全栈 100+ 文件 / 28,000+ 行源码与测试）。

> **配套开源垂类向量模型（ModelScope）**：[`wenshijie/elec-e5-small-v1`](https://modelscope.cn/models/wenshijie/elec-e5-small-v1)  
> 基于 17 本多品牌权威电气手册切书 + `BAAI/bge-reranker-v2-m3` Cross-Encoder Listwise KL 散度知识蒸馏微调（118M / 384 维，纯 CPU 10~30ms，0 显存占用），通过 **PG 备份重索引 + Qdrant Alias 蓝绿零停机切换**无缝上线。

## 架构成熟度分层（核心 / 亮点 / 实验）

本项目按工程验证深度与业务优先级划分为三层，核心层经过 120 题盲测与全链路实机压测，实验层为面向更大规模与复杂图纸的架构探索：

| 层级 | 包含模块 | 定位与验证状态 |
| :--- | :--- | :--- |
| **核心层（Core · 生产基线）** | 自研垂类蒸馏 Embedding + `elec_v1` 混合检索、PG 唯一权限真源（4 级密级 / 三员分立）、代码级安全警示置顶、确定性 Verifier（单位换算 + 同手册冲突拦截）、沙箱 300 DPI 原图预览 | **核心护城河**：120 题跨品牌盲测验证 + 全量 CI 门禁回归 |
| **亮点层（Highlight · 架构进阶）** | 三轨道智能路由（A/B/C）、独立安全网关 `cloud-llm-gateway`（最小权限 + 无明文审计）、按密级四级高可用容灾（4080S 35B / L1 DeepSeek / 本地备胎 / 纯检索） | **工程取舍亮点**：双机云边实机全链路验收通过 |
| **实验层（Experimental · 探索中）** | 电气端子拓扑图谱（Graph-in-PG）、PG↔Qdrant 事务性 Outbox 双向对账、2 核 CPU 过载快速模式梯子、64-bit DCT-QIM 盲水印 | **前沿探索**：已落地 MVP 与单元测试，持续演进中 |

---

## 核心实测指标

### 1. 垂类 Embedding 知识蒸馏与 5,146 块大库四组消融盲测（3 本全新跨品牌未见手册 · 120 题）

| 检索方案（无 Rerank 粗召回对比） | 向量维度 | `Recall@5` | `CR@3` | `MRR@5` | 相对基线 `MRR@5` 提升 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| 原生 `intfloat/multilingual-e5-small`（纯向量基线） | 384 | `46.67%` | `42.50%` | `0.3924` | — |
| 纯电气稀疏（自研 `elec_v1` 分词器 + Qdrant 同款 IDF） | Sparse | `51.67%` | `45.83%` | `0.3490` | `-11.1%` |
| **自研蒸馏 `wenshijie/elec-e5-small-v1`（纯向量）** | **384** | **`67.50%`**（+20.83 个百分点） | **`65.00%`**（+22.50 个百分点） | **`0.5638`** | **`+43.7%`** |
| **自研蒸馏 + `elec_v1` 电气稀疏 RRF (`k=60`)** | **384 + Sparse** | **`70.00%`**（**+23.33 个百分点**） | **`66.67%`**（**+24.17 个百分点**） | **`0.5649`** | **`+44.0%`** |

> **逐题净收益分析**：与通用 BM25 在规范文档上容易帮倒忙不同，领域定制 `elec_v1` 稀疏 + RRF 相比纯蒸馏向量在 Top-5 **净修好 +3 题（修好 5 题 / 仅弄坏 2 题）**，将粗召回 `Recall@5` 推升至 `70.00%`；同时因 1:1 RRF 造成 16 题排名微升 / 16 题微降，线上紧接 `bge-reranker-base` 精排将最终排序收口至 Top-1。

### 2. 系统端到端同库控制变量门禁回归（内置黄金样例集：`N=7` 业务场景题 + `3` 校验器对抗样本）

> 注：本表为 `eval/dataset.sample.json` 小样本端到端流程门禁回归（覆盖故障码、扩展卡、表格、安全警示、多型号歧义、越界拒答与校验器对抗），用于防止流程回归；大规模跨手册检索效果请以上表 **5,146 块 / 120 题盲测** 为准。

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
* **明暗双水印与取证溯源**：明水印 + 实验性 64-bit DCT-QIM 盲水印（无损原图可提取，有损 WebP 压缩存在衰减，防泄密取证以明水印与 `preview_watermarks` Append-Only 审计存证为主，支持 `auditor` 按 `watermark_id` 发起溯源并记入审计）。
* **防绕过安全协议**：30 秒短效 `X-Preview-Token`（独立密钥）+ 登录 Cookie `uid` 双重核验 + PG `pg_advisory_xact_lock` 原子限流 + `L3/L4` 禁缓存底图。
* **统一交互体验**：主页右侧精简为「原文切片 / 原图预览 / Trace 透视」三栏，支持鼠标滚轮真像素缩放、左键拖拉、全屏 300 DPI 大图弹窗，手册库每行支持一键「📖 阅览原图」。

### 5. 三层多模态兜底、现场传图与加密评测飞轮（V2.0 + V2.2）
* **三层兜底引擎（PDF 原生 → CPU `RapidOCR` → VLM）**：
  * 入库端对扫描页或稀疏文本页自动走 CPU `RapidOCR`（0 显存占用、150 DPI、15s 硬超时、SHA-256 跨版本缓存、低置信度隔离），必要时兜底 VLM；
  * 离线批注工具 `app/ingestion/vlm_caption_batch.py` 支持 **6GB 显存冷加载会话**（跑完必卸载释放显存）、断点续跑（`diagram_captions`）与双向量写入 Qdrant 生产库。
* **聊天现场识图（OCR + VLM 混合模式）**：聊天框支持「📷 传图 / `Ctrl+V` 贴图」（PNG/JPEG/WebP 魔数校验 ≤ 4 MB），自动缩放至 ≤ 768px 转 JPEG，本地 CPU `RapidOCR` 提取屏幕/铭牌精确字符 + 多模态模型（主力 AutoDL 4080S `Qwen3.6-35B-A3B-AWQ` 视觉塔 / 本地 LM Studio 备用 VLM）融合识别后直通 RAG 检索，识图结果默认折叠为状态条可展开查看，用户气泡固定展示原图并支持点击放大。
* **加密评测飞轮**：支持在反馈台账一键沉淀至评测回归集，严格隔离回归集（`regression`）与验收集（`holdout`），提供近重复去重（`eval/dedup.py`）与配对非劣效统计检验（`eval/paired_non_inferiority.py`）。

### 6. 三轨道智能路由、独立安全网关与受控跨手册 ReAct（V2.6）
* **纯 CPU 确定性意图路由（`app/generation/intent_router.py`）**：零 LLM 延迟完成三轨分流——**轨道 A**（库内原厂手册合规直查）、**轨道 B**（库外陌生图纸 VLM 概览 + 强制橙色 `WARNING` 免责警示，高危接线/调参提问绝不放开）、**轨道 C**（跨多本手册多步受控 ReAct）；同步内置外部品牌防串台词表、目录页过滤器（`is_toc_snippet()`）、新图免历史污染与精确图号/章节号 Guard D 放行。
* **独立安全网关 `cloud-llm-gateway`（端口 `8400`）**：
  * 仅持 PostgreSQL 最小权限角色 `gateway_ro`（仅可读 `v_doc_cloud_policy`、`v_parent_cloud_hashes`、`cloud_blocked_terms`，零权限访问 `documents` / `parent_chunks` / `messages` / `users`）；
  * **五道硬防线**：只收结构化 `tool_steps` 拒裸 `messages` / 历史对话、强制单文档 `allow_cloud_egress=TRUE` 显式授权（仅 `sec_admin` / `super_admin` 可切）、原文 SHA-256 `content_hash` 防篡改核验、双层敏感词拦截（内网 IP / 手机号 / 专有密词）、无明文 Append-Only 审计表 `cloud_egress_audit`；
  * 统一兼容自建 vLLM / SGLang 与外部 OpenAI API，内置畸形 Tool Call 容错并静默降级回轨道 A。
* **受控 ReAct 跨手册取证（`app/generation/react_orchestrator.py`）**：严格受限 `max_steps=3 / max_parallel=2 / max_tool_calls=5 / 2 per tool, 10 total`，硬过滤 0 命中时自动软重捞（始终保持 `cloud_egress_only=True`）；底栏动态展示当前通道与模型状态（如 `私有算力·Qwen3.6-35B-A3B-AWQ` / `主算力离线·低密容灾就绪`）。
* **同手册多数值冲突硬检测（`app/generation/verifier.py`）**：按 `(doc_id, anchor, dimension)` 自动检测同手册同一参数的多个冲突数值，禁止模型静默挑单值作答（漏报在 `strict` 下强制拦截），并支持双单位范围规范化（`4mA~20mA`、`0V~10V`）与端子锚点范围对齐防误杀。

### 7. 云边分离部署与按密级四级高可用容灾（V2.6）
* **云边协同双机形态**：2 核 8G 云服务器常驻检索与状态层（PG / Qdrant / `model-service` 异步批处理精排 / `cloud-llm-gateway`），GPU 算力机（如 AutoDL `RTX 4080 SUPER 32GB`）离线部署官方对齐版 `Qwen3.6-35B-A3B-AWQ`（Marlin Int4 + FP8 KV + 27 层视觉塔一鱼两吃，经 SSH 反向隧道回连），**Embedding 与 Reranker 留在云服务器 CPU 以确保 GPU 关机时检索不断服**。
* **四级永不瘫痪容灾矩阵（实机全链路验收通过）**：
  1. **主力在线**：AutoDL 4080S `Qwen3.6-35B-A3B-AWQ` 承接轨道 A / B（VLM）/ C（ReAct）；
  2. **主算力离线 · 合规低密文本**：无图且全部召回父块满足密级 `≤ FALLBACK_MAX_SENSITIVITY`（默认 `L1_PUBLIC`）且 `allow_cloud_egress=TRUE` → 经安全网关 `/v1/fallback/chat` 自动秒切外部 API（如 DeepSeek，SHA-256 校验 + `ALLOW_AUTO_FALLBACK` 无明文审计，实测端到端 `8.6s`）；
  3. **主算力离线 · 高密文本 / 传图 VLM / 轨道 B**：绝不外发公网，自动经 Tailscale 加密内网切本地私有备用模型（`LLM_BACKUP_*` + `VLM_BACKUP_*`）；
  4. **全模型离线**：毫秒级优雅降级为 **Retrieval-Only 纯检索模式**（保留强制置顶 `DANGER` 警示与精准原文切片）。

### 8. 实验层探索：事务性 Outbox、过载降级梯子与端子图谱（V2.7 · Experimental）
* **GitHub Actions CI（`.github/workflows/ci.yml`）**：每次推送与 PR 自动运行 Python 语法检查、前端 `node --check` 及全量 `pytest` 回归测试（含安全红队、三轨道路由、容灾、Outbox 与过载保护）。
* **电气端子与接线拓扑图谱（实验性 MVP：`v2_5_wiring_graph.sql` + `scripts/extract_wiring_graph.py`）**：
  * 基于现有 PostgreSQL 构建强 Schema 图谱（节点表 `wiring_terminals` + 边表 `wiring_edges` + 可核验快照表 `wiring_graph_snapshots`，零 Neo4j 运维负担），并将已授权 L1 快照并入 `v_parent_cloud_hashes` 视图，完整继承安全网关 SHA-256 防篡改核验；
  * 离线抽取脚本内置**原文防幻觉硬校验**（剔除原文未出现的编造端子/边），支持 `--dry-run` 预览与 `--apply` 幂等落库；
  * **双轨道无缝融合**：轨道 C 新增第 3 个受控只读工具 `query_wiring_graph`（0ms 精排直出跨型号端子/跳线精准对比，未抽图谱自动回退文本检索）；轨道 A 对**发图（含手画接线草图）/ 端子问句**自动注入当前用户权限内的原厂标准端子图谱卡，实现现场图与原厂图谱对照查错。
* **PG ↔ Qdrant 事务性 Outbox 与双向对账（`v2_6_outbox_consistency.sql`）**：
  * 消灭“双写幽灵”：文档软删等状态变更与 `index_outbox` 任务写入**同一 PG 事务**；`rag-worker` 通过 `FOR UPDATE SKIP LOCKED` 优先幂等消费 Outbox（删孤儿点 / 从 PG `child_chunks` 自愈补点 + 指数退避重试）；
  * 每 10 分钟定时 `reconcile_and_purge()` 升级为**双向对账**：清理 `soft_deleted` 与 `failed` 文档在 Qdrant 中的孤儿点，并核对所有生效手册 PG `COUNT(child_chunks)` 与 Qdrant 实际点数，发现缺失自动写 Outbox 自愈补齐。
* **2 核 CPU 过载快速拒绝与四级降级梯子**：
  * `model-service /v1/rerank` 内置有界并发准入（默认 `RERANK_MAX_CONCURRENCY=1`、`RERANK_MAX_INFLIGHT=2`），超额并发毫秒级返回 **HTTP 429 `RERANK_OVERLOADED`**，防止无界排队拖垮全体延迟（`/health` 暴露在飞数与拒绝计数）；
  * `HybridRetriever` 收到 429 立即跳过精排、按 Qdrant Hybrid RRF 序直出并向前端推送 **「快速模式（跳过精排 · RRF 直出）」** 提示，构成完整四级过载降级梯子：**正常精排 → RRF 快速模式 → 纯检索原文切片 → 快速拒绝**。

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
* 如需启用独立安全网关与轨道 C / 低密自动容灾：追加 `--profile cloud-gateway`（在 `.env` 配置 `ENABLE_INTENT_ROUTER=true`、`ENABLE_VLM_FALLBACK_EXPLAIN=true`、`ENABLE_CONTROLLED_REACT=true` 及 `CLOUD_GATEWAY_URL=http://cloud-llm-gateway:8400`；可选配置 `FALLBACK_CLOUD_API_*` 与本地内网 `LLM_BACKUP_*` / `VLM_BACKUP_*`）。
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
# 1. 运行全量单元、三轨道路由、安全网关红队、按密级容灾、端子图谱与过载保护回归测试
python -m unittest discover -s tests -q
# 或使用 pytest（含 Phase 1/2/冲突检测/容灾/图谱/Outbox/过载保护 40 项专项回归）：
pytest -v tests/test_intent_router_and_track_b.py tests/test_cloud_gateway_and_track_c.py

# 2. V2.7 离线抽取原厂手册电气端子与接线拓扑图谱（支持 --dry-run 预览 / --apply 幂等落库）
python scripts/extract_wiring_graph.py --models MD310,CP320 --dry-run
python scripts/extract_wiring_graph.py --models MD310,CP320 --apply

# 3. V2.2 离线图注批处理与双向量入库（支持 --dry-run / --persist / --index）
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
