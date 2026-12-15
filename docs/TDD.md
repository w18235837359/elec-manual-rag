# 技术设计文档（TDD）：企业内网电气设备说明书 RAG 系统

| 文档属性 | 内容 |
| :--- | :--- |
| **文档版本** | v2.2（三轮评审准入定稿版） |
| **关联需求文档** | [PRD.md](./PRD.md) |
| **生产目标环境** | Linux 服务器（≥ 32 vCPU / 128 GB RAM / 数据中心 GPU）+ Docker Compose + NVIDIA Container Toolkit（部署路径 `/opt/elec-manual-rag`） |
| **开发/演示适配** | Windows 11 + WSL2 + Docker Desktop + RTX 3060 6GB 单机演示（宿主机 LM Studio / Ollama 默认，保留 SGLang Profile） |

---

## 1. 系统架构与双网络隔离拓扑

系统采用 **`frontend_net` + `backend_net` 双网络拓扑**，严格收紧端口暴露面与跨网监控路径：

```mermaid
flowchart TD
    Client["局域网用户浏览器 / API 客户端"] -->|"HTTPS 443"| Nginx["宿主机 Nginx (TLS终结, 唯一外部入口)"]
    Nginx -->|"仅允许 127.0.0.1:8000"| App["rag-app (无状态多Worker + 安全静态前端)"]
    Prom["公司外部 Prometheus"] -->|"独立网段白名单 + Bearer Token (9090)"| MProxy["metrics-proxy (只读转发 /metrics)"]

    subgraph FrontendNet["frontend_net (普通 bridge — 仅挂 rag-app 与 metrics-proxy)"]
        App
        MProxy
        HostLLM["宿主机 LM Studio / Ollama (仅 B 档演示机可选, host.docker.internal)"]
        App -.->|"仅 B 档演示可选"| HostLLM
    end

    subgraph BackendNet["backend_net (Docker internal: true — 纯后端内核级断公网)"]
        MProxy -->|"仅转发 9090/metrics"| App
        App -->|"非Owner业务角色 app_rw / 无本地权限缓存直查"| PG[("postgres 16 (无宿主机端口)")]
        App -->|"API Key + doc_id 白名单过滤"| Qdrant[("qdrant (无宿主机端口)")]
        App -->|"HTTP 编码与精排"| ModelSvc["model-service (独立 Embedding & Reranker)"]
        App -->|"OpenAI兼容协议 (强制关闭思考模式 + 并发闸门)"| LLM["sglang (GPU Profile)"]

        Worker["rag-worker (非root只读沙箱 / SKIP LOCKED 队列 / 对账)"] --> PG
        Worker --> Qdrant
        Worker --> ModelSvc
    end
```

### 网络边界与出站安全真实声明
1. **业务入口防绕过 HTTPS**：生产环境 `rag-app` 仅绑定 `127.0.0.1:8000:8000`（或由防火墙限定仅接受内网 Nginx IP 流量），彻底封堵局域网绕过 HTTPS 直连 8000 端口；本地演示环境可通过 `docker-compose.dev.yml` 绑定宿主机局域网端口。
2. **监控端口跨网采集**：外部公司 Prometheus 无法穿透 `internal: true` 的 `backend_net`，故由独立极轻量只读转发容器 `metrics-proxy`（挂双网，仅映射监控白名单可访问的 `9090` 端口 + 强 Bearer Token 校验）将采集请求转发至 `rag-app:9090/metrics`，绝不在 8000 业务端口裸露指标。
3. **纯后端断网与双网出站控制**：`postgres`、`qdrant`、`model-service`、`rag-worker`、`sglang` 仅在 `backend_net (internal: true)`，无公网路由且无宿主机端口；挂双网的 `rag-app` 由 **宿主机 `iptables / DOCKER-USER` 出站白名单** + **应用层 `OutboundGuard` 域名/IP 白名单** 协同封锁外联。

---

## 2. 安全架构、防绕过权限闭环与密钥管理

### 2.1 认证、吊销、防暴破与前端安全
* **单一 JWT 算法**：锁定 **`HS256`**（≥ 256-bit 随机环境变量密钥，支持 `kid` 多密钥平滑轮换）；通过 **`HttpOnly; SameSite=Strict`** Cookie 下发（生产 HTTPS 加 `Secure` + `X-CSRF-Token` 双提交），禁止存入 `localStorage`。
* **多 Worker 无缓存直查，保证真·秒级吊销**：
  > 修正多 Uvicorn Worker 进程内本地缓存无法跨进程失效的缺陷：安全关键校验（`users.is_active`、`users.token_version`、`must_change_password` 及 PG 实时 `allowed_doc_ids` 白名单）在 V1 规模（≤ 500 份文档）下单次主键/索引查询 `< 2 ms`，**明确取消进程内本地缓存，每次请求直查 PostgreSQL**（未来超千份文档高 QPS 扩展时，采用 PG `LISTEN/NOTIFY` 跨 Worker 广播失效）。
* **防暴破与 XSS 净化**：登录按 `username + IP` 限流，连续错 5 次锁定 15 分钟；前端采用严格白名单转义渲染全部 Markdown 与引用切片输出。

### 2.2 堵住 4 个权限绕过路径的硬设计
1. **堵住“借发新版降密”**：`doc_admin` 上传已有 `doc_family_id` 的新版本时，后端校验 `SENSITIVITY_RANK[new] >= SENSITIVITY_RANK[family_current_max]`，试图降密直接返回 `403 Forbidden`；合规降密只能由 `sec_admin` 发起并留存审计。
2. **堵住“`sys_admin` 重置密码冒用高密级账号”**：
   * 密码重置只签发**一次性随机口令**并置 `must_change_password = True`；处于该状态的用户除 `POST /api/v1/auth/change-password` 外，所有业务接口一律返回 `403 PASSWORD_CHANGE_REQUIRED`；
   * 若目标账号为高密级角色（`rd_engineer` / `doc_admin` / `sec_admin` / `auditor`）或持有有效 `L3/L4` 授权，重置操作必须经 **`sec_admin` 二次复核确认** 才生效，同时触发内部告警通知目标用户本人。
3. **堵住“`sec_admin` 自批授权”与 L4 审批闭环**：
   * `user_document_grants` 设数据库级硬约束 **`CHECK (granted_by <> user_id)`**；
   * `L4_RESTRICTED` 授权实行 **双人审批表（`grant_requests`）**：必须由两名不同审批人（`sec_admin` + 文档所属业务负责人或另一名 `sec_admin`，数据库硬约束 `approver_1 <> approver_2 AND approver_1 <> target_user_id AND approver_2 <> target_user_id`）会签通过后才写入生效授权；`sec_admin` 自身查阅高密级业务文档也须走此流程。
4. **修复“发新版/回滚导致授权丢失”**：
   * `user_document_grants` 按 **`doc_family_id`** 授权（`UNIQUE(user_id, doc_family_id)`），文档族升级新版本或回滚历史版本时已授权用户权限平滑延续。

### 2.3 审计表防篡改、L3/L4 字段加密与密钥治理
* **防篡改审计（非 Owner 角色 + 哈希链）**：
  * 数据库角色严格分离：`schema_owner`（仅迁移与月度分区维护任务使用）与 `app_rw`（应用常规连接角色）。对 `app_rw` 执行 `REVOKE UPDATE, DELETE, TRUNCATE ON admin_audit_logs`——由于 `app_rw` 非表 Owner，即使应用被攻破也无法篡改历史审计记录；
  * 每条 `admin_audit_logs` 计算并存储 **`prev_hash` + `row_hash = SHA256(prev_hash || canonical_fields)`** 哈希链，并支持异步外送企业 `syslog / SIEM`；
  * **审计全覆盖**：除管理操作外，**`auditor` 的每一次审计查阅行为**及**任何特批解密 `L3/L4` Trace 载荷的操作**均强制写入 `admin_audit_logs`。
* **`query_traces` 密级加密边界**：
  * 当命中最高密级 `max_sensitivity IN ('L3_CONFIDENTIAL', 'L4_RESTRICTED')` 时，**`raw_query`、`rewritten_query`、`retrieval_hits`（文本部分）、`answer`、`citations` 全部打包做 AES-256-GCM 应用层加密存入 `encrypted_sensitive_payload (BYTEA)`**，明文字段置 `NULL`；仅在明文列保留非敏感运营指标（`doc_ids`, `pages`, `scores`, `ttft_ms`, `refused`, `verification_warnings`）与脱敏摘要；
  * 解密权限定：仅允许**提问本人**（且当前仍保有对应 `doc_family_id` 权限）或走双人审批的合规取证流程解密；**`auditor` 无权获取解密密钥，仅查看元数据与脱敏摘要**。
* **日志留存合规（≥ 180 天）**：`query_traces` 与 `admin_audit_logs` 均按月声明式分区，在线热存 90 天 + 加密冷归档留存，**总保留期 ≥ 180 天**（符合《网络安全法》第 21 条与等保 2.0）。
* **密钥治理与轮换规范**：

| 密钥类型 | 保管方式与访问控制 | 轮换策略 |
| :--- | :--- | :--- |
| **JWT 签名密钥 (`JWT_SECRET_KEYS`)** | 环境变量 / Docker Secret（`0400`），仅 `rag-app` 可读 | 每 90 天通过 `kid` 双密钥平滑轮换 |
| **L3/L4 字段加密密钥 (`TRACE_ENC_KEYS`)** | 独立 KMS / Vault 或 `sec_admin` 托管 Secret，记录 `enc_key_version` | 每 180 天轮换新版本密钥，旧数据按版本解密或后台重加密 |
| **备份加密公钥/密钥 (`BACKUP_ENC_KEY`)** | 物理隔离离线托管（严禁与备份文件同盘存放） | 按季度轮换，定期恢复演练验证 |

* **残余风险声明**：见 [PRD.md](./PRD.md) 第 2.2 节，宿主机 `root` 与 PG `superuser` 风险通过堡垒机、OS 隔离、LUKS 磁盘加密与 `pgaudit` 制度缓释。

### 2.4 许可证逐项核验（100% 商用宽松，零 AGPL / Research License）
* 解析链：`Docling` (MIT) + `pdfplumber` (MIT) + `pypdfium2` (Apache-2.0/BSD)（彻底剔除 AGPL PyMuPDF）。
* 基础设施与前端：`FastAPI` (MIT)、`Qdrant` (Apache-2.0)、`PostgreSQL` (PostgreSQL License)、`SGLang` (Apache-2.0)。
* 模型逐项核验：**`Qwen/Qwen3-14B`（Apache-2.0）**、**`Qwen/Qwen3-8B`（Apache-2.0）**、**`Qwen/Qwen3-4B`（Apache-2.0）**；Embedding **`BAAI/bge-m3`（MIT）** / **`intfloat/multilingual-e5-small`（MIT）**；Reranker **`BAAI/bge-reranker-v2-m3`（MIT）** / **`BAAI/bge-reranker-base`（MIT）**。

---

## 3. 硬件规格、显存预算、Qwen3 思考模式关闭与窗口硬校验

### 3.1 分档硬件规格与精确显存/CPU 隔离规划

| 维度 | A 档：企业生产基准（1× A10 24GB，须 W1 压测校准） | B 档：开发演示机（RTX 3060 6GB 单机） |
| :--- | :--- | :--- |
| **整机计算规格** | **Linux 服务器：≥ 32 vCPU / 128 GB RAM / 500 GB NVMe** + 1× **NVIDIA A10 24GB**（Ampere 600 GB/s，推荐）或 L40S 48GB（高并发）<br>*注：Ampere 架构的 A10 不支持 FP8 硬件加速（且 14B FP8 约 15 GB），故 A10 明确采用 **AWQ（~9 GB）**；FP8 仅限 L4/L40S 等 Ada 架构卡* | Windows 11 (WSL2) + RTX 3060 **6GB 显存** + 16GB+ RAM（单机仅作功能演示，不参与验收） |
| **Reranker 位置与延迟** | **`model-service` 将 `BAAI/bge-reranker-v2-m3` 移上 GPU（FP16 约 1.1 GB 权重 + ~1.2 GB 运行峰值，计 2.5 GB 预算）**，候选收紧至 **`top_k ≤ 15`** 且单段 ≤ 450 tokens，精排降至 **40–80 ms**，满足检索 P95 ≤ 0.6s；单条 Query 的 `bge-m3` 编码放多核 CPU（< 30 ms）或双卡独立卡 | `model-service` 强制 `DEVICE=cpu`：`intfloat/multilingual-e5-small`（384 维中英双语，~470 MB RAM）+ `BAAI/bge-reranker-base`（~1.2 GB RAM，候选 `top_k ≤ 12`），**0 GB 显存** |
| **LLM 推理与显存顺序** | Compose `depends_on` 保证 **`model-service` 健康就绪后再启动 `sglang`**；`sglang` 跑 `Qwen3-14B-AWQ`（或压测优选 `Qwen3-8B`），设 `--mem-fraction-static 0.70`（~16.8 GB = 9.0 GB 权重 + ~7.8 GB KV Cache），留出 **2.5 GB 给 GPU Reranker + 4.7 GB 给 CUDA 上下文/余量**；若采购双卡则严格 `CUDA_VISIBLE_DEVICES=0`（SGLang）与 `1`（model-service）物理隔离 | 默认直连宿主机 **LM Studio / Ollama**（如 `Qwen3.5-4B` Q4 ~2.7 GB，`num_ctx=4096`）；可选 `--profile sglang` 跑 `Qwen3-4B-AWQ`（`--mem-fraction-static 0.70 --context-length 4096` ≈ 4.2 GB） |
| **Docling Worker 与绑核** | `rag-worker` 跑 CPU，通过 Compose `cpus` / `cpuset` 限制迁移期最多占用 50% CPU 核心（支持 `--scale rag-worker=4`），避免与在线查询争抢 CPU | `rag-worker` 跑 CPU 单并发异步执行 |
| **32B 裁判模型评测** | **不与线上抢卡**：安排于上线前独立验收测试机，或上线后夜间维护窗口停服切换评测容器执行 | B 档不跑 32B 生产验收 |

### 3.2 强制关闭 Qwen3 默认思考模式（`<think>` 陷阱修复）
Qwen3/Qwen3.5 系列默认开启 `<think>...</think>` 推理链，会大幅拖长 TTFT、吞噬 `max_tokens` 预算并破坏 JSON 结构化改写与引用校验：
* **配置项显式锁定**：`LLM_ENABLE_THINKING=false`（默认关闭）。
* **SGLang 请求参数**：所有 `/v1/chat/completions` 请求统一附加 `chat_template_kwargs={"enable_thinking": False}`；
* **OpenAI 兼容（LM Studio）/ Ollama 请求参数**：显式传递 `reasoning_effort="none"` / `think: false`，并在客户端响应层内置防御性 `StreamThinkStripper` `<think>...</think>` 流式剥离器及自动化单元测试验证。

### 3.3 并发准入控制（Admission Control）与降级机制
* 在 PostgreSQL 中通过 `llm_concurrency_slots` 表实现跨进程并发闸门（配置 `MAX_CONCURRENT_LLM_REQUESTS`：A 档单卡 A10 默认 `6`，B 档 3060 默认 `1`；`LLM_QUEUE_TIMEOUT_SEC=5.0`）：
  * 并发满载但队列有余位 → 立即推送 SSE **`event: queued`**（含排队位置与预计等待），避免请求无序涌入推理服务引发集体超时；
  * 队列已满、排队超 5s 或 LLM 探活失败/超时 → 自动无缝触发 **Retrieval-Only 降级模式**，推送 `event: degraded`，照常返回代码置顶安全警示、精确排序原文切片与页码，保障现场排查不中断！

### 3.4 分档上下文 Token 预算硬校验
每次调用 LLM 前，由代码硬校验 `system + history + context + safety_warning + max_output_tokens <= context_length`，超限按“裁剪最老历史 → 裁剪低分父块”确定性收缩：

| Token 分配项 | A 档（`context_length = 8192`） | B 档（`context_length = 4096`） |
| :--- | :--- | :--- |
| 静态 System Prompt + 安全规范 | ≤ 450 | ≤ 450 |
| 多轮历史窗口 | ≤ 800（近 3 轮） | ≤ 500（近 2 轮） |
| 检索父块上下文预算 | **≤ 3,500**（Top-3 父块，单父块 ≤ 1,200） | **≤ 2,100**（Top-4 父块，单父块 ≤ 900） |
| 置顶安全警示独立槽位 | ≤ 300 | ≤ 250 |
| 最大输出 (`max_tokens`) | **1,024** | **768** |
| **预算总计 / 安全余量** | **6,074 / 8,192**（余量 2,118） | **≤ 4,096**（含安全余量） |

* **多型号分组配额**：命中 2–3 个型号时 Round-Robin 均分父块预算，避免单一型号霸占全部上下文槽位。

---

## 4. 数据一致性、沙箱入库、双源安全警示与双模式校验

### 4.1 文档状态机（墓碑延迟物理删）与 Worker 沙箱化

```mermaid
stateDiagram-v2
    [*] --> pending : 上传PDF(大小/魔数/防降密校验)
    pending --> parsing : 沙箱Worker(SKIP LOCKED)领单
    parsing --> indexing : 解析+警示抽取+切分(parent/child落PG)
    indexing --> ready : Qdrant幂等写完 & 同族旧版置superseded
    parsing --> failed : 解析异常/超时强杀
    indexing --> failed : 写入异常
    failed --> pending : 管理员重试(重置attempts)
    ready --> superseded : 同doc_family新版就绪(is_active=false)
    superseded --> ready : 版本回滚(PG单事务切换is_active)
    ready --> soft_deleted : 删除(立即置is_active=false, 清Qdrant点, 设purge_after=+180天)
    superseded --> soft_deleted : 软删除历史版
    failed --> soft_deleted : 软删除失败记录
    soft_deleted --> purged : 过180天留存期定时物理擦除PDF与PG记录
```

* **墓碑 + 延迟物理删除（解决硬删与 180 天留存冲突）**：删除文档立刻将其 `status='soft_deleted', is_active=false` 并清除 Qdrant 向量点（在线检索瞬间不可见），原始 PDF 与 PG 记录保持受控归档至 `purge_after = NOW() + 180 days`（支撑 180 天内 Trace 审计溯源），到期后由清理任务执行物理擦除。
* **不可信 PDF 解析沙箱化（`rag-worker`）**：
  * 以非 `root` UID 运行、`read_only: true` 根文件系统（仅挂载受限 `tmpfs /tmp` 与数据卷）、容器级内存与 CPU 硬限额、每 50 页批处理在独立子进程中执行并配 **300 秒硬超时强杀**，防恶意畸形 PDF 导致 OOM 或挂死。
* **PG 唯一权限真源 & `child_chunks` 落 PG**：Qdrant 仅存不可变 Payload（`doc_id`, `chunk_id`, `parent_id`, `brand`, `applicable_models`, `chunk_type`, `page_start`, `page_end`, `has_safety_warning`, `snippet`），使用专属 `ELEC_RAG_NAMESPACE = UUID("6f4a8c2e-9b3d-4e7a-a1c5-8d2f0e9b4a71")` 生成确定性 `uuid5` 点 ID；PG 保存全部 `child_chunks`，支持零重解析 PDF 蓝绿重建 Qdrant Collection 并原子切换 Alias（`manual_chunks_prod` / `manual_chunks_baseline` 独立隔离防 IDF 污染）。

### 4.2 Embedding 前缀规范、512 上限校验与切分策略
* **模型前缀自动注入**：`model-service` 按模型类型自动封装前缀——`intfloat/multilingual-e5-*` 入库切片自动加 **`"passage: "`**, 在线查询自动加 **`"query: "`**；`bge-m3` 原样输入。
* **Embedding Tokenizer 硬校验**：`structural`（默认主策略：`target_child_tokens=320`, `max_child_tokens=450`, `min_child_tokens=80`, `overlap_sentences=1`）与 `semantic_dynamic`（消融实验策略）切分时，**强制使用当前 Embedding 模型自带的 Tokenizer 校验每个子块 `≤ 450 tokens`**，留足前缀与特殊 token 余量，严防超 512 静默截断！
* **块级适用型号与最长边界匹配**：`device_model_dict` 按 `UNIQUE(brand, canonical_model)` 存储；正则匹配器按字符串长度降序排列并加 `(?<![A-Za-z0-9_-])MODEL(?![A-Za-z0-9_-])` 边界约束，彻底杜绝 `MD500` 误匹配 `MD500E`。

### 4.3 双源安全警示置顶与防警告疲劳机制
1. **入库双层警示抽取**：解析每份说明书时，除提取各章节局部警示框存入 `parent_chunks.safety_warning_text` 外，专门扫描前言/安全须知章节提取 **文档级通用强制警示** 存入 `documents.global_safety_warnings (JSONB)`，并按风险操作类别打标（`wiring` 接线、`disassembly` 拆盖/维护、`power_on` 上电调试、`high_voltage` 高压/放电），同时自动剔除术语图例页与同页重复项。
2. **在线按操作意图自动关联**：`query_processor` 检测用户提问是否涉及高风险操作（如“接线/端子/拆盖/更换/上电/测量/维修”），即使召回的局部父块未重复写“断电等待 10 分钟”，后端自动从 `documents.global_safety_warnings` 关联提取该文档对应操作类别的通用强制警示。
3. **防疲劳去重与 `DANGER` 永不折叠**：将“局部父块警示 + 关联通用警示”按命中型号过滤、去重、按严重度（`DANGER > WARNING > CAUTION`）排序后，通过独立 SSE 事件 **`event: safety_warning`** 在正文前硬推送置顶：`DANGER` 强制全展开不可折叠，其余默认最多 3 条、多余项折叠显示。

### 4.4 SGLang 严谨配置、Rerank 标定与双模式校验器
* **SGLang 细节**：RadixAttention 默认开启；Prompt 固定公共前缀排布以降低 System Prompt 与多轮历史前缀的 Prefill 计算开销；显式关闭思考模式。
* **Reranker 标定**：Cross-Encoder 显式指定 `activation_fn=torch.nn.Identity()` 获取原始 logit 后执行单次 `sigmoid` 归一化（避免 `sentence-transformers` v3+ 二次 Sigmoid 压缩分数），通过 `eval/calibrate_threshold.py` 标定拒答阈值。
* **双模式确定性后置校验器**：校验 `[n]` 脚标合法性与电气数值/单位/故障码原文匹配（内置全半角、单位换算 `kW↔W`/`kV↔V`/`mA↔A`/`min↔s`、范围符、中文数字规范化）；普通流式模式完成后发 `event: verification` 告警条，严格模式先内存缓冲校验通过才下发、发现未匹配数值直接拦截降级为原文卡片。

---

## 5. PostgreSQL 完整数据模型（18 张表 + 按月分区 + 不可篡改审计）

完整建表 DDL 见 [`app/storage/schema.sql`](../app/storage/schema.sql)，核心表族如下：

| 表名 | 核心职责 |
| :--- | :--- |
| **`departments` / `users`** | 企业部门字典防呆真源、8 类角色（含三员与 `super_admin`）、一次性密码强改密与 `token_version` 秒级吊销 |
| **`password_reset_approvals` / `grant_requests` / `user_document_grants`** | 高密重置二次复核、L4 双人审批会签（数据库硬约束防自批）及按 `doc_family_id` 持久化授权 |
| **`document_families` / `documents` / `emergency_purge_requests`** | 文档族密级唯一真源、版本状态机、文档级通用警示、墓碑延迟删除与 L4 双人紧急物理清除 |
| **`ingestion_jobs`** | `SKIP LOCKED` 异步队列 + 10 分钟可见性超时回收 + 死信 |
| **`parent_chunks` / `child_chunks`** | 完整父块（≤ 1200 token）与持久化子块（≤ 450 token，支持不重解析 PDF 蓝绿重建 Qdrant） |
| **`device_model_dict`** | 品牌 + 标准型号联合唯一词典，驱动最长边界匹配与未知型号防误召回 |
| **`sessions` / `messages` / `feedback`** | 多轮会话、权限重验历史消息与用户质量反馈台账（含问题摘要与命中页码溯源） |
| **`llm_concurrency_slots`** | 跨进程 LLM 并发闸门槽位表 |
| **`query_traces` / `admin_audit_logs`** | 按月声明式分区；总留存 ≥ 180 天；L3/L4 Trace AES-256-GCM 加密；审计表非 Owner 禁止 `UPDATE/DELETE` + SHA-256 哈希链 |
| **`eval_runs`** | 评测与消融实验结果快照 |

---

## 6. REST & SSE API v1 契约规范

统一前缀 `/api/v1`，除登录与极简探活外全量强制验证 `HttpOnly` Cookie JWT（兼容自动化客户端 `Authorization: Bearer`），每次直查 PG `is_active` / `token_version` / `must_change_password`。

| 模块 | 核心接口 | 权限与契约要点 |
| :--- | :--- | :--- |
| **认证** | `POST /api/v1/auth/login`<br>`POST /api/v1/auth/logout`<br>`POST /api/v1/auth/change-password`<br>`GET /api/v1/auth/me` | 登录限流 + 5 次锁 15 分钟；一次性密码用户仅允许调 `change-password` |
| **部门、用户与双人授权** | `GET/POST/DELETE /api/v1/departments`<br>`GET/POST/PUT/DELETE /api/v1/users`<br>`PATCH /api/v1/users/{id}/status`<br>`POST /api/v1/users/{id}/reset-password`<br>`POST /api/v1/users/reset-approvals/{req_id}/approve`<br>`PATCH /api/v1/users/{id}/role`<br>`POST /api/v1/grants/requests` / `approve` / `DELETE /api/v1/grants/{grant_id}` | 部门字典防呆；三员分立 + `super_admin` 全权 CRUD；高密级重置须 `sec_admin` 复核；`L4` 授权须双人会签且禁自批；全部写入防篡改 `admin_audit_logs` |
| **文档与存量导入** | `POST /api/v1/documents/upload`<br>`POST /api/v1/documents/batch-import`<br>`GET /api/v1/documents?page=1&page_size=20`<br>`GET /api/v1/documents/{id}/versions`<br>`POST /api/v1/documents/{id}/rollback`<br>`PATCH /api/v1/documents/{id}/sensitivity`<br>`DELETE /api/v1/documents/{id}`<br>`GET /api/v1/jobs/{job_id}` | 大小/魔数校验 + 部门防呆 + 禁止借新版降密；宿主机挂载只读共享盘路径供 `batch-import` 分批夜间入库；删除走墓碑延迟物理删 |
| **型号词典** | `GET/POST/PUT/DELETE /api/v1/models-dict` | `doc_admin` / `super_admin` 维护品牌+标准型号+别名+故障码正则（普通查询用户自动隐藏正则） |
| **会话与流式问答** | `GET/POST/DELETE /api/v1/sessions`<br>`GET /api/v1/sessions/{id}/messages`<br>`POST /api/v1/chat/stream` | `auditor` 禁止调用；完整 SSE 事件流：`queued` → `meta` → `safety_warning` → `citations` → `token`（或 `clarify` / `refused` / `degraded`）→ `verification` → `error` → `done` |
| **反馈与只读审计** | `POST/GET /api/v1/feedback`<br>`GET /api/v1/traces` / `GET /api/v1/traces/{trace_id}`<br>`GET /api/v1/audit-logs` | 反馈台账屏蔽 L1/L2 低权限用户；`auditor` 只读查全部审计日志与脱敏 Trace 摘要（查阅行为自审计） |
| **运维与评测** | `GET /api/v1/health`（极简 `{"status":"ok"}`）<br>`GET /api/v1/admin/health/detail`<br>`POST /api/v1/admin/reindex`<br>`GET /api/v1/eval/runs` | `/metrics` 经由 `metrics-proxy` 9090 端口 + IP 白名单 + Token 暴露给公司外部 Prometheus |

---

## 7. 运维、三合一加密备份、监控与工程结构

* **三合一加密备份与恢复对账**：`scripts/backup.sh` 同步打包 PG `pg_dump -Fc` + Qdrant Snapshot（API Key）+ 原始 PDF 卷 `data/uploads/`，支持离线公钥加密；`scripts/restore.sh` 恢复后强制执行 `reconcile`（以 PG `child_chunks` 为真源修补 Qdrant 快照时间差）。
* **镜像与离线内网交付**：提供 `scripts/export_offline_bundle.sh` 支持纯内网离线镜像与权重打包交付；提供 `scripts/start.sh` / `scripts/stop.sh` 支持 Linux / WSL2 / Windows 双击一键启停。
* **完整项目工程手册**：详见 [`docs/PROJECT_GUIDE.md`](./PROJECT_GUIDE.md) 与 [`docs/DIRECTORY_OVERVIEW.md`](./DIRECTORY_OVERVIEW.md)。
