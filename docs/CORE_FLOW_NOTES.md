# ElecManual RAG 核心链路速记笔记（存 & 检索问答）

> 本笔记提炼自 V1.0 实机代码，聚焦系统最核心的两条大动脉：**离线入库（存）**与**在线检索问答（查与答）**，用 `Q / K / V` 视角一页看透。

---

## 零、极简原话速背版（10 秒背完）

### 存（入库）
- 首先经过 **`routes_docs`** 做鉴权、部门防呆、防降密与 PDF 落盘，为下一步 `worker` 子进程拆书切分做准备。它一共管理 **5 张表（3 张操作表 + 2 张安全表）**：文件族（`document_families`）、文件具体版本（`documents`）、异步工单（`ingestion_jobs`）、防篡改审计日志（`admin_audit_logs`）以及双人防泄密紧急销毁表（`emergency_purge_requests`）；平时上传写前 4 张表立刻返回 **`202`**（低延迟、防 60s 网关超时、隔离重活、崩溃可续跑）。
- 经过 **`worker`** 抢单、锁单（`FOR UPDATE SKIP LOCKED`），避免多 Worker 重复解析。
- **`pdfplumber_parser` + `chunker`** 进行子进程分批拆书与切分：先拼**父块（映射成原文 V，答得全）**，再从父块切出**子块（映射成索引 K，搜得准）**，统计真实 token 量。
- **`tokenizer` + `model_client`** 转出 2 个向量：**语义稠密向量（Dense）** + **关键词稀疏向量（Sparse）**，先存入 **Qdrant 向量数据库**（仅存不可变字段）。
- 最后剩下**可变的状态（密级/部门/授权/生效版本）** + **完整原文 V（`parent_chunks`）** + **子块重建备份（`child_chunks`）**，用 **`postgres`** 单事务放入 PG 库并切换 `is_active = TRUE` 生效。

### 检索与问答（查 + 答）
- **`query_processor`** 检查用户输入（认品牌/型号，拦截未收录，多轮追问补全代词）
- → **`hybrid_retriever`**（PG 实时算权限白名单 → 拿 Q 撞 Qdrant 的 K 做混合粗排 + `bge-reranker` 精排 → 回 PG 捞出 Top-4 原文 V）
- → **`prompts`**（把系统提示词 + 刚捞出的原文 V + 用户问题打包）
- → **`llm_client`**（喂给本地 `Qwen3.5-4B` 大模型流式生成答案）
- → **`verifier`**（核对最后结果里的 `[1]` 引用编号、电气数值与故障码到底对不对）
- 全程由 **`orchestrator`** 负责中心调用 + 拦截/降级兜底（并把红框 `DANGER` 安全警示强制置顶）。

---

## 一、离线入库链路（存）

### 1. 一句话核心流程（精炼版）
1. **前台安检收件（`api/routes_docs.py`）**：先验证上传 PDF 的用户权限、部门防呆、防降密与 PDF 文件头；原件存入数据盘卷 `/data/uploads/`，同时在 PostgreSQL 写入 `documents`（此时 `is_active=FALSE`）和 `ingestion_jobs` 队列两笔记录，立刻返回 `202`（不卡网页）。
2. **后台抢单锁单（`app/worker.py`）**：独立 `rag-worker` 容器通过 PostgreSQL `FOR UPDATE SKIP LOCKED` 抢单、锁单，避免多 Worker 重复解析（崩溃超 10 分钟自动回收重跑）。
3. **沙箱拆书与父子切分（`pdfplumber_parser.py` + `chunker.py`）**：
   - 独立子进程每 50 页一批拆书（300 秒强杀防炸弹），跳过目录页与超复杂 CAD 矢量图，抽取表格 Markdown 并挖掉正文重复字；
   - **先合成父块（原文 V，≤ 900 token）**：长表拆分自动复写表头，配合 `model_matcher.py` 打块级型号、`safety_extractor.py` 抽局部与手册级安全警示；
   - **再从父块切出子块（索引原料，≤ 450 token）**：顶部拼「品牌 + 型号 + 章节」前缀，并调 `model_client.count_tokens()` 核对真实 Token 量（防超 512 截断）。
4. **双路向量化并先写 Qdrant（`model_client.py` + `tokenizer.py` → `qdrant_store.py`）**：
   - `model_client`（`multilingual-e5-small`，带 `passage:` 前缀）算出 **语义稠密向量（Dense）**；
   - `tokenizer`（`ElectricalTokenizer`）算出 **电气关键词稀疏向量（Sparse）**；
   - 以 `UUIDv5(doc_id:chunk_index)` 幂等存入 **Qdrant 向量数据库**，Payload **仅存不可变属性**（此时 PG 尚未激活，线上不可见）。
5. **最后 PG 单事务落盘原文 V 并原子激活（`storage/postgres.py`）**：
   - 将 **父块原文 V（`parent_chunks`，唯一正本真源）**、**子块文本（`child_chunks`，重建索引备份）** 与全部 **可变状态** 写入 PostgreSQL；
   - 同事务将旧版本置为 `superseded`、新版本置为 `is_active=TRUE, status='ready'`，1 毫秒无感上线。

### 2. 流程图
```text
管理员上传 PDF
   ▼ routes_docs.py        ──▶ 验权/部门防呆/防降密/PDF头 → 存硬盘 → PG写documents(未激活)+入队 → 秒回 202
   ▼ worker.py             ──▶ PG FOR UPDATE SKIP LOCKED 抢单锁单（防重复、崩了10分钟回收）
   ▼ pdfplumber_parser.py  ──▶ 子进程50页一批拆书（扔目录、抽表Markdown并去重复字）
   ▼ chunker.py            ──▶ 先拼父块(原文 V，复写表头+抽警示) → 再切子块(索引原料) → 核对真实 Token 量
   ▼ model_client + tokenizer ──▶ 算语义稠密向量(Dense) + 电气关键词稀疏向量(Sparse)
   ▼ qdrant_store.py       ──▶ 先写 Qdrant（只存不可变字段；此时 PG 未激活，线上搜不到半成品）
   ▼ postgres.py           ──▶ 单事务落盘 parent_chunks(V) + child_chunks(备份) → 切 is_active=TRUE 原子生效
```

### 3. 不可变（Qdrant）vs 可变（PostgreSQL）速查
| 存放位置 | 存放内容 | 原因 |
| :--- | :--- | :--- |
| **Qdrant（只存不可变索引 K）** | `doc_id`、`chunk_id`、`parent_id`、品牌、型号、页码、前 400 字 `snippet`、双路向量 | 定版 PDF 的文本、页码与向量永远不变，写完无需改动 |
| **PostgreSQL（唯一真源 + 全部可变状态）** | **原文 V**（`parent_chunks`）、子块备份（`child_chunks`）、**密级 L1–L4**、**允许部门**、**特批授权**、**生效版本 `is_active`**、**软删除标记**、**账号/角色状态** | 权限、密级、版本和员工状态随时会变；只在 PG 改一行 1ms 全网生效，彻底避免双库权限不一致 |

### 4. `routes_docs` 的「3 张操作表 + 2 张安全表」与快返 `202`
| 分类 | 表名 | 职责与触发时机 |
| :--- | :--- | :--- |
| **操作表 ①** | `document_families` | 文件族（家长表）：挂密级 L1–L4 与受控部门，防发新版/回滚时丢授权或降密 |
| **操作表 ②** | `documents` | 文件具体版本表：记 `v1.0/v2.0` 与 `is_active` 生效态（上传时先锁 `FALSE`） |
| **操作表 ③** | `ingestion_jobs` | 异步工单表：给后台 `worker` 领单干活与汇报进度条 |
| **安全表 ①** | `admin_audit_logs` | 防篡改 SHA-256 哈希链审计日志：每次上传/改密/回滚/删文档全部黑匣子留痕 |
| **安全表 ②** | `emergency_purge_requests` | 双人防泄密紧急销毁审批表（事故核按钮）：平时上传不碰，仅误传绝密时双人审批立刻物理粉碎，不等 180 天 |

> **为什么写完立刻返 `202 Accepted`？** ① 几十毫秒低延迟，防 Nginx/浏览器 60s 网关超时掐线；② 把耗时的 PDF 解析隔离给后台 `worker`，不堵死前台查手册；③ 前端可拿 `job_id` 轮询实时进度条；④ 工单已落 PG，断电重启自动续跑不丢单。

---

## 二、在线检索与问答链路（查与答）

### 1. 一句话核心流程（`Q / K / V` 视角）
1. **审题与输入检查（`generation/query_processor.py`）**：识别问题中的品牌/型号/未知型号，拦掉未收录品牌或型号；多轮代词追问时补全成独立问题（首轮完整提问 0ms 直通）。
2. **权限过滤 + 混合检索 + 精排捞原文 V（`retrieval/hybrid_retriever.py`）**：
   - 先去 **PostgreSQL** 实时计算当前用户的权限白名单 `allowed_doc_ids`（无缓存直查，撤销秒级生效）；
   - 通过 `model_client`（`e5-small`，带 `query:` 前缀）把问题 Q 转成 **语义稠密向量**，通过 `tokenizer` 转成 **电气关键词稀疏向量**；
   - 拿着 Q + 白名单去撞 **Qdrant 里的 K**，做 Dense + Sparse **RRF 混合粗排**；
   - 调 `model_client.rerank()` 由 **`bge-reranker-base`（Cross-Encoder）精排打分**，低于阈值（`0.35`）直接拒答（精排不可用时自动保底走 RRF + 余弦门控）；
   - 按高分 `parent_id` 去重、同页折叠，**回 PostgreSQL 捞出 Top-4 完整父块原文 V**（L3/L4 自动解密，多型号时 Round-Robin 公平分预算）。
3. **安全警示置顶（`ingestion/safety_extractor.py`）**：合并局部警示与手册级通用警示，`DANGER` 强制展开不可折叠，先推前端置顶。
4. **组装提示词并喂给本地大模型（`generation/prompts.py` + `llm_client.py`）**：
   - 把 **`系统提示词 + 捞出的原文 V + 用户问题 Q`** 严格卡在 `4096 Token` 预算内打包；
   - 通过 `llm_client` 喂给宿主机本地 **`Qwen3.5-4B`**（自动传 `reasoning_effort="none"` 关思考）流式生成带 `[1][2]` 引用的答案。
5. **防幻觉质检（`generation/verifier.py`）**：核对回答里的 `[1]` 脚标、电气数值（支持 `kW↔W`、`mA↔A` 等单位换算）和故障码是否忠实于原文 V，输出校验通过/告警标记。
6. **中心调度与兜底（`generation/orchestrator.py`）**：全程按 1→5 串联调度，并负责越权/未收录/低分截停、高并发 PG 槽位满载自动降级为「纯检索模式」以及审计 Trace 落库。

### 2. 流程图
```text
用户问题 Q
   ▼ query_processor.py   ──▶ 认品牌/型号/拦未收录（多轮追问时补全代词）
   ▼ hybrid_retriever.py  ──▶ PG实时白名单 → 拿 Q(稠密+稀疏) 撞 Qdrant 的 K(RRF粗排) → bge-reranker 精排 → 回 PG 捞 Top-4 原文 V
   ▼ safety_extractor.py  ──▶ 合并双源保命警示，先推红框 DANGER 强制置顶
   ▼ prompts + llm_client ──▶ 「系统提示词 + 原文 V + 问题 Q」(卡4096预算) → 喂给本地 Qwen3.5-4B 流式作答
   ▼ verifier.py          ──▶ 核对回答中的 [1] 引用编号、电气数值与故障码，防幻觉质检
   ▲ (全程由 orchestrator.py 居中调用 + 拦截/降级兜底 + 写入 query_traces 审计台账)
```

---

## 三、5 条防混速记口诀

1. **父子块 = V / K 映射**：**子块映射成 `K`（进 Qdrant，短小精悍搜得准）**，**父块映射成 `V`（进 PG，上下文完整答得全）**，解决传统切分“切短缺上下文、切长搜不准”的两难。
2. **向量别说反**：**语义密密麻麻（稠密 Dense，`e5-small`）**，**关键词稀稀拉拉（稀疏 Sparse，`ElectricalTokenizer`）**。
3. **两个 `*_client.py` 别弄混**：
   - `retrieval/model_client.py` → 连内网 `model-service`（管 **Embedding 算向量** + **Reranker 精排**，**存和查都用它**，保证用同一把尺子）；
   - `generation/llm_client.py` → 连宿主机 LM Studio（只管 **`Qwen3.5-4B` 生成人话回答**，只有查完原文后才用它）。
4. **双库先后顺序别反**：
   - **存**：**先写 Qdrant(K)，最后 PG 单事务落盘原文(V)并激活 `is_active=TRUE`**（防半成品脏读）；
   - **查**：**先查 PG 权限白名单，再撞 Qdrant(K) 精排，再回 PG 捞原文(V)，最后才把「系统提示词 + V + Q」喂给大模型**。
5. **三段并发与保密权衡**：**存（多 `worker` CPU）能并发、查（FastAPI + PG + Qdrant）也能并发**；本机演示唯独**大模型生成**受 3060 6GB 显存限制默认 1 路排队（超时自动降级纯检索）；企业落地靠大显存卡 + SGLang 扩容，或在 V2 按 `L1` 云端 / `L2–L4` 纯本地做密级感知混合路由。
