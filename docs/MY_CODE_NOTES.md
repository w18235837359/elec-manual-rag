# 我的 ElecManual RAG 项目源码详解（个人精读笔记）

> 本笔记按个人逐文件精读进度持续更新，保留自己梳理的口语逻辑与已核对的精准技术边界。

---

## 一、全局核心链路总览（存 & 查）

### 1. 存（离线入库）
1. 首先经过 **`routes_docs`** 验证此时存 PDF 的用户权限可不可以、PDF 存入数据盘，写完相关表立刻返回 **`202`**。
2. 经过 **`worker`** 抢单、锁单，避免多进程重复解析。
3. **`pdfplumber_parser` + `chunker`** 进行子进程分批拆书与切分：
   - **父块映射成 `V`（原文 Value）**：保留完整上下文与表头，负责**答得全**；
   - **子块映射成 `K`（索引 Key）**：短小精悍、统计真实 Token 量，负责**搜得准**。
4. **`tokenizer` + `model_client`** 算出 2 个向量：**语义稠密向量（Dense）** + **关键词稀疏向量（Sparse）**，先存入 **Qdrant 向量数据库**（只存不可变的数据属性）。
5. 最后剩下**可变的状态（密级 / 可见部门 / 特批授权 / 生效版本 / 软删除 / 账号状态）** + **正本原文 `V`（`parent_chunks`）** + **子块重建备份（`child_chunks`）**，用 **`postgres`** 单事务放入 PG 库并切换 `is_active = TRUE` 生效。

### 2. 检索与问答（查 + 答）
- **`query_processor`** 检查用户输入（认品牌/型号，拦截未收录，多轮追问补全代词）
- → **`hybrid_retriever`**（PG 实时算权限白名单 → 拿 `Q` 撞 Qdrant 的 `K` 做混合粗排 + `bge-reranker` 精排 → 回 PG 捞出 Top-4 父块原文 `V`）
- → **`prompts`**（把系统提示词 + 刚捞出的原文 `V` + 用户问题打包）
- → **`llm_client`**（喂给本地 `Qwen3.5-4B` 大模型流式生成答案）
- → **`verifier`**（核对最后结果里的 `[1]` 引用号、电气数值与故障码到底对不对）
- 全程由 **`orchestrator`** 负责中心调用 + 拦截/降级兜底（并强制置顶红框 `DANGER` 安全警示）。

### 3. 架构认知补充
- **双网络隔离**：对外（`frontend_net`）面向公司局域网（仅露登录页与 API 网关）；对内（`backend_net`, `internal: true`）为容器纯私有内网，不对外开端口且物理断公网。
- **`model_client.py` 两头共用**：存的时候用它算 `K` 向量（`passage:`），查的时候也用它算 `Q` 向量（`query:`）+ 调 `bge-reranker` 精排，保证存与查用同一把尺子。
- **并发与保密边界**：**存（CPU 多 `worker`）能并发、查（FastAPI + PG + Qdrant）也能并发**；本机演示唯独**大模型生成**受 3060 6GB 显存限制排队。企业生产落地不能直接拿涉密文档调公有云 API，需用机房大卡 + SGLang 扩容，或在 V2 实现**按密级分流（纯 `L1` 可走云端高并发 API，沾到 `L2–L4` 或含高密历史 `context` 硬锁纯本地）**。

---

## 二、逐文件源码精读：存（离线入库链路）

### 模块 1：`app/api/routes_docs.py`（存的第 1 步：前台安检与生命周期总管）
- **定位**：为下一步 `worker` 子进程拆书切分做准备，同时管理手册全生命周期。
- **核心动作**：鉴权 + 部门字典防呆 + 防降密 + 验 PDF 文件头 + PDF 原件存入数据盘。
- **涉及的 5 张表（3 张操作表 + 2 张安全表）**：
  - **操作表（3 张）**：
    1. **`document_families`（文件族）**：管型号家族的密级与受控部门（挂在族上防止发新版/回滚时丢授权或偷偷降密）。
    2. **`documents`（文件具体版本）**：管单份 PDF 的 `v1.0/v2.0` 与 `is_active` 生效态（刚上传先锁 `FALSE`）。
    3. **`ingestion_jobs`（异步工单）**：交给后台 `worker` 领单和汇报进度条。
  - **安全表（2 张）**：
    4. **`admin_audit_logs`（防篡改日志）**：SHA-256 哈希链黑匣子留痕。
    5. **`emergency_purge_requests`（双人防泄密紧急销毁表）**：事故止损核按钮（平时正常上传不写，仅误传绝密文档需双人审批立刻物理销毁时触发，不等 180 天）。
- **为何写完前 4 张表立刻返回 `202`？**
  - 低延迟秒响应，防止大手册解析超过浏览器/Nginx 60 秒超时掐线；隔离重活不卡死前台查手册；返回 `job_id` 给前端轮询进度条；工单落盘断电重启可自动续跑。

---

### 模块 2：`app/worker.py`（存的第 2 步：后台抢单包工头）
- **定位**：不直接做按页拆书（具体 50 页一批 + 300 秒强杀在它调用的下一层 `pipeline.py` 里），专职循环领单、交棒、扫尾与优雅启停：
  1. **有单子**：直接抢单、锁单（`FOR UPDATE SKIP LOCKED`），交给 `pipeline.process_job(job)` 干完立刻连下一轮，不休息。
  2. **没有单子**：休息 **2 秒**（`stop_event.wait(2.0)`），防止空转刷爆 PG，同时收到停机信号立刻刹住车优雅退出。
  3. **两个不同的 10 分钟机制**：
     - **3A. 僵尸单回收（`visibility_timeout_minutes=10`，抢单时顺手做）**：某单锁住超 10 分钟没动静（崩溃卡死），就捞回来让其他 Worker 重新抢着再跑（最多共 **3 轮**）；3 轮结束还是失败直接标 **`dead_letter`（死信）** 不再跑。
     - **3B. 定时清洗大扫除（`>= 600` 秒，队列空闲时做）**：每 10 分钟调一次 `pipeline.reconcile_and_purge()`，清理已软删除文档在 Qdrant 里的残余向量，并物理销毁软删除已满 **180 天**的过期墓碑 PDF 和切片。

---

### 模块 3：`app/ingestion/pipeline.py`（存的总导演，对标在线的 `orchestrator.py`）
- **定位**：离线入库总编排器，串联沙箱拆书、切父子块、双路向量化、先写 Qdrant、后落盘 PG 激活，并兼管重建索引与 180 天定时清理：
  1. **定义沙箱子进程辅助函数**（`parse_pdf_batch_isolated`）：独立 `spawn` 子进程拆书，每批 **300 秒** 硬超时，超时直接强杀并抛错（标失败等待重试，防止畸形 PDF 炸内存）。
  2. **进入关键流水线函数 `process_job()`**：
     - **Step 1 分批拆书**：每 **50 页一批**循环调用上述 300 秒沙箱辅助函数读取 PDF。
     - **Step 2 查设备词典 + 切块 + 核 Token**：从 PG 拉最新「电气设备型号词典（`device_model_dict`）」构建 `ModelMatcher`，加载切分器 `chunker` 切出父块（原文 V）与子块（索引 K，打上防串台型号标签）；切完用 `model_client.count_tokens()` 核对真实 Token（超 480 硬截到 450，防超 512 截断）。
     - **Step 3 算双路向量先写 Qdrant**：调用向量模型（`model_client`）+ 电气分词器（`tokenizer`），32 条一批转成**语义稠密向量 + 关键词稀疏电气向量**，先幂等写入更新 Qdrant。
     - **Step 4 持久化存入 PG 并激活**：单事务写入 PG 正本原文 `V`（`parent_chunks`）+ 子块重建备份（`child_chunks`），同时旧版置 `superseded`、新版切 `is_active = TRUE` 上线。
  3. **按 PG 重建索引（`_reindex_from_pg`，`job_type == "reindex"` 时触发）**：如果 Qdrant 向量库损坏，或未来升级更换新向量模型，直接按 PG 里的 `child_chunks` 备份重算重建，完全不用重新解析 PDF。
  4. **180 天合规墓碑清理（`reconcile_and_purge`）**：正常在用文档永不删；只有管理员主动点了删除的文档（`soft_deleted`），先在线隐藏并合规留存 **180 天**（满足审计溯源要求），满 180 天后才物理丢弃磁盘 PDF 与切片。

---

### 模块 4：`app/ingestion/parsers/pdfplumber_parser.py`（拆书前处理：最大程度去噪与简单统一化）
- **定位**：不跑图像视觉模型，直接读取原生 PDF 内部文字与画线坐标（MIT/Apache 零 AGPL），把杂乱的 PDF 版面**最大程度去噪、简单化、统一成 4 种标准积木块 `ParsedBlock`**（`heading` / `text` / `warning` / `table`），供下一关 `chunker.py` 无脑拼接：
  1. **去噪防卡死**：
     - 整页跳过带点阵页码的**目录页（TOC）**；
     - 矢量线条 `> 1500` 条的**复杂 CAD 原理图**跳过表格检测，防止 CPU 卡死。
  2. **核心表格操作**：
     - 用几何线条找表并统一转成 **Markdown 表格字符串**（列对齐清晰，方便下一步 `chunker` 复写表头）；
     - 记下表格矩形坐标框 `tbl.bbox`，用 `_outside_tables` 把表内文字从正文里挖掉，彻底杜绝同一页文字和表格存两遍。
  3. **统一结构元数据**：维护章节面包屑栈 `heading_stack`，给每一块统一贴上页码、章节路径与初步安全警示级别。
  4. **备用扩展与 V2 留白**：同目录的 `docling_parser.py` 是可选的视觉版面/OCR 解析器，本机未安装时自动回退给 `pdfplumber_parser`；未来 V2 可在坐标过滤里顺手裁掉固定上下边距的页眉页脚。

---

### 模块 5：`app/ingestion/chunker.py`（核心切分车间：切父子块 V/K + 5 大防翻车机制）
- **定位**：吃进 `pdfplumber_parser` 吐出的标准积木块，本质就干一件事——**切出父块（原文 V，≤ 900 token）与子块（索引 K，≤ 450 token）**，核心聚合了 5 块防翻车逻辑（外加 `semantic_dynamic` / `fixed_baseline` 两个消融对比策略）：
  1. **Token 计数与红线硬控**：`estimate_tokens` 按中文（`\u4e00`–`\u9fff`）×1.05 + 英文/数字×0.42 向上取整（最小为 1）保守估算，配合二分截断死守长度上限。
  2. **防断码安全断句**：`_SENTENCE_SPLIT_RE` + `split_sentences_safe` 遇到标点/换行切句，但英文点号 `.` 前面有字母/数字时不切，保护 `E.OC1`、`3.5kW`、`1.2.3`，且相邻子块保留 1 句重叠。
  3. **表格复写表头**：`split_markdown_table_with_headers` 拆分超长表格时自动给每一片重新贴上前 2 行表头，防止切一半忘掉列含义。
  4. **保护型号与坐标前缀**：用 `ModelMatcher` 给每块打块级精准型号防串台，并给每条子块顶部自动拼 `[品牌 | 型号 | 章节]` 前缀。
  5. **双源安全告警**：单独扫描前 4 页/安全章节抽手册级全局警示；长章节拆多个父块时自动携带（`carried_warning`）开头 `DANGER/WARNING`，防止漏报。

---

### 模块 6：`ingestion/` 的 3 把工业电气统一标尺（存和查两头共用）
1. **`model_matcher.py`（型号边界）**：
   - 词典所有型号+别名**按长度从长到短排序** + 左右字母数字边界正则 + 锁死已占位置（`occupied_spans`）；例：`"型号:E250C"` 只出 `E250C` 绝不误报 `E250`；`"型号:E250C 型号:E250"` 出 `["E250C", "E250"]`。
   - 另能揪出未收录型号（如 `XZ-9999`）并自动放过端子/参数/故障码/单位，防瞎召回。
2. **`safety_extractor.py`（安全警示边界）**：
   - **两套关键词**：① 严重度分级（`DANGER > WARNING > CAUTION`）决定排序与红框 `DANGER` 永不折叠；② 4 类高危操作标签（`wiring` / `disassembly` / `power_on` / `high_voltage`）当红娘——存时给《安全须知》打标签，查时看用户问题命中哪个标签就精准捞出对应全局警示，去噪（滤图例、同页折叠）后强置顶。
3. **`tokenizer.py`（电气稀疏词边界）**：
   - 工业定制分词器：先用正则把故障码（`E.OC1`）、端子（`X1-3`）、额定参数（`380-480V`）整块锁住双倍加权 + 补去符号变体（`eoc1`），防 `jieba` 切碎；剩余中文走 `jieba` 去停用词；最后 `blake2b` 确定性哈希生成 Qdrant 的**稀疏向量（Sparse）**。

---

## 三、逐文件源码精读：双库存储（Qdrant + PostgreSQL）

### 模块 7：`app/storage/qdrant_store.py`（不可变高速目录柜：双向量 + 蓝绿别名）
- **定位**：只存**不可变的子块向量索引（Key）+ 指向 PG 的 `parent_id`**，坚决不存密级/部门/生效状态（改权限零刷库）。
- **核心 5 个动作**：
  1. **固定身份证（`deterministic_point_id`）**：用 `UUIDv5(命名空间, f"{doc_id}:{chunk_index}")` 生成确定性 ID，防止 Worker 重试时插入重复脏数据（幂等覆盖）。
  2. **双向量槽位 + 蓝绿别名（`ensure_collection_and_alias` / `swap_alias`）**：
     - **稠密向量（Dense）**：用 **余弦相似度（Cosine）** 衡量语义方向与跨语种相似度；
     - **稀疏向量（Sparse）**：用 **TF（词频，本地分词器电气编码双倍加权）× IDF（稀缺度权重，Qdrant `Modifier.IDF` 动态计算）** 死锁故障码与型号；
     - 线上永远查别名 `manual_chunks_prod`，重建索引先灌满新集合再毫秒切换 Alias，实现零停机。
  3. **只存不可变字段（`upsert_chunks`）**：每 128 条分批写入，仅存 `doc_id`、`parent_id`、`brand`、`applicable_models`、`page_start/end`、`snippet`。
  4. **软删清向量（`delete_by_doc_id`）**：文档软删除时按 `doc_id` 一键清掉 Qdrant 向量点（PG 原文与 PDF 仍合规保留 180 天）。
  5. **白名单硬过滤 + RRF 融合（`hybrid_search`）**：强制携带 PG 算好的 `allowed_doc_ids` 做 `must` 前置过滤；两路 `prefetch`（稠密 + 稀疏）用 `Fusion.RRF` 融合，末尾顺手补算真实余弦 `dense_score` 兜底拒答门槛。

---

### 模块 8：`app/storage/postgres.py`（唯一真源书架仓库 + SQL 总管家与安全堡垒）
- **定位**：**PostgreSQL 统一仓储层（Repository）**——把全项目各模块要执行的 SQL 语句全部收口封装成 Python 方法；同时存**全部可变业务状态 + 不可变原文备份（`parent_chunks` / `child_chunks`）**（Qdrant 损坏可随时靠它一键重建）。
- **6 个核心抽屉（含 6 道底层安全防线）**：
  1. **启动建表与权限上锁**：用 `schema_owner` 跑迁移建按月分区表，再给低权业务账号 `app_rw` 剥夺 `admin_audit_logs` 和 `preview_watermarks` 的 `UPDATE/DELETE/TRUNCATE`（数据库级只追加）。
  2. **账号安全与权限真源**：登录错 5 次锁 15 分钟、`token_version` 秒级吊销；核心方法 `get_allowed_doc_ids_and_families` 实时结合“角色 + 部门 + 特许授权表”算出可见 `doc_id` 白名单。
  3. **防篡改哈希链 + 大模型并发排队**：`append_audit_log` 串行拼前一条 `row_hash` 算 SHA-256 链；`acquire_llm_slot` 跨进程控本地显卡并发数，超时优雅降级为纯检索。
  4. **文档版本、Worker 抢单与父块原文仓**：`create_document_and_job`、`claim_next_ingestion_job`（`FOR UPDATE SKIP LOCKED` + 600s 僵尸回收）、`save_chunks_and_activate_document`、`get_parent_chunks_by_ids`（检索时按 `parent_id` 搬完整父块原文）。
  5. **会话与 Trace 密文存证**：凡命中 L3/L4 机密文档的问答，自动走 `FieldCipher`（AES-256-GCM）密文落库，明文字段置空。
  6. **V2 新增扩展**：`pg_advisory_xact_lock` 防并发刷爆预览瓦片配额、`preview_watermarks` 溯源落库与反查、`diagram_captions` 断点续跑读写。

---

## 四、逐文件源码精读：检索（混合召回 + 精排加工）

### 模块 9：`app/retrieval/hybrid_retriever.py`（5 步检索流水线 + 多型号公平轮询）
- **定位**：控制“怎么拿权限、怎么去 Qdrant 召回、怎么精排拒答、怎么回 PG 搬父块原文并加工成干净上下文”的检索执行官：
  1. **直查 PG 拿白名单**：先调 `pg.get_allowed_doc_ids_and_families()`，无可见文档直接空返，零越权。
  2. **双向量编码 + 混合召回**：调 `model_client` 算稠密向量 + `tokenizer` 算稀疏向量（含电气编码时稀疏名额从 15 放宽到 25），交 `qdrant.hybrid_search()` 融合出 Top 12 子块。
  3. **Cross-Encoder 精排 + 拒答门禁**：调 `model_client.rerank()` 精细打分，卡 `top1_score >= 0.35`（不达标走 CRAG 重试或拒答）；精排不可用时优雅降级为 RRF 顺序 + 真实余弦 `dense_score` 门槛。
  4. **回 PG 搬父块 + 二次复核去重**：按 `parent_id` 去重后回 PG 取完整父块原文，做二次白名单复核，并折叠同文档同页高度重复的正文/表格块。
  5. **算最高密级 + Token 预算与多型号公平轮询**：汇总命中块的 `max_sensitivity`（决定后续是否加密存证），并用 `select_parents_round_robin` 卡死 `max_context_tokens`，未指定型号但命中 2–3 个型号时轮询公平分坑位防霸屏。

---

## 五、逐文件源码精读：生成与校验（规范问题 → 拼装 → 推理 → 质检 → 总控）

### 模块 10：`app/generation/query_processor.py`（问题预处理与改写）
- **定位**：问题进入检索前的“规范化安检员”。
- **3 个核心巧思**：
  1. **首轮 / 明确换型号时 0 ms 零 LLM 改写**：第 1 轮或同一会话里直接写出新设备型号且无指代词（`它/这个/对比`）时，直接跳过大模型改写，省去延迟并防历史型号串台。
  2. **多轮追问 JSON 改写 + 词典反校验**：遇到指代追问才调 `llm.complete_json()` 补全独立问句，且模型吐出的型号必过 `ModelMatcher` 核验；超时则降级把上轮型号硬拼到问题前。
  3. **CRAG 口语翻译扩写**：首次精排不达标时，将现场口语（内置兜底词表如 `跳闸 → 过流保护/短路保护/脱扣`）翻译为标准电气术语再检索一次。

---

### 模块 11：`app/generation/prompts.py`（硬预算 Prompt 拼装车间）
- **定位**：把系统提示词、历史对话、召回原文和当前问题按硬预算打包喂给大模型。
- **3 个核心巧思**：
  1. **按 `SGLang RadixAttention` 缓存最优顺序拼装**：`静态系统提示词 → 最近历史 → 当前 <manual_context> + 问题`，最大化前缀 KV 缓存复用。
  2. **4K 窗口硬预算（宁丢老历史，死保当前原文）**：确保 `输入 + max_output_tokens <= 4096`，历史太长挤压原文到 `< 350` token 时优先丢弃最老历史。
  3. **动态引用编号硬约束**：根据实际召回条数 `N` 动态告知模型只能用 `[1]~[N]`，严禁把正文条款号（如 `15)`、`3.2.2`）写成 `[17]`。

---

### 模块 12：`app/generation/llm_client.py`（本地大模型适配器）
- **定位**：统一封装本地大模型的流式生成与结构化 JSON 推理。
- **3 个核心巧思**：
  1. **三引擎无缝切换 + 显式关思考**：一套接口适配 `SGLang`（`enable_thinking=False`）、`LM Studio / openai_compat`（`reasoning_effort="none"`）和 `Ollama`（`think=False`）。
  2. **流式 `<think>` 状态机剥离（`StreamThinkStripper`）**：哪怕思考标签被拆碎在两个 SSE 分片里，也能在流中实时吞掉，绝不漏给前端。
  3. **内网白名单硬校验**：初始化必过 `OutboundGuard.validate_url()`，锁死绝不出公网。

---

### 模块 13：`app/generation/verifier.py`（确定性后置质检员）
- **定位**：大模型吐完字后的最后一道代码级防幻觉门禁。
- **3 个核心巧思**：
  1. **防误报的物理量纲归一化**：全角转半角、中文数字转阿拉伯（`五分钟 → 5min`）、物理单位统一折算基准量纲（`0.5kW == 500W`、`5min == 300s`），并支持范围端点匹配（`380V` 匹配 `380~480V`）。
  2. **三项零容忍硬核验**：核对 `[1]~[N]` 引用号越界、电压/电流/功率/时间等数值是否真实存在于原文、故障码（`E.OC1` / `Err14`）与防护等级（`IP65`）是否编造。
  3. **双模式联动**：标准模式打告警条提示，严格模式直接拦截可疑回答。

---

### 模块 14：`app/generation/orchestrator.py`（在线问答总指挥官）
- **定位**：把问题理解、图片识图、混合检索、安全警示、大模型流式生成、后置校验与密文落库全部串成 SSE 流的总编排器。
- **3 个核心巧思**：
  1. **安全警示代码级先推置顶**：不等大模型吐第一个字，先推送双源 `DANGER/WARNING` 警示（永不依赖大模型自觉）。
  2. **未收录/无权硬拒答 + CRAG 单次重试**：查不到对应品牌/型号直接拒答防误导；首次精排不达标走一次 CRAG 扩写重试。
  3. **全局并发排队 + 纯检索优雅降级**：调模型前向 PG 抢 `acquire_llm_slot` 并发槽；若显卡离线或排队超时，自动降级为“纯检索模式”交付安全警示 + 原文 + 原图，系统永不瘫痪。

---

## 六、存 / 检索 / 生成 全链路文件流转路线图

### 1. 存（离线入库全流程：10 个文件接力）
```mermaid
flowchart LR
    U["前端上传 PDF"] --> RD["app/api/routes_docs.py<br/>鉴权/验PDF/落盘/写表秒返202"]
    RD --> WK["app/worker.py<br/>轮询抢单锁单/10分钟僵尸回收"]
    WK --> PL["app/ingestion/pipeline.py<br/>50页分批+300s子进程沙箱编排"]
    PL --> PS["app/ingestion/parsers/pdfplumber_parser.py<br/>转结构化Markdown/表格去重"]
    PS --> NM["app/ingestion/normalizer.py<br/>抽印刷页码/含图页/双免疫去噪"]
    NM --> MM["app/ingestion/multimodal.py<br/>缺字页三层兜底: PDF→OCR→VLM"]
    MM --> CK["app/ingestion/chunker.py<br/>切父块V与子块K/复写表头/抽警示"]
    CK --> TK["model_matcher + safety_extractor + tokenizer<br/>打型号标/警示标/算稀疏向量"]
    TK --> MC["app/retrieval/model_client.py<br/>算稠密向量"]
    MC --> QD["app/storage/qdrant_store.py<br/>先写不可变子块双向量(Key)"]
    QD --> PG["app/storage/postgres.py<br/>单事务写父子块备份(Value)并激活上线"]
```

### 2. 检索 + 生成 + 校验（在线问答全流程：10 个文件接力）
```mermaid
flowchart LR
    Q["前端提问(文字/传图)"] --> RC["app/api/routes_chat.py<br/>Cookie+CSRF鉴权/开SSE流"]
    RC --> OR["app/generation/orchestrator.py<br/>总指挥官(调度+警示置顶+降级)"]
    OR --> IMG["app/ingestion/multimodal.py<br/>(有图时)CPU RapidOCR+VLM混合识图"]
    IMG --> QP["app/generation/query_processor.py<br/>抽型号品牌/多轮改写/CRAG扩写"]
    QP --> HR["app/retrieval/hybrid_retriever.py<br/>检索流水线总执行"]
    HR --> PG1["app/storage/postgres.py<br/>1.实时算allowed_doc_ids白名单"]
    PG1 --> QD1["app/storage/qdrant_store.py + model_client.py<br/>2.双向量召回RRF + Cross-Encoder精排"]
    QD1 --> PG2["app/storage/postgres.py<br/>3.按parent_id回PG搬完整父块原文V"]
    PG2 --> PR["app/generation/prompts.py<br/>4K硬预算拼装(系统+历史+原文+问题)"]
    PR --> LC["app/generation/llm_client.py<br/>抢PG并发槽/流式吐字/剥think标签"]
    LC --> VF["app/generation/verifier.py<br/>确定性核对引用号/电气数值/故障码"]
    VF --> SAVE["app/storage/postgres.py<br/>按最高密级(L3/L4加密)落库会话与Trace"]
```

### 3. 一句话速记（三段接力）
- **存**：`routes_docs`（安检返 202）→ `worker`（抢单）→ `pipeline`（50 页沙箱）→ `pdfplumber_parser + normalizer + multimodal`（转 MD 去噪补盲）→ `chunker + 3把标尺 + model_client`（切父子块算双向量）→ **`qdrant_store`（存 Key）→ `postgres`（存 Value 与可变状态并激活）**。
- **检索**：`query_processor`（规范问句）→ `hybrid_retriever` → **`postgres`（拿白名单）→ `qdrant_store + model_client`（双向量召回 + 精排拒答）→ `postgres`（按 `parent_id` 搬父块原文 V 并轮询控预算）**。
- **生成与校验**：`orchestrator`（先推安全警示）→ `prompts`（4K 硬预算拼装）→ `llm_client`（流式吐字剥 `<think>`）→ `verifier`（物理量纲归一化硬核对引用/数值/故障码）→ **`postgres`（L3/L4 加密落库）**。

---

## 七、逐文件源码精读：安全底座与总装配（`app/core/` & `app/main.py`）

- **一句话核心**：全管「**人进门（鉴权）+ 数据进（安检加密）+ 数据出（出站拦截与脱敏）+ 总装配通电**」：
  1. **`app/core/auth.py`（人进门：鉴权与反绕过）**：Argon2 密码哈希、HS256 JWT + `kid` 密钥轮换、HttpOnly Cookie + CSRF（零 `localStorage`）、三员分立 RBAC，以及历史会话回放实时复核权限（撤权后自动打码隐藏老的涉密回答）。
  2. **`app/core/security.py`（数据进 & 数据出）**：
     - 数据进：`validate_pdf_upload` 验 `%PDF-` 魔数、`FieldCipher` 用版本化 AES-256-GCM + AAD 加密 L3/L4 敏感字段、`resolve_trusted_client_ip` 只信受信任反代的 `X-Real-IP`；
     - 数据出：`OutboundGuard` 对全项目所有 HTTP 客户端强制做内网白名单校验，锁死零公网出站。
  3. **`app/core/config.py`（启动前合规守门员）**：读 `.env` 并在启动前硬校验 HS256、密钥分离、4K Token 预算、`≥180天` 留存、生产禁演示账号、封杀不可商用 `Qwen2.5-VL-3B`，配错直接拒启。
  4. **`app/core/metrics.py`（日志脱敏与监控）**：JSON 日志输出前正则自动抹除 `Bearer / access_token / password` 为 `[REDACTED]`，Prometheus 指标走独立 9090 端口暴露。
  5. **`app/main.py`（总装配台）**：在 FastAPI `lifespan` 中按顺序组装所有防线、连 PG 跑迁移（生产检出活跃 `super_admin` 直接拒启）、连 Qdrant 建 Alias、挂载全套 `/api/v1/*` 路由与前端，停机时逆序优雅释放连接池。

---

## 八、V2 新增核心模块精读（原图安全沙箱 + 去噪飞轮 + 三层多模态兜底）

### 1. 系统给用户拿图：原图预览与双层水印安全闭环（方向：系统 → 用户）
- **`app/api/routes_preview.py`（前台两道门）**：拆成 `POST /preview-token`（领 30s 短令牌 `X-Preview-Token`，不放 URL 防入日志，25s 自动续签复用 `watermark_id`）+ `GET /preview`（双验登录 Cookie `uid` == 令牌 `uid` 零宽限；页配额渲染成功后再扣防 503 白扣；瓦片 PG 事务锁原子扣减失败退还）。
- **`app/preview/service.py`**：独立签名密钥（与登录 JWT 隔离）、7×4 权限矩阵（`auditor` 严禁看原图）、`PreviewBaseImageLRU` 仅缓存 L1 且 Key 含 `auth_version`（L3/L4 严禁缓存底图）。
- **`preview_renderer/main.py` + `app/preview/renderer.py`**：独立零密钥只读沙箱容器隔离不可信 PDF 渲染；25 MP 硬像素上限防 OOM；4 进程池 + 12 队列 `503` 背压；`detect_diagram_bboxes` 自动聚类过滤小警告图标与 4 线文字框，再用 `pypdfium2` 按 300 DPI 精准裁剪图示。
- **`app/preview/watermark.py`**：明水印（L2 轻量 / L3-L4 满屏斜向 30° 账号+IP+时间）+ 64-bit 块级 DCT-QIM 盲水印（经 WebP quality=94 实测 100% 无损提取，审计员可凭 `watermark_id` 反查泄密源）。
- **为什么不存 `images/` 静态图文件夹？**：原 PDF 单份落盘 + 现看现染 + 动态水印，零无水印静态图落盘、省几十倍硬盘、撤权升密 0 秒生效。

### 2. 去噪规范化与加密评测飞轮
- **`app/ingestion/normalizer.py`**：Step A 先抽印刷页码映射与含图页，Step B 再只在顶部/底部 12% 区域按奇偶页+章节分组做 ≥60% 重复去噪，对表格续表头与 V1 安全警示双重免疫。
- **`app/api/routes_eval.py` + `eval/dedup.py` + `eval/paired_non_inferiority.py`**：点踩案例沉淀至 PG `eval_cases`（不入 Git、严禁 L4、L3 AES-256-GCM 密文），与 `holdout` 双向防泄漏去重，支持 10,000 次 Paired Bootstrap 配对非劣效验收。

### 3. 三层多模态兜底与混合识图（方向：入库补盲 + 用户传图 → 系统）
- **`app/ingestion/multimodal.py`（存查两头共用）**：
  - 入库三层漏斗：Tier 1 原生 PDF（≥30 字直出）→ Tier 2 CPU `RapidOCR`（0 显存、150 DPI、15s 超时、SHA-256 跨版本缓存、`<0.80` 标 `ocr_low_conf`）→ Tier 3 OCR-Guided VLM（`diagram_caption` 经 `partition_chunks_for_rag()` 隔离，只找图不进参数生成；`cold_load_session()` 保证 6GB 显存必卸载）；
  - 在线传图：PNG/JPEG/WebP 魔数校验 → 自动缩放到 ≤768px JPEG → `RapidOCR + Qwen3.5-4B Vision` 混合识图（实测 ~2.8s，`status=ocr_vlm_hybrid`），搭配中性 `VLM_CHAT_PHOTO_PROMPT` 避免把屏幕状态码误判为物理端子。
- **`app/ingestion/vlm_caption_batch.py` + `ocr_service/main.py`**：离线断点续跑落库 PG `diagram_captions` 并双向量入 Qdrant（高位 `chunk_index >= 900000`）；独立 CPU `ocr_service` 支持生产拆容器或本机 `OCR_SERVICE_URL=local` 同进程运行。

---

## 九、精读通关总账（V1 + V2 全量通关）

- [x] **存（入库链路）**：`routes_docs.py` → `worker.py` → `pipeline.py` → `pdfplumber_parser.py` → `chunker.py` → `model_matcher.py` / `safety_extractor.py` / `tokenizer.py`
- [x] **双库存储**：`qdrant_store.py` → `postgres.py`
- [x] **检索**：`hybrid_retriever.py`（& `model_client.py`）
- [x] **生成与校验**：`query_processor.py` → `prompts.py` → `llm_client.py` → `verifier.py` → `orchestrator.py`
- [x] **安全底座与总装配**：`config.py` / `auth.py` / `security.py` / `metrics.py` / `main.py`
- [x] **V2 新增核心模块**：`app/preview/` + `preview_renderer/` + `routes_preview.py` + `normalizer.py` + `routes_eval.py` + `multimodal.py` + `vlm_caption_batch.py` + `ocr_service/`
