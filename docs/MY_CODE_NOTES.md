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

## 二、逐文件源码精读记录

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

## 三、待续精读进度

- [x] `app/api/routes_docs.py`
- [x] `app/worker.py`
- [x] `app/ingestion/pipeline.py`
- [x] `app/ingestion/parsers/pdfplumber_parser.py`
- [x] `app/ingestion/chunker.py`
- [x] `app/ingestion/model_matcher.py` & `safety_extractor.py` & `tokenizer.py`
- [ ] `app/storage/postgres.py` & `qdrant_store.py`
- [ ] `app/retrieval/hybrid_retriever.py` & `model_client.py`
- [ ] `app/generation/orchestrator.py`（及 `query_processor` / `prompts` / `llm_client` / `verifier`）
- [ ] `app/core/` & `app/web/`
