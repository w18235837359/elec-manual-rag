# ElecManual RAG 全阶段核心方法与项目目录详解手册

> **适用项目**：`D:\elec-manual-rag`（企业内网工业电气设备说明书生产级 RAG 检索与排查平台）  
> **文档范围**：① 全链路 7 个阶段各自使用的方法、算法与防呆机制；② 项目全部目录与每个子文件的职责说明；③ Windows 双击 / WSL2 / Linux 通用一键启动说明。

---

## 一、全链路架构总览

```mermaid
flowchart TD
    subgraph OFFLINE["离线入库链路（零 AGPL · 异步分批沙箱）"]
        U1["PDF 上传 / 批量迁移<br/>魔数校验 + 防降密检查"] --> Q1["PG 异步任务队列<br/>FOR UPDATE SKIP LOCKED"]
        Q1 --> P1["子进程 10/50 页分批解析<br/>pdfplumber / pypdfium2 / Docling<br/>CAD矢量熔断 + 目录页过滤"]
        P1 --> C1["3 策略电气切分器<br/>structural / semantic_dynamic / fixed_baseline<br/>表格自动复写表头"]
        C1 --> M1["ModelMatcher 最长边界匹配<br/>+ 双源安全警示抽取"]
        M1 --> E1["双向量编码<br/>Dense(E5/BGE-M3) + Sparse(elec_v1 IDF)"]
        E1 --> DB1[("PostgreSQL 16 唯一真源<br/>parent/child_chunks + 权限 + 部门")]
        E1 --> QD1[("Qdrant 派生向量库<br/>不可变 Payload + Prod/Baseline Alias")]
    end

    subgraph ONLINE["在线问答链路（权限隔离 · 防误召回 · 可验证生成）"]
        QRY["用户提问 + SSE 流式请求"] --> AUTH["HttpOnly Cookie + CSRF<br/>+ token_version 秒级校验"]
        AUTH --> QP["查询理解 QueryProcessor<br/>首轮 0ms 规则匹配 / 多轮权限过滤改写"]
        QP --> GUARD["前置防呆守卫<br/>未收录品牌 / 未知型号 / 未上传手册拦截<br/>L2/L3 越权提示 · L4 绝密隐身"]
        GUARD --> RET["PG 实时白名单 -> Qdrant 混合召回<br/>RRF 融合 + Rerank/余弦门控 + 1次CRAG"]
        RET --> SAF["代码级双源安全警示置顶<br/>DANGER永不折叠 + 意图联动通用须知"]
        SAF --> GEN["PG 跨进程并发闸门 -> 本地 LLM<br/>SGLang / Ollama / LM Studio<br/>超时自动降级纯检索模式"]
        GEN --> VER["DeterministicVerifier 后置校验<br/>引用编号 + 单位换算/数值/故障码核验"]
        VER --> LOG[("分区 Trace + L3/L4 AES-256-GCM 加密<br/>+ SHA-256 防篡改审计链")]
    end
```

---

## 二、每个阶段使用了什么方法与关键设计

### 阶段 1：文档接入与零 AGPL 异步沙箱解析
| 子环节 | 使用的方法 / 技术 | 解决的生产问题 |
|---|---|---|
| **上传安全与防降密** | PDF 魔数（`%PDF-`）+ 文件体积上限 + SHA-256 内容哈希去重；文档族（`document_families`）级密级管理 | 防止伪装文件、重复入库；防止通过发布新版本或版本回滚变相将 L3/L4 降密为 L1/L2 |
| **异步任务队列** | PostgreSQL `SELECT ... FOR UPDATE SKIP LOCKED` + `locked_at` 可见性超时回收 + 死信队列（`dead_letter`） | 大手册解析耗时数分钟，避免 HTTP 超时；Worker 崩溃后任务可自动回收重试，无需引入 Redis/RabbitMQ 额外组件 |
| **文档状态机** | `pending → parsing → indexing → ready → superseded / failed / soft_deleted → purged`（180 天审计墓碑） | 解决 PG 与 Qdrant 无法做分布式原子事务的问题；软删立即从检索隐藏，保留审计追溯窗口 |
| **零 AGPL 解析链** | `pdfplumber`（MIT）+ `pypdfium2`（Apache-2.0/BSD）+ 可选 `Docling`（MIT），彻底剔除 AGPL 的 PyMuPDF | 消除企业商用与内部分发的开源协议法务风险 |
| **沙箱分批防超时** | 独立子进程按页段分批解析（演示档 10 页/批、生产档 50 页/批），单批超时强杀 | 500 页大手册不会触发单次 300 秒超时强杀，且具备内存隔离与断点推进能力 |
| **CAD 矢量熔断与目录过滤** | 单页矢量线（`edges`）超过 1500 条跳过 `extract_tables()` 仅抽文本；自动识别并跳过 `......页码` 目录页 | 防止电气原理图/接线图密集矢量线拖死解析器；防止目录页噪音污染召回与安全警示 |

---

### 阶段 2：工业电气特化切分、型号匹配与双源安全警示抽取
| 子环节 | 使用的方法 / 技术 | 解决的生产问题 |
|---|---|---|
| **三种可消融切分策略** | ① `structural`（默认）：按章节/标题/警示块/Markdown 表格原子保护，大表格超长拆分时**自动复写表头**；<br/>② `semantic_dynamic`：对句向量计算相邻余弦相似度，在语义低谷处动态切分；<br/>③ `fixed_baseline`：固定长度切分对照组，写入独立 Baseline 集合 | 保障故障码表与参数表拆块后每块都有表头；支持客观消融实验量化对比策略收益 |
| **电气句边界保护** | 自定义分句器保护小数点（`380.0V`）、故障码（`E.OC1`）、条款号（`3.2.1`）不被误拆 | 避免普通中文/英文按 `.` 分句把故障码或参数值拦腰截断 |
| **父子双层分块与真源落库** | 子块（Child ≤ 450 tokens，按 Embedding 模型自身分词器校验 ≤ 512）用于精准召回；父块（Parent ≤ 1200 tokens）用于完整上下文生成；**父块与子块全文均存入 PostgreSQL** | 兼顾检索精度与上下文完整；使 Qdrant 成为 100% 可从 PG 蓝绿重建的派生索引 |
| **型号最长边界匹配** | `ModelMatcher` 将标准型号与别名按长度降序编译正则，两侧加 ASCII 字母数字/连字符负向断言 `(?<![A-Za-z0-9_\-])` | 彻底解决 `MD500` 误匹配 `MD500E` 或 `MD500-01` 引发的跨型号串台 |
| **双源安全警示抽取** | ① 抽取每个父块内的局部 `DANGER / WARNING / CAUTION` 警示；② 抽取手册开头「安全注意事项」章的通用强制警示并打操作意图标签（接线/拆盖/维修/上电）；自动过滤纯章节标题与表格竖线噪音 | 解决“断电等 10 分钟”写在手册前言而具体接线章节未重复写的安全盲区 |

---

### 阶段 3：双路向量编码与双库隔离存储
| 子环节 | 使用的方法 / 技术 | 解决的生产问题 |
|---|---|---|
| **独立推理微服务** | 独立容器 `model-service`（FastAPI + `sentence-transformers`），优先 `local_files_only=True` 加载缓存卷，支持 `ENABLE_RERANK=false` 轻量化秒启 | 避免 Uvicorn 多 Worker 进程重复加载模型导致内存/显存成倍膨胀 |
| **稠密语义向量（Dense）** | 生产 A 档 `BAAI/bge-m3`（1024d），演示 B 档 `intfloat/multilingual-e5-small`（384d），自动补全 E5 必需的 `query: ` / `passage: ` 前缀 | 支持中英混合工业手册的语义泛化理解 |
| **电气稀疏向量（Sparse + IDF）** | 自研版本化分词器 `ElectricalTokenizer`（`elec_v1`）：保留精确电气编码（`E.OC1`、`X1-3`、`16#00A1`、`4-20mA`、`IP65`）+ 归一化变体（`eoc1`/`x13`）+ 中文二元组，确定性哈希映射到 Qdrant `SparseVectorParams(modifier=Modifier.IDF)` | 解决纯稠密向量对精确故障码、端子号、十六进制代码召回率低的顽疾 |
| **Qdrant 不可变设计 + Alias 蓝绿** | Qdrant Payload **只存不可变字段**（`doc_id`/`parent_id`/`brand`/`applicable_models`/`page_start`），**绝不存** `is_active`/`sensitivity`/`departments`；UUIDv5（项目专属命名空间）幂等写入；通过 `manual_chunks_prod` / `manual_chunks_baseline` Alias 支持蓝绿无停机重建 | 消除双库状态同步时间窗导致的越权泄露或版本切换脏读 |

---

### 阶段 4：查询理解与前置防呆/权限拦截
| 子环节 | 使用的方法 / 技术 | 解决的生产问题 |
|---|---|---|
| **首轮 0ms 规则解析** | 首轮对话不调用 LLM，纯规则毫秒级完成型号匹配、品牌识别、未登记型号提取与操作意图打标（`wiring`/`disassembly`/`maintenance` 等） | 避免首轮多一次 LLM 调用拉高 TTFT |
| **多轮权限重验与改写** | 加载历史消息时先按用户**当前权限**重验并解密，已失权的历史自动遮蔽为「内容因权限变更不可见」且不注入上下文；再用受控 JSON Schema 改写指代省略 | 防止用户权限被撤销后通过历史会话或上下文继续套取机密信息 |
| **四级防误召回与权限拦截** | ① **未收录品牌拦截**（如问 `ABB` 但库里无 ABB 手册）；<br/>② **未知型号拦截**（提取 `XZ-9999` 等型号特征并排除端子/参数/故障码/标准，核验元数据与可见正文均无覆盖即秒级拒答）；<br/>③ **词典有但未上传手册拦截**（如 `MD500` 无已入库 PDF）；<br/>④ **受控越权拦截**：L2/L3 返回 `PERMISSION_DENIED` 与负责人联系方式；L4 绝密保持隐身不暴露存在性 | 彻底杜绝库里没有的设备却瞎召回 `CP320` 切片与安全警示的误导现象，明确提示「请联系文档管理员或相关人员更新」 |

---

### 阶段 5：混合检索、重排/余弦门控、CRAG 与上下文预算
| 子环节 | 使用的方法 / 技术 | 解决的生产问题 |
|---|---|---|
| **权限唯一真源过滤** | 每次检索无缓存直查 PostgreSQL 计算可见 `doc_id` 白名单，作为 Qdrant `must` 强制过滤条件（并在水合父块时做二次防御校验） | 权限变更、版本切换、账号停用均毫秒级生效，前端传参无法绕过安全边界 |
| **Dense + Sparse RRF 融合** | Qdrant `Prefetch(dense) + Prefetch(sparse_bm25)` 经 `Fusion.RRF` 融合；检测到故障码/端子号时自动放宽稀疏候选池 | 同时兼顾口语化语义召回与精确型号/故障码字面命中 |
| **精排与真实余弦双门控** | 开启 Rerank 时由 Cross-Encoder 精排并校验 `min_rerank_score`；关闭 Rerank（`ENABLE_RERANK=false`）时通过 `with_vectors=["dense"]` 计算真实余弦相似度，按 `multilingual-e5` 实测标定阈值 `0.880` 门控 | 修复关闭 Rerank 时 RRF 排名分恒高导致离题问题无法拒答的缺陷 |
| **有界 CRAG 纠偏重试** | 仅当首次未过阈值且库内存在对应文档时触发最多 1 次电气术语扩展（口语→标准术语）并重检；**严禁在重试时丢弃显式型号或品牌过滤条件** | 提升口语故障描述召回率，同时保证绝不会跨型号串台 |
| **块级消歧与轮询配额** | 按命中父块去重后的 `applicable_models` 计数：未指定型号且 >3 个型号触发 `clarify` 反问；2–3 个型号采用 `select_parents_round_robin` 按型号公平分配 Token 预算 | 防止多型号手册混答或单个型号占满全部上下文窗口 |

---

### 阶段 6：代码级安全警示置顶、本地流式生成与确定性校验
| 子环节 | 使用的方法 / 技术 | 解决的生产问题 |
|---|---|---|
| **代码级警示置顶** | 不依赖 LLM 生成警示，由后端代码在首个正文 Token 前通过独立 SSE `event: safety_warning` 直接推送；**`DANGER` 级强制展开永不折叠**，`WARNING/CAUTION` 按型号过滤去重且最多展示 3 条（其余折叠防警告疲劳） | 保障高压/断电危险警示 100% 保留，不受模型发挥波动影响 |
| **硬上下文预算守卫** | 启动期配置校验 + 运行期 `build_budgeted_messages` 强制保证 `system + history + context + safety + output ≤ LLM_CONTEXT_LENGTH` | 杜绝演示档 4096/8192 上下文溢出报错或截断 |
| **跨进程全局并发闸门 + 纯检索降级** | 基于 PostgreSQL `llm_concurrency_slots` 表实现多 Worker 共享并发计数与排队通知（`event: queued`）；排队超时或本地 LLM 不可用时无缝降级为【纯检索模式】输出置顶警示与排序原文 | 解决多 Uvicorn 进程下进程内信号量失效的问题；LLM 故障时现场工程师仍可查手册 |
| **多本地推理引擎适配** | 支持 **SGLang**（`chat_template_kwargs={"enable_thinking": false}`）、**Ollama**（原生 `/api/chat` + `think: false`）、**LM Studio**（OpenAI 兼容接口）+ 流式 `<think>...</think>` 剥离器 `StreamThinkStripper` | 屏蔽 Qwen3 思考模式拖慢 TTFT 与破坏引用格式的问题，兼容单机笔记本与 GPU 服务器 |
| **确定性后置校验器** | `DeterministicVerifier` 检查所有 `[n]` 引用编号合法性，提取电气数值/单位/范围/故障码并执行等价归一化（如 `0.5kW ↔ 500W`、`380~480V ↔ 380-480 V`、全半角、中文数字）；支持 `standard`（流式+告警标）与 `strict`（缓冲校验不通过直接拦截） | 防范大模型编造电压/电流/扭矩参数或瞎编引用编号 |

---

### 阶段 7：安全认证、三员分立、部门防呆、审计与评测运维
| 子环节 | 使用的方法 / 技术 | 解决的生产问题 |
|---|---|---|
| **会话认证与防暴破** | 锁定 HS256 JWT（支持多版本密钥轮换）+ `HttpOnly; SameSite=Strict` Cookie（前端零 `localStorage` Token）+ 双提交 `X-CSRF-Token` + 失败计数锁定 + `token_version` 秒级吊销 + 一次性密码首登强改密 | 防 XSS 窃取令牌、防 CSRF、防暴破、支持离职/停用秒级踢下线 |
| **三员分立 + `root` 全权 CRUD** | 业务角色（`guest_viewer` / `field_engineer` / `rd_engineer` / `doc_admin`）+ 三员（`sys_admin` / `sec_admin` / `auditor`，审计员只读禁查正文且查阅行为自审计）+ 独立 `super_admin (root)` 全角色账号增删改查；高密重置与 L4 授权执行双人审批 | 满足等保/内控“不能自己审计自己、不能自己给自己授权”要求，同时方便 `root` 统一管理账号 |
| **企业部门字典防呆** | PostgreSQL `departments` 表作为唯一部门真源；前端「创建部门」与新建/编辑账号的「所属部门」「受托部门」及上传手册「受控部门」实时选项联动；后端拦截未登记部门（`400`）及引用中部门删除（`409`） | 消除生产环境手填部门编码拼写错误导致的权限失效隐患 |
| **敏感字段加密与防篡改审计链** | L3/L4 的 `query_traces` 与 `messages` 采用 **AES-256-GCM + AAD** 应用层字段加密（支持密钥版本轮换）；`admin_audit_logs` 按月分区 + `pg_advisory_xact_lock` 串行 **SHA-256 哈希链** + 应用连接非 owner 账号 `app_rw` 且 `REVOKE UPDATE, DELETE, TRUNCATE`；日志留存底线 ≥ 180 天 | 满足《网络安全法》≥6 个月留存与防篡改、防拖库合规要求 |
| **双网络零外发隔离** | Docker `frontend_net`（仅 `rag-app`）+ `backend_net (internal: true)`（PG/Qdrant/Model/SGLang 仅内网可见）+ Nginx SSE 禁缓冲反代 + `metrics-proxy` 监控隔离 + `OutboundGuard` 白名单守卫 | 杜绝向量库/数据库暴露至局域网，阻止任意公网外发 |
| **自动化消融评测与运维** | 黄金评测集评估（Page Recall@3/5、MRR、防串台、误拒率、警示召回率、校验器 TPR/FPR）、Rerank 阈值自动标定、W1 压测脚本、加密备份恢复与离线镜像/权重打包脚本 | 支撑工程验收量化指标、硬件选型压测与纯内网无公网交付 |

---

## 三、项目目录与全部子文件详解（`D:\elec-manual-rag`）

### 1. 项目根目录文件
| 路径 | 作用说明 |
|---|---|
| [pyproject.toml](file:///D:/elec-manual-rag/pyproject.toml) | Python 项目元数据、依赖清单（纯宽松协议，零 AGPL）与 Ruff 代码规范配置 |
| [.env.example](file:///D:/elec-manual-rag/.env.example) | 环境变量配置模板（硬件档位、数据库/Qdrant 密钥、本地 LLM 地址、上下文预算、合规留存天数等） |
| [.env](file:///D:/elec-manual-rag/.env) | 当前本机生效的运行配置（RTX 3060 演示档，对接宿主机 LM Studio `1234` 端口与本地缓存 `multilingual-e5-small`） |
| [Dockerfile](file:///D:/elec-manual-rag/Dockerfile) | 构建主应用 `rag-app` 与异步解析 `rag-worker` 镜像（Python 3.11-slim + 清华 PyPI 镜像源 + 非 root 安全运行） |
| [Dockerfile.models](file:///D:/elec-manual-rag/Dockerfile.models) | 构建独立推理服务 `model-service` 镜像（层级优化缓存 + CPU PyTorch 轻量安装 + `sentence-transformers`） |
| [docker-compose.yml](file:///D:/elec-manual-rag/docker-compose.yml) | **生产加固编排**：双网络隔离（`frontend_net` + `backend_net(internal:true)`）、PG16、Qdrant、model-service、rag-app、rag-worker、metrics-proxy 与可选 `--profile sglang` |
| [docker-compose.dev.yml](file:///D:/elec-manual-rag/docker-compose.dev.yml) | **单机开发演示覆盖编排**：将本地 `./app` 与 `./model_service` 只读挂载进容器（改代码重启秒生效，免重构建），暴露本机 `127.0.0.1:6333` Qdrant 调试台并开启 `hf-mirror` 加速 |
| [README.md](file:///D:/elec-manual-rag/README.md) | 项目快速入门、双档位硬件说明与核心 API 概览 |

---

### 2. `app/` — 主应用核心代码目录
| 文件 | 作用说明 |
|---|---|
| [app/main.py](file:///D:/elec-manual-rag/app/main.py) | FastAPI 应用总入口：生命周期管理（PG 建表分区/初始化部门与种子账号、Qdrant Collection & Alias 初始化、并发槽清理）、CSRF 双提交中间件、安全响应头与静态前端托管 |
| [app/worker.py](file:///D:/elec-manual-rag/app/worker.py) | 独立后台异步 Worker 进程：基于 PG `SKIP LOCKED` 轮询消费文档解析/蓝绿重建任务、崩溃超时回收（Visibility Timeout）、死信标记与到期墓碑文档物理清理 |
| [app/metrics_server.py](file:///D:/elec-manual-rag/app/metrics_server.py) | 独立 `9090` 端口 Prometheus `/metrics` 导出服务（带 Bearer Token 鉴权，仅挂在内部网络由 `metrics-proxy` 暴露） |

#### `app/core/` — 配置、认证、加密与监控底座
| 文件 | 作用说明 |
|---|---|
| [app/core/config.py](file:///D:/elec-manual-rag/app/core/config.py) | Pydantic v2 强类型配置中心：定义 8 类角色 `UserRole`、4 级密级 `SensitivityLevel`、硬件档位、上下文硬预算启动校验、≥180 天合规留存校验、Dense 余弦自动门控阈值 |
| [app/core/auth.py](file:///D:/elec-manual-rag/app/core/auth.py) | 身份认证与 RBAC 核心：PBKDF2-SHA256 密码哈希、HS256 多版本 JWT 签发/验签、一次性密码生成、三员分立权限守卫、防降密上传校验、L4 双人审批校验、历史消息权限重验与遮蔽 |
| [app/core/security.py](file:///D:/elec-manual-rag/app/core/security.py) | 核心安全原语：`OutboundGuard` 内网主机白名单防外发、`FieldCipher`（AES-256-GCM + AAD 多版本密钥加密）、PDF 魔数校验、日志脱敏摘要与审计行 SHA-256 哈希链计算 |
| [app/core/metrics.py](file:///D:/elec-manual-rag/app/core/metrics.py) | Prometheus 指标定义（问答请求量、分路径 TTFT、检索耗时、Rerank 分数分布、校验告警量、安全拦截量、入库状态计数） |

#### `app/storage/` — 双库数据访问层与 DDL
| 文件 | 作用说明 |
|---|---|
| [app/storage/schema.sql](file:///D:/elec-manual-rag/app/storage/schema.sql) | PostgreSQL 16 完整生产表结构（18 张表：`departments`、`users`、`password_reset_approvals`、`document_families`、`grant_requests`、`user_document_grants`、`documents`、`emergency_purge_requests`、`ingestion_jobs`、`parent_chunks`、`child_chunks`、`device_model_dict`、`sessions`、`messages`、`feedback`、`llm_concurrency_slots`、月度分区 `query_traces` 与 `admin_audit_logs`、`eval_runs`） |
| [app/storage/init_roles.sql](file:///D:/elec-manual-rag/app/storage/init_roles.sql) | PG 初始化角色脚本：创建非 owner 运行账号 `app_rw` 并收回 `admin_audit_logs` 的 `UPDATE/DELETE/TRUNCATE` 权限 |
| [app/storage/postgres.py](file:///D:/elec-manual-rag/app/storage/postgres.py) | 异步 `psycopg3` 连接池仓库：建表与分区自动维护、默认部门与演示账号初始化、无缓存实时权限白名单计算、未收录覆盖核验、越权品牌/型号检测、串行哈希链审计写入、跨进程 LLM 并发槽管理、加密会话/Trace 存取 |
| [app/storage/qdrant_store.py](file:///D:/elec-manual-rag/app/storage/qdrant_store.py) | Qdrant 混合向量库封装：Dense + Sparse(IDF) 建表与 Alias 蓝绿切换、UUIDv5 幂等写入、强制 `doc_id` 白名单 RRF 混合检索、同步返回真实 Dense 余弦相似度 |

#### `app/ingestion/` — 离线解析、电气分词与切分管道
| 文件 | 作用说明 |
|---|---|
| [app/ingestion/pipeline.py](file:///D:/elec-manual-rag/app/ingestion/pipeline.py) | 入库总编排器：协调沙箱子进程分页解析 → 电气切分 → 安全警示抽取 → 批量向量编码 → PG/Qdrant 双库落库 → 文档版本原子激活与旧版置 `superseded` |
| [app/ingestion/chunker.py](file:///D:/elec-manual-rag/app/ingestion/chunker.py) | 电气说明书三策略切分器（`structural` 表格自动复写表头 / `semantic_dynamic` 动态语义断点 / `fixed_baseline` 对照组）、电气防断码分句器与父子块长度硬约束 |
| [app/ingestion/model_matcher.py](file:///D:/elec-manual-rag/app/ingestion/model_matcher.py) | 最长边界匹配器 `ModelMatcher`（防 `MD500` 误中 `MD500E`）、品牌提取及未登记型号候选提取器（自动过滤端子/参数/故障码/标准） |
| [app/ingestion/safety_extractor.py](file:///D:/elec-manual-rag/app/ingestion/safety_extractor.py) | 双源安全警示抽取与置顶合并引擎：识别 `DANGER/WARNING/CAUTION` 级别、过滤纯标题/表格噪声、按操作意图关联通用安全须知、`DANGER` 永不折叠 + 非危险最多 3 条折叠策略 |
| [app/ingestion/tokenizer.py](file:///D:/elec-manual-rag/app/ingestion/tokenizer.py) | 版本化工业电气分词器（`elec_v1`）：完整保护故障码/端子号/电压范围/十六进制码并生成无标点变体 + 确定性稀疏向量编码 |
| [app/ingestion/parsers/base.py](file:///D:/elec-manual-rag/app/ingestion/parsers/base.py) | 解析器统一抽象基类与 `ParsedPage` / `ParsedBlock` 数据结构（含沙箱子进程入口） |
| [app/ingestion/parsers/pdfplumber_parser.py](file:///D:/elec-manual-rag/app/ingestion/parsers/pdfplumber_parser.py) | 零 AGPL 主力解析器（`pdfplumber` + `pypdfium2`）：含 CAD 矢量线 >1500 熔断保护、表格转 Markdown、点阵目录页自动过滤 |
| [app/ingestion/parsers/docling_parser.py](file:///D:/elec-manual-rag/app/ingestion/parsers/docling_parser.py) | 可选高精度版面解析器（IBM Docling MIT），不可用或失败时平滑回退至 `pdfplumber_parser` |

#### `app/retrieval/` — 在线混合检索与模型客户端
| 文件 | 作用说明 |
|---|---|
| [app/retrieval/hybrid_retriever.py](file:///D:/elec-manual-rag/app/retrieval/hybrid_retriever.py) | 权限白名单 → 混合检索 → Rerank / 真实余弦门控 → PG 父块水合 → 多型号 Round-Robin 预算分配全流程 |
| [app/retrieval/model_client.py](file:///D:/elec-manual-rag/app/retrieval/model_client.py) | 对接独立 `model-service` 的异步 HTTP 客户端：支持 `embed`、`rerank`、`count_tokens`（自动按 128 条分批防大手册 422 报错）与健康检查 |

#### `app/generation/` — 查询理解、RAG 编排、本地 LLM 与校验
| 文件 | 作用说明 |
|---|---|
| [app/generation/orchestrator.py](file:///D:/elec-manual-rag/app/generation/orchestrator.py) | 在线问答总指挥：串联会话权限重验、四级防误召回与权限拦截、有界 CRAG、双源安全警示置顶、跨进程并发闸门、纯检索降级、确定性校验、SSE 推流与加密 Trace 落库 |
| [app/generation/query_processor.py](file:///D:/elec-manual-rag/app/generation/query_processor.py) | 首轮 0ms 规则解析、多轮 JSON Schema 改写及 CRAG 工业口语→标准电气术语扩展 |
| [app/generation/prompts.py](file:///D:/elec-manual-rag/app/generation/prompts.py) | 工业电气防幻觉系统提示词、严格 `[1]..[N]` 引用范围约束、上下文硬预算裁剪与引用对象构造 |
| [app/generation/llm_client.py](file:///D:/elec-manual-rag/app/generation/llm_client.py) | 统一本地 LLM 异步客户端（SGLang / Ollama / LM Studio OpenAI 兼容）、自动关闭思考模式与流式 `<think>` 标签剥离器 `StreamThinkStripper` |
| [app/generation/verifier.py](file:///D:/elec-manual-rag/app/generation/verifier.py) | 确定性后置校验器：核验 `[n]` 引用边界、电气数值单位换算（kW/W、mA/A、kV/V）、范围写法、全半角与中文数字等价，支持 `standard`/`strict` 双模式 |

#### `app/api/` — FastAPI 路由与数据契约
| 文件 | 作用说明 |
|---|---|
| [app/api/deps.py](file:///D:/elec-manual-rag/app/api/deps.py) | 依赖注入：Cookie JWT 鉴权、实时查库验 `is_active`/`token_version`/`must_change_password`、角色守卫 `require_roles` 与客户端 IP 提取 |
| [app/api/schemas.py](file:///D:/elec-manual-rag/app/api/schemas.py) | 所有接口的 Pydantic v2 请求/响应模型（登录、改密、部门创建、账号增改、文档族、授权、问答、反馈等） |
| [app/api/routes_auth.py](file:///D:/elec-manual-rag/app/api/routes_auth.py) | `/auth/login`（防暴破 + 下发 HttpOnly Cookie & CSRF Cookie）、`/auth/logout`（吊销令牌）、`/auth/me`、`/auth/change-password` |
| [app/api/routes_chat.py](file:///D:/elec-manual-rag/app/api/routes_chat.py) | 会话增删查、权限重验历史消息读取、`/chat/stream` SSE 流式问答与用户质量反馈接口 |
| [app/api/routes_docs.py](file:///D:/elec-manual-rag/app/api/routes_docs.py) | 文档族建档、PDF 异步上传（部门防呆校验）、批量目录导入、手册列表、异步进度轮询 `/jobs/{id}`、版本历史与回滚、软删墓碑及 L4 双人紧急物理清除 |
| [app/api/routes_users.py](file:///D:/elec-manual-rag/app/api/routes_users.py) | 企业部门字典增删查（`/departments`）、`root` 全权账号增删改查（`/users`）、三员分立账号启停/改角色、高密密码重置双人复核、L4 双人会签授权与撤销 |
| [app/api/routes_admin.py](file:///D:/elec-manual-rag/app/api/routes_admin.py) | 极简健康检查 `/health`、详细健康 `/admin/health/detail`、设备型号词典 CRUD（普通用户自动隐藏正则字段）、权限隔离 Trace 透视、审计员只读日志 `/audit-logs`、评测记录 `/eval/runs` 与蓝绿重建触发 `/admin/reindex` |

#### `app/web/` — 零构建 XSS 安全工业控制台前端
| 文件 | 作用说明 |
|---|---|
| [app/web/index.html](file:///D:/elec-manual-rag/app/web/index.html) | 单页控制台骨架：企业双栏登录屏、强制改密弹窗、编辑账号弹窗、版本历史弹窗、三栏智能排查工作台（品牌大类筛选/对话/切片与 Trace 透视）、拖拽上传台账、型号词典、部门字典与账号管理页 |
| [app/web/app.js](file:///D:/elec-manual-rag/app/web/app.js) | 原生零构建前端逻辑：Cookie+CSRF 请求封装、白名单转义 Markdown+表格渲染（零 XSS）、SSE 实时流水线展示、非法引用告警胶囊、未收录/越权拦截卡片、部门字典全站下拉/多选防呆联动、账号 CRUD 与 Trace 透视 |
| [app/web/styles.css](file:///D:/elec-manual-rag/app/web/styles.css) | 工业精密深色/浅色双主题样式体系（安全警示横幅、相关性进度条、部门多选胶囊、拖拽上传区、响应式布局） |

---

### 3. 其他顶级目录与子文件
| 目录 / 文件 | 作用说明 |
|---|---|
| **`model_service/`** | **独立本地向量与精排推理微服务** |
| └ [model_service/main.py](file:///D:/elec-manual-rag/model_service/main.py) | 暴露 `/v1/embed`、`/v1/rerank`、`/v1/count_tokens`、`/health`；支持优先离线加载缓存卷与 `ENABLE_RERANK=false` 轻量启动 |
| **`deploy/`** | **生产反向代理与监控隔离配置** |
| └ [deploy/nginx.conf](file:///D:/elec-manual-rag/deploy/nginx.conf) | 生产 Nginx HTTPS 反向代理：强制关闭 SSE 缓冲（`proxy_buffering off` + `X-Accel-Buffering: no`）防止流式回复卡顿成块吐出 |
| └ [deploy/metrics-proxy.conf](file:///D:/elec-manual-rag/deploy/metrics-proxy.conf) | 跨双网络监控转发容器配置：仅允许内网 Prometheus 网段采集 `rag-app:9090/metrics` |
| **`eval/`** | **自动化评测、消融实验与阈值标定** |
| └ [eval/dataset.sample.json](file:///D:/elec-manual-rag/eval/dataset.sample.json) | 电气说明书黄金评测集样例（覆盖正常问答、多型号对比、安全警示、抗篡改校验与应拒答题） |
| └ [eval/metrics.py](file:///D:/elec-manual-rag/eval/metrics.py) | PRD 量化验收指标计算引擎（Page Recall@K、MRR、误拒率、防串台率、警示保留率、校验器 TPR/FPR 与验收门禁判定） |
| └ [eval/calibrate_threshold.py](file:///D:/elec-manual-rag/eval/calibrate_threshold.py) | Cross-Encoder Rerank 拒答阈值自动寻优脚本（换模型后重新标定工作点） |
| └ [eval/run_ablation.py](file:///D:/elec-manual-rag/eval/run_ablation.py) | 消融实验运行器（对比 `fixed_baseline` vs `structural` vs `semantic_dynamic`、Dense vs Hybrid、有无 Rerank） |
| **`scripts/`** | **一键运维、备份恢复、离线交付与压测脚本** |
| └ [scripts/start.sh](file:///D:/elec-manual-rag/scripts/start.sh) | **跨平台一键启动脚本**：支持 Windows 资源管理器直接双击（Git Bash 自动桥接 WSL2）、WSL2 与 Linux，智能复用已有镜像极速启动 |
| └ [scripts/stop.sh](file:///D:/elec-manual-rag/scripts/stop.sh) | **跨平台一键优雅停止脚本**：同样支持 Windows 双击自动桥接 WSL2，停止全部容器且完整保留已入库数据卷 |
| └ [scripts/backup.sh](file:///D:/elec-manual-rag/scripts/backup.sh) | 全量热备脚本（PG dump + Qdrant Snapshot + 原始 PDF 上传目录），支持 `age`/GPG 非对称公钥加密 |
| └ [scripts/restore.sh](file:///D:/elec-manual-rag/scripts/restore.sh) | 灾备恢复脚本（解压解密恢复 PG/Qdrant/PDF 并校验双库一致性） |
| └ [scripts/export_offline_bundle.sh](file:///D:/elec-manual-rag/scripts/export_offline_bundle.sh) | 纯内网零公网离线交付包导出脚本（打包 Docker 镜像 `.tar` + 本地模型权重 + `HF_HUB_OFFLINE=1` 配置） |
| └ [scripts/benchmark_w1.py](file:///D:/elec-manual-rag/scripts/benchmark_w1.py) | W1 硬件选型压测脚本（并发测算首字延迟 P95 TTFT、吞吐 tokens/s 与降级率） |
| **`tests/`** | **自动化单元测试套件（30/30 全通过）** |
| └ [tests/test_chunker_and_safety.py](file:///D:/elec-manual-rag/tests/test_chunker_and_safety.py) | 测试三策略切分、表格复写表头、防断码分句、双源安全警示及 `DANGER` 永不折叠 |
| └ [tests/test_electrical_tokenizer_and_matcher.py](file:///D:/elec-manual-rag/tests/test_electrical_tokenizer_and_matcher.py) | 测试 `MD500` 不误中 `MD500E`、未知型号提取不误杀端子/参数/故障码、电气稀疏分词确定性 |
| └ [tests/test_security_and_rbac.py](file:///D:/elec-manual-rag/tests/test_security_and_rbac.py) | 测试 4 大防绕过路径、三员分立隔离、AES-256-GCM 轮换、HS256 JWT、防外发守卫、上下文与 180 天合规校验 |
| └ [tests/test_verifier_and_llm.py](file:///D:/elec-manual-rag/tests/test_verifier_and_llm.py) | 测试 B 档 4096 上下文硬预算裁剪、Qwen3 关闭思考模式、`StreamThinkStripper` 流式剥离与校验器篡改检出/单位换算 |
| └ [tests/test_eval_and_calibration.py](file:///D:/elec-manual-rag/tests/test_eval_and_calibration.py) | 测试 Recall/MRR 验收门禁、多型号 Round-Robin 配额、校验器对抗集与阈值标定器 |
| **`data/staging/`** | 宿主机批量存量 PDF 迁移只读挂载目录（供 `/documents/batch-import` 夜间批量入库使用） |

---

## 四、一键启动与停止使用说明

| 操作方式 | 命令 / 动作 | 行为说明 |
|---|---|---|
| **Windows 直接双击启动** | 在 `D:\elec-manual-rag\scripts` 双击 [start.sh](file:///D:/elec-manual-rag/scripts/start.sh) | 自动检测 Git Bash 无 `docker` 并无缝桥接至 **WSL2**；识别 `.env` 为 `demo_3060` 时自动启用 `--dev` 且复用已有镜像极速启动，不会闪退 |
| **Windows 直接双击停止** | 双击 [stop.sh](file:///D:/elec-manual-rag/scripts/stop.sh) | 自动桥接 WSL2 优雅停止所有容器（PG/Qdrant/上传 PDF 卷数据全部保留） |
| **WSL2 / Linux 命令行启动** | `./scripts/start.sh --dev`（演示）<br/>`./scripts/start.sh --dev --build`（强制重构建）<br/>`./scripts/start.sh --prod`（生产加固）<br/>`./scripts/start.sh --prod --profile sglang`（含 GPU SGLang） | 自动检查 Docker、清洗 `.env` 的 CRLF、轮询 `/api/v1/health` 直到就绪并输出访问地址 |
