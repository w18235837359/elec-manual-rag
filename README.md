# 企业内网电气设备说明书生产级 RAG 系统 (`elec-manual-rag`)

面向工业电气设备说明书（变频器、PLC、断路器、伺服驱动器等）场景设计的**全本地私有化、三员分立权限受控、安全警示代码级置顶、生成后确定性参数校验**的生产级 RAG 系统。

## 核心架构特性

1. **双网络隔离与安全闭环**
   * `frontend_net` + `backend_net (internal: true)` 双网络部署，PostgreSQL 与 Qdrant 不对局域网暴露端口，Qdrant 强制 API Key。
   * **三员分立（`sys_admin` / `sec_admin` / `auditor`）** + 4 级数据密级（`L1_PUBLIC` ~ `L4_RESTRICTED`）。
   * **PG 唯一权限与生效态真源**：密级与受控部门统一挂在 `document_families` 文档族上（堵住回滚降密与发新版降密），每次检索由 PG 无缓存直查生成 `allowed_doc_ids` 白名单注入 Qdrant 过滤，Qdrant 仅存不可变 Payload。
   * **防绕过机制**：`L4` 双人审批（`CHECK (granted_by <> user_id)`）、按 `doc_family_id` 授权（发新版不丢权限）、高密级密码重置二次复核 + 一次性口令强制首登改密、`messages` 与 `query_traces` 同步 AES-256-GCM 加密 `L3/L4` 载荷且读取历史实时重检权限。
   * **不可篡改审计**：`admin_audit_logs` 采用非 Owner 业务账号禁止 `UPDATE/DELETE` + PG `advisory_xact_lock` 串行 SHA-256 哈希链 + 180 天合规留存与分区检查点。
2. **电气领域专用入库与检索**
   * 100% 商用宽松协议（MIT / Apache-2.0 / BSD，零 AGPL），按 50 页拆分子任务沙箱化异步入库（单批 300s 超时，支持 500 页大手册断点续跑）。
   * 版本化电气定制分词器（`elec_v1`）：保护 `E.OC1`、`S7-1200`、`X1-3`、`4-20mA` 等编码并生成规范化变体；Qdrant 独立 Collection（`prod` / `baseline` 隔离防 IDF 污染）+ Alias 蓝绿重建；`child_chunks` 持久化至 PG。
   * 3 种可配置切分策略：`structural`（默认）、`semantic_dynamic`（动态语义断点实验）、`fixed_baseline`（对照）。
3. **代码级安全护栏与低延迟推理**
   * **双源安全警示代码级置顶**：局部父块警示 + 按操作意图（接线/拆盖/维修/上电）自动关联手册文档级通用警示；`DANGER` 级一律展开，`WARNING/CAUTION` 限 3 条防警告疲劳。
   * **跨进程全局并发闸门**：基于 PG `llm_concurrency_slots` + `pg_advisory_xact_lock` 实现多 Worker 全局并发控制与实时排队（`event: queued`），排队超时或 LLM 故障自动降级为 **Retrieval-Only 纯检索模式**。
   * **强制关闭 Qwen3 默认思考模式**（SGLang `enable_thinking=False` / Ollama `think=False` + 流式 `<think>` 防御剥离），按 A/B 档位执行上下文 Token 硬预算校验。
   * **生成后确定性参数与引用校验器**：支持单位换算（`0.5kW == 500W`）、范围符、全半角与中文数字规范化，提供 `standard` 流式打标与 `strict` 缓冲拦截双模式。

## 快速一键启动（RTX 3060 6GB 单机演示档）

### 1. 准备宿主机 Ollama（仅 B 档默认模式）
```bash
ollama pull qwen3:4b
# 或（若显存余量充足，需严格 4096 上下文）
# ollama pull qwen3:8b
```

### 2. 一键启动 Docker 服务
```bash
cp .env.example .env
chmod +x scripts/*.sh
./scripts/start.sh --dev
```
* 如在 Linux GPU 服务器切换 **SGLang 容器推理（A 档）**：
  ```bash
  ./scripts/start.sh --profile sglang
  ```

### 3. 访问地址
* Web 前端界面：`http://localhost:8000`
* API 文档：`http://localhost:8000/docs`
* Qdrant 本地调试后台（仅 `--dev` 且绑定 `127.0.0.1`）：`http://127.0.0.1:6333/dashboard`

> 开发模式默认种子账号（生产环境必须设 `ALLOW_SEED_DEMO_USERS=false`）：
> `sysadmin / SysAdmin@2026!`、`secadmin / SecAdmin@2026!`、`auditor / Auditor@2026!`、`docadmin / DocAdmin@2026!`、`rd_eng / RdEng@2026!`、`field_eng / FieldEng@2026!`

## 压测、评测与自动化测试

```bash
# 1. 运行全量单元与安全防绕过测试
pytest -v

# 2. W1 硬件压测摸底（实测 TTFT、解码速度、并发排队与降级率）
python scripts/benchmark_w1.py --base-url http://localhost:8000 --concurrency 1 --requests 10

# 3. Reranker 阈值标定（在验证集上寻优拒答/误拒平衡点）
python eval/calibrate_threshold.py --dataset eval/dataset.sample.json

# 4. 独立 Collection 消融评测（structural vs semantic_dynamic vs fixed_baseline）
python eval/run_ablation.py --dataset eval/dataset.sample.json
```
