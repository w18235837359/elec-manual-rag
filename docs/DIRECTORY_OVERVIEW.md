# ElecManual RAG 项目目录结构速览

这是一套标准的 **Python 生产级分层工程目录**（位于 `D:\elec-manual-rag`），按项目目录树从上到下逐项说明如下：

---

## 1. `app/` — 主应用核心代码（整个系统的大脑）

- **`api/`**：接口路由层（接收前端请求：登录、问答流式接口、上传手册、账号/部门管理、型号词典、审计日志、反馈台账与三员审批）。
- **`core/`**：基础底座（配置校验、JWT 登录与三员分立权限、AES-256-GCM 字段加密、防外发守卫、Prometheus 监控指标）。
- **`generation/`**：问答生成层（多轮问题改写、RAG 总编排器、防幻觉提示词、本地 LLM 客户端、数值与引用后置校验）。
- **`ingestion/`**：离线入库层（零 AGPL PDF 解析、表格复写表头切分、防串台型号匹配、双源安全警示抽取、电气稀疏分词）。
- **`retrieval/`**：检索执行层（调向量与精排服务、Qdrant 混合召回、Cross-Encoder 精排与余弦兜底门控、父块去重与上下文配额）。
- **`storage/`**：双数据库层（PostgreSQL 建表 SQL 与唯一真源数据读写 + Qdrant 向量库读写封装）。
- **`web/`**：前端网页三件套（`index.html`、`app.js`、`styles.css`，零构建直接在浏览器打开的工业控制台）。
- **`__init__.py`**：标识 `app` 为标准 Python 包。
- **[`main.py`](../app/main.py)**：主服务启动入口（启动 FastAPI、初始化双库和默认部门/账号、挂载接口与前端页面）。
- **[`metrics_server.py`](../app/metrics_server.py)**：独立 `9090` 端口监控服务（供内网 Prometheus 采集指标）。
- **[`worker.py`](../app/worker.py)**：后台独立异步任务进程（消费队列在后台解析大 PDF 与蓝绿重建索引，不阻塞前端）。

---

## 2. 其余平级功能文件夹

- **`data/`**：宿主机挂载数据目录（内含 `staging/`，供存量 PDF 批量迁移导入使用）。
- **`deploy/`**：生产部署网关配置（Nginx 反向代理防 SSE 缓冲配置 + 监控转发代理）。
- **`docs/`**：项目文档目录（内含本速览与详版子文件手册 [`PROJECT_GUIDE.md`](./PROJECT_GUIDE.md)）。
- **`eval/`**：评测与调参工具（黄金测试集、Recall/误拒率指标、消融实验、重排阈值标定）。
- **`model_service/`**：独立本地模型推理微服务（单容器托管 `multilingual-e5-small` 向量模型与 `BAAI/bge-reranker-base` Cross-Encoder 精排模型，防止多 Worker 重复占内存）。
- **`scripts/`**：一键运维脚本（`start.sh` / `stop.sh` 跨平台一键启停、加密备份恢复、内网离线交付包导出、压测脚本）。
- **`tests/`**：自动化单元测试套件（30 个测试用例，用于回归验证核心链路与安全红线）。

---

## 3. 根目录配置文件（负责“怎么配”和“怎么打包跑起来”）

- **[`.env`](../.env)**：本机当前实际生效的运行配置（本地 `Qwen3.5-4B` 地址、密钥、`ENABLE_RERANK=true` 等）。
- **[`.env.example`](../.env.example)**：环境变量配置模板（不含真实密钥，用于团队协作与新环境部署对照）。
- **[`docker-compose.yml`](../docker-compose.yml)**：生产加固容器总编排（编排 PostgreSQL、Qdrant、model-service、rag-app、rag-worker、metrics-proxy 及双网络隔离）。
- **[`docker-compose.dev.yml`](../docker-compose.dev.yml)**：本机开发演示覆盖编排（挂载本地代码实现重启秒生效，仅本机绑定 Qdrant 调试台）。
- **[`Dockerfile`](../Dockerfile)** / **[`Dockerfile.models`](../Dockerfile.models)**：分别用于构建「主应用 / Worker」与「模型推理微服务」的 Docker 镜像配方。
- **[`pyproject.toml`](../pyproject.toml)**：Python 项目元数据、依赖清单与代码规范配置。

---

> 如需查看每个文件夹内**具体到单个 `.py` 文件**的职责与全链路 7 个阶段使用的方法论，请继续阅读详版手册：[`PROJECT_GUIDE.md`](./PROJECT_GUIDE.md)。
