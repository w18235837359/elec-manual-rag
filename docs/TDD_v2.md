# 技术设计文档（TDD）：ElecManual RAG V2.0

| 文档属性 | 内容 |
| :--- | :--- |
| **文档版本** | `TDD v2.0`（`rev 2.2` 冻结施工版，`docs/TDD_v2.md`，对应冻结需求 [PRD_v2.md (`rev 2.6`)](./PRD_v2.md)） |
| **代码基线** | V1.0.0（Git Tag `v1.0.0`，`D:\elec-manual-rag`，PostgreSQL 16 18 表 + Qdrant 混合检索 + 独立 `model-service`） |
| **目标分支** | `feat/v2`（基于 `v1.0.0` 拉出，保持 `main` 稳定可回滚） |
| **开发/生产档位与许可证对齐** | **A 档（生产验收）**：Linux 32 vCPU / 128 GB RAM + A10 24GB（`Qwen3-14B-AWQ` Apache-2.0 SGLang + `bge-m3` MIT + `bge-reranker-v2-m3` MIT GPU + `Docling` MIT）<br>**B 档（本机开发演示，不参与生产商用交付）**：Windows 11 WSL2 + RTX 3060 6GB（宿主机 LM Studio 免费个人/演示工具 + `Qwen3.5-4B` Apache-2.0 + `multilingual-e5-small` MIT + `bge-reranker-base` MIT CPU + `pdfplumber` MIT） |

---

## 1. V2.0 总体架构演进与安全底座对齐

V2.0 **完全保留 V1 的 `frontend_net` + `backend_net (internal: true)` 双网络零出网拓扑与单端口（8000）网关模式**，仅在 `rag-app` 内部新增进程池渲染子系统，在 `rag-worker` 内部新增页码抽取与跨页去噪后处理器，并将前端工程渐进升级为 `Vue 3 + TypeScript + Vite` 静态构建产物。

```mermaid
flowchart TD
    Browser["PC 浏览器 (Vue 3 + TS 抽屉 / DOMPurify / CSP)"] -->|"HTTPS 443"| Nginx["宿主机 Nginx (强制覆写 X-Real-IP: $remote_addr)"]
    Nginx -->|"127.0.0.1:8000"| App["rag-app (FastAPI + 静态托管 app/web_dist/)"]

    subgraph RagAppInternal["rag-app 内部轻量网关层"]
        App --> Auth["双验 Cookie + X-Preview-Token (独立密钥 kid, 30s)"]
        App --> LRU["纯内存 LRU (仅 L1/L2 PNG, Key含auth_version, ≤64页/256MB/5min)"]
    end

    subgraph BackendNet["backend_net (internal: true — 纯内网零出网)"]
        App -->|"内网 HTTP"| Renderer["preview-renderer 独立沙箱容器 (无密钥/PDF只读/非root/≤25MP/ProcessPool)"]
        App --> PG[("PostgreSQL 16 (21 表: +块表 index_generation / preview_rate_events / preview_watermarks / eval_cases)")]
        App --> Qdrant[("Qdrant (Alias 蓝绿切换)")]
        App --> ModelSvc["model-service (e5-small / bge-reranker)"]
        Worker["rag-worker (沙箱子进程 + PageLabel抽取 + 跨页双免疫去噪)"] --> PG
        Worker --> Qdrant
        Worker --> ModelSvc
    end
```

### 1.1 生产环境彻底移除 `super_admin` 强校验
- 在 `app/core/config.py` 与 `app/main.py` `lifespan()` 启动钩子中增加生产硬门禁：
  - 代码主干构建生产镜像时（`APP_ENV=production`），若检测到配置企图开启演示超管、或 `users` 表中存在 `role = 'super_admin' AND is_active = TRUE` 的记录，**立即记录致命日志并 `sys.exit(1)` 拒绝启动**；
  - 所有管理接口的 `require_roles(...)` 均严格按 [PRD_v2.md 第 2.2 节](./PRD_v2.md) 7 类角色权限矩阵显式声明，不再隐式放行 `super_admin`。

### 1.2 Nginx 可信 `X-Real-IP` 与分路由渐进 CSP 响应头
更新 [deploy/nginx.conf](file:///D:/elec-manual-rag/deploy/nginx.conf)：
```nginx
# 强制以 TCP 真实对端 IP 覆写 X-Real-IP，彻底杜绝客户端伪造 X-Forwarded-For 首跳
proxy_set_header X-Real-IP $remote_addr;

# Vue 3 + Vite 静态构建路由（/v2/）：启用严格 CSP（组件库选型须验证无运行时 <style> 注入或启用 nonce）
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; connect-src 'self'; object-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'self';" always;

# V1 存量原生页面在渐进迁移期间单独路由下发 Report-Only，避免阻断历史内联事件导致存量页失效：
# add_header Content-Security-Policy-Report-Only "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:;" always;
```
应用层 `get_client_ip(request)` 仅当 `request.client.host` 位于环境变量 `TRUSTED_PROXY_IPS`（兼容宿主机回环及 Docker 网桥网关 IP，同时防火墙禁止 8000 端口对外直连）时才读取 `X-Real-IP`，否则直接取 `request.client.host`。
- **`sec_admin` 高密原图权限延续 V1**：`sec_admin` 默认仅可见 `L1` 原图；自身需查阅 `L3/L4` 原图时，直接沿用 V1 既有的双人审批 `grant_requests` 流程（不另造新机制）。

---

## 2. PostgreSQL 16 增量 Schema 设计（18 表 → 21 表）

新增增量迁移脚本 `app/storage/migrations/v2_0_schema.sql`（幂等可执行，100% 向后兼容 V1 存量数据）：

```sql
-- 0. 强化 users.role 仅允许 7 类合法角色（生产库级封堵 super_admin）
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check;
ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN (
    'guest_viewer', 'field_engineer', 'rd_engineer', 'doc_admin', 'sys_admin', 'sec_admin', 'auditor'
));

-- 1. document_families 增量列：文档族权限版本号（撤权/改密最长 30 秒内生效）+ 去噪策略 + V2.1 云端预留
-- （注：users.token_version 已在 V1 app/storage/schema.sql 第 27 行定义，V2 直接复用，无需 ALTER users）
ALTER TABLE document_families
    ADD COLUMN IF NOT EXISTS auth_version INTEGER NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS header_footer_policy JSONB NOT NULL DEFAULT '{}'::JSONB,
    ADD COLUMN IF NOT EXISTS cloud_eligible BOOLEAN NOT NULL DEFAULT FALSE;

-- 2. documents 与块表版本化（支撑 PG+Qdrant 真·蓝绿重建，历史会话/Trace 旧 parent_id 永不失效）
ALTER TABLE documents
    ADD COLUMN IF NOT EXISTS active_index_gen INTEGER NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS page_label_map JSONB NOT NULL DEFAULT '{}'::JSONB,
    ADD COLUMN IF NOT EXISTS diagram_pages INTEGER[] NOT NULL DEFAULT ARRAY[]::INTEGER[],
    ADD COLUMN IF NOT EXISTS parser_version TEXT NOT NULL DEFAULT 'parser_v2';

ALTER TABLE parent_chunks ADD COLUMN IF NOT EXISTS index_generation INTEGER NOT NULL DEFAULT 1;
ALTER TABLE child_chunks  ADD COLUMN IF NOT EXISTS index_generation INTEGER NOT NULL DEFAULT 1;
CREATE INDEX IF NOT EXISTS idx_parent_chunks_doc_gen ON parent_chunks (doc_id, index_generation);
CREATE INDEX IF NOT EXISTS idx_child_chunks_doc_gen  ON child_chunks  (doc_id, index_generation);

-- 3. 跨 Worker 共享滑动窗口预览限流表（配合 pg_advisory_xact_lock 原子防并发竞态，定时清理 > 48h 过期行）
CREATE TABLE IF NOT EXISTS preview_rate_events (
    event_id       BIGSERIAL PRIMARY KEY,
    user_id        TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    doc_id         TEXT NOT NULL REFERENCES documents(doc_id) ON DELETE CASCADE,
    pdf_page_index INTEGER NOT NULL CHECK (pdf_page_index >= 1),
    event_type     TEXT NOT NULL CHECK (event_type IN ('page', 'tile')),
    tile_key       TEXT NOT NULL DEFAULT '', -- 瓦片去重键 "{dpi}:{tile_x}:{tile_y}"，防平移复看重复扣额度
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_preview_rate_user_time
    ON preview_rate_events (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_preview_rate_user_doc_page_time
    ON preview_rate_events (user_id, doc_id, pdf_page_index, created_at DESC);

-- 4. 盲水印 ID 溯源映射表（不将 PII 编入图像，通过 64-bit 不透明 watermark_id 反查审计）
CREATE TABLE IF NOT EXISTS preview_watermarks (
    watermark_id   TEXT PRIMARY KEY,
    user_id        TEXT NOT NULL REFERENCES users(user_id),
    username       TEXT NOT NULL,
    client_ip      TEXT NOT NULL,
    doc_id         TEXT NOT NULL REFERENCES documents(doc_id),
    pdf_page_index INTEGER NOT NULL,
    audit_id       TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_preview_wm_doc_time
    ON preview_watermarks (doc_id, created_at DESC);

-- 5. 加密评测用例库（数据飞轮：仅收 L1–L3，删除 L4 分支与冗余 HMAC 密钥）
CREATE TABLE IF NOT EXISTS eval_cases (
    case_id            TEXT PRIMARY KEY,
    dataset_split      TEXT NOT NULL CHECK (dataset_split IN ('regression', 'holdout')),
    holdout_version    TEXT NOT NULL DEFAULT '',
    source_feedback_id TEXT REFERENCES feedback(feedback_id) ON DELETE SET NULL,
    sensitivity        TEXT NOT NULL CHECK (sensitivity IN (
                           'L1_PUBLIC', 'L2_INTERNAL', 'L3_CONFIDENTIAL'
                       )),
    doc_family_ids     TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    question_plain     TEXT,                                    -- L3 必须为 NULL
    expected_pages     JSONB NOT NULL DEFAULT '[]'::JSONB,
    expected_points    JSONB,                                   -- L3 必须为 NULL
    enc_key_version    TEXT,
    encrypted_payload  BYTEA,                                   -- L3 使用 FieldCipher AES-256-GCM + AAD 加密
    question_embedding DOUBLE PRECISION[],                      -- 仅 L1/L2 可落库；L3 必须为 NULL（受控内存临时解密比对）
    embedding_model    TEXT NOT NULL DEFAULT '',                -- 记录产出该向量的模型名（A/B 档阈值独立标定）
    content_reviewed_by TEXT REFERENCES users(user_id),         -- L3 内容脱敏由同部门另一有权限人员复核
    review_status      TEXT NOT NULL DEFAULT 'pending' CHECK (review_status IN ('pending', 'approved', 'rejected')),
    review_note        TEXT NOT NULL DEFAULT '',
    created_by         TEXT NOT NULL REFERENCES users(user_id),
    reviewed_by        TEXT REFERENCES users(user_id),          -- sec_admin 仅审元数据与密级合规
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_eval_cases_split_sens
    ON eval_cases (dataset_split, sensitivity, review_status, created_at DESC);
```

- **权限联动事务**：`sec_admin` 执行「撤销授权 / 改密级 / 改部门」时，在同一 PG 事务内执行 `UPDATE document_families SET auth_version = auth_version + 1` 或 `UPDATE users SET token_version = token_version + 1`，使旧预览短令牌在续签与切页时立即失效。
- **`app_rw` 最小权限补充**：赋予 `app_rw` 对上述 3 张新表的 `SELECT, INSERT, UPDATE, DELETE`（`preview_watermarks` 仅赋 `SELECT, INSERT`，禁止修改已签发水印映射）。

---

## 3. P0 原版高清 PDF 页面预览引擎技术设计（`app/preview/`）

### 3.1 API 契约与 30s 短令牌续签流

#### ① 签发 / 续签单页只读令牌：`POST /api/v1/documents/{doc_id}/pages/{pdf_page_index}/preview-token`
- **鉴权与预检（不提前扣页配额，防 503 白扣）**：
  1. 强制验证登录态 `HttpOnly Cookie + CSRF`，若 `user.role == AUDITOR` 直接返 `403`；
  2. 直查 PG 实时权限白名单（含 `superseded` 历史版提示标记 `is_superseded`），验证 `doc_id` 未软删且 `1 <= pdf_page_index <= page_count`；
  3. 仅做滑动窗口**只读预检**（L1–L4 近 1h < 30 页；L2 近 24h < 100 页；L3/L4 近 24h < 20 页，降级时 L4 < 10 页），超限即返 `429`；**实际页配额写入延后至 `GET /preview` 首次渲染成功后原子落盘**；
- **续签复用 `watermark_id` 与独立签名密钥**：
  - 使用独立密钥 **`PREVIEW_TOKEN_SECRET_KEYS`**（`kid` 每 90 天轮换，纳入密钥治理表）签发 30s HS256 令牌；
  - 续签宽限期（≤ 10s）**仅限 `POST /preview-token` 接口**，复用原 `watermark_id` 且不重复记审计。

#### ② 获取高清整页或网格瓦片：`GET /api/v1/documents/{doc_id}/pages/{pdf_page_index}/preview`
- **必传双凭证**：**登录 `HttpOnly Cookie` + 请求头 `X-Preview-Token`**（严禁放 URL，严禁享 10s 宽限期），强制核对 `cookie.user_id == token.uid`；
- **严格网格 Query 参数**：`dpi` 仅接受枚举 **`150 | 200 | 300`**；高倍率瓦片（`200 / 300`）仅接受 **0-based 整数网格序号 `tile_x` / `tile_y`**（`tile_w = tile_h = 512` 服务端写死，防偏移 1px 绕过）；
- **精确执行顺序（不持锁渲染、失败不白扣）**：
  1. 验双凭证与参数合法性；
  2. **先向独立 `preview-renderer` 容器申请渲染名额**（`max_pending = 12` 满载立刻返 `503 SERVICE_BUSY`，不白扣额度）；
  3. 短 PG 事务持 `pg_advisory_xact_lock(hashtext('preview_rate:' || $user_id))` 检查瓦片 `tile_key = "{dpi}:{tile_x}:{tile_y}"`（已存在直接放行；未存在核验 1h < 16 且 L3/L4 24h < `min(20, floor(total_300dpi_grid_tiles * 0.40))` 后插入并**立刻 `COMMIT` 释放锁**）；
  4. 渲染成功后，若本页尚未计入 `'page'` 事件则写入 1 条 `'page'` 事件（L3/L4 同步落 1 条 `DOCUMENT_PAGE_PREVIEWED` 审计与 `preview_watermarks`）；若渲染失败（422/超时）则退还刚插瓦片事件。
- **溯源查询接口**：新增 `GET /api/v1/audit/watermarks/{watermark_id}`（仅 `auditor`），反查 `preview_watermarks`（留存 ≥ 180 天）并强制自审计。

### 3.2 独立 `preview-renderer` 沙箱容器与带 `auth_version` 的内存 LRU
- **独立沙箱容器（`docker-compose.yml` 新增 `preview-renderer`）**：仅挂 `backend_net (internal: true)`、零 PG/Qdrant/JWT 密钥、`/data/uploads:ro`、`user: "10001:10001"`、`read_only: true`、`mem_limit: 2g`、`max_workers=4`、`max_pending=12`、单页硬超时 10s、**单页像素硬上限 ≤ 25 MP**（超大 MediaBox 自动降 DPI 防 OOM）。
- **分级纯内存底图 LRU**：驻留于 `rag-app` 主进程，**Cache Key = `(doc_id, auth_version, pdf_page_index, dpi)`**（密级/权限变更递增 `auth_version` 瞬间失效并主动淘汰），存无损 PNG 字节流（仅 L1/L2，≤ 64 页 / 256 MB / 5 min；**L3/L4 严禁缓存无水印底图**）。

### 3.3 明水印 + 频域盲水印（`app/preview/watermark.py`）与 W1–W2 Spike 方案
- **抽象引擎接口**：
  ```python
  class BlindWatermarkEngine(Protocol):
      def embed(self, image_rgb: np.ndarray, watermark_id_hex: str) -> np.ndarray: ...
      def extract(self, photo_rgb: np.ndarray) -> Optional[str]: ...
  ```
- **W1–W2 Spike 选型与实现要点**：
  - 载荷：64-bit `watermark_id` 经 **Reed-Solomon / BCH 纠错编码** 扩充至 ~128 bit；
  - 候选方案对比：① 块级 `DCT-QIM`（中频系数定量调制，抗 JPEG/WebP 压缩与摩尔纹强）；② `DWT-SVD`（抗裁剪与轻微旋转强）；
  - 嵌入顺序与性能解耦：**① 首屏整页（150 DPI）**直接渲染整页并执行分块周期平铺的频域盲水印 + Pillow 明水印；**② 高倍率瓦片（151–300 DPI）**采用 `pypdfium2` **局部视口裁剪渲染（仅渲染 `512×512` 区域）**，因 512×512 像素量仅为 300 DPI 整页的 ~1/35，直接在局部瓦片图像上执行频域盲水印嵌入 + 明水印 → WebP (quality=82) 编码（避免 DCT-QIM/DWT-SVD 与底图无关掩膜的算法冲突，零 L3/L4 底图驻留内存，Spike 实测验证单次嵌入 ≤ 250 ms）；
  - **降级开关（须书面确认）**：若 W1–W2 Spike 在 150/300 DPI 双口径拍屏测试集上未达到「还原率 ≥ 85% 且单次嵌入 ≤ 250ms」，经信安 / `sec_admin` 书面确认后通过 `ENABLE_BLIND_WATERMARK=false` 切换为高密度明水印（网格间距 ≤ 240 px、斜向 30°、字号 ≥ 16 pt、不透明度 18%–22%）并将 `L4` 单日预览收紧至 ≤ 10 页。

---

## 4. P1 印刷页码抽取、跨页双免疫去噪与蓝绿重建（`app/ingestion/`）

### 4.1 严格两阶段执行管线（`app/ingestion/normalizer.py`）
1. **Step A：页码映射与含图页探测（解析最前沿，去噪之前执行）**
   - 优先调用 `pypdfium2` 读取 PDF 原生 `/PageLabels` 字典，生成 `page_label_map: Dict[str, str]`（如 `{"19": "P.15"}`）；
   - 对缺失 `/PageLabels` 的手册，在未去噪的原始页脚坐标带（页面底部 12% 高度内）用正则提取孤立页码（`- 15 -`、`第 15 页`、`15 / 120`、`15`），验证单调递增连续性后写入 `page_label_map`；无法可靠识别则保持空映射（前端回退显示 `PDF 第 N 页`）；
   - 同步记录 `diagram_pages`（初值规则：`vector_edge_count > 1500` 或含宽高均 ≥ 150pt 位图的物理页列表；**W3–W4 使用首批样本手册抽查校准该初值**，确保 1.1 运营 KPI 分母准确）。
2. **Step B：跨页重复行去噪器（`HeaderFooterCleaner`，`Docling` 与 `pdfplumber` 共用）**
   - 仅统计**页面顶部 12% 与底部 12% 坐标带内**的文本行（`Docling` 优先利用原生 `page-header`/`page-footer` 标签作辅助信号，不触碰正文区）；
   - **双免疫过滤（永不剔除，且安全警示不计入漏删分母）**：
     1. 坐标落在任意已识别表格 `bbox` 内的行（保护跨页续表表头）；
     2. 直接复用 V1 `app/ingestion/safety_extractor.py` 的 `classify_safety_severity()` 全量正则（完整覆盖 `DANGER / WARNING / CAUTION / 注意 / 高压 / 放电`）；
   - **归一化、1D 坐标聚类与两级分组统计**：
     - 整本页数 `< 10` 页跳过自动统计（仅读 `document_families.header_footer_policy` 手动配置）；
     - 数字归一化为 `<NUM>`，按 `top` 1D 贪心坐标聚类（`<= 5 pt` 合并为同一水平带簇）；
     - 按奇偶页及一级章节分段统计（`pdfplumber` 无一级标题时退化仅按奇偶页分组），组内 ≥ 5 页且覆盖率 ≥ 60% 即剔除。
3. **PG 块表版本化 + 蓝绿重建**：
   - 重解析写入新批次 `index_generation = active_index_gen + 1`（不覆盖旧块），同步灌入 Qdrant 新物理集合 `manual_chunks_prod_v2`；`holdout` 单次回归通过后，单事务切换 `documents.active_index_gen` 与 `qdrant.swap_alias()`，历史会话/Trace 引用的旧 `parent_id` 永不失效。

---

## 5. P1 数据飞轮与配对非劣效评测框架（`app/api/routes_eval.py` & `eval/`）

### 5.1 反馈沉淀（仅收 L1–L3）、双向去重与限时激活评测
- **接口与权限闭环**：
  - `POST /api/v1/feedback/{feedback_id}/promote-to-eval`（仅 `doc_admin`，拒绝 `L4`）：Best-Effort 正则脱敏 + **双向防泄漏（反向对照 `holdout` 做余弦/3-gram 去重）** + 继承密级落盘 `eval_cases (dataset_split='regression', review_status='pending')`；`L3` 加密落盘且不存明文 Embedding/3-gram；
  - `L3` 内容复核由**同部门另一名有权限人员**填写 `content_reviewed_by`，`sec_admin` 调 `POST /api/v1/eval/cases/{case_id}/review` 仅审元数据与密级合规；
  - `POST /api/v1/eval/holdout/import`（`doc_admin` 录入 SME 标注）：双向对照 `regression` 去重（余弦阈值随 A/B 档 Embedding 模型标定记录；L3 仅受控内存临时解密比对并按导入批次记 1 条汇总审计）。
- **限时激活评测权限**：专用评测账号常驻仅具 `L1/L2` 权限；跑 `L3` 评测须由 `sec_admin` 临时激活限时窗口，到期自动收回并按批次记 `EVAL_HIGH_SENS_DECRYPTED`。

### 5.2 同题配对非劣效统计检验（`eval/paired_non_inferiority.py`）
- 按**假设真实差值 Δ = -1.0 pp**、10% 不一致率规划 `holdout` ≥ 400 题（W5 前预跑校验 Power ≥ 80%，每个候选发版仅跑 1 次；32B 忠实度裁判固定 `temperature = 0` 并记录波动）；
- **判定门禁**：越高越好（Recall@5/忠实度）单侧 95% 下界 ≥ -3.0 pp；越低越好（FRR）单侧 95% 上界 ≤ +3.0 pp；校验器子集点估计不劣化且人工复核全部退化题；3 项 0 容忍红线与防串台 ≥ 98% 全达标。

---

## 6. P1 Vue 3 + TypeScript 渐进式前端架构（`frontend/`）

### 6.1 工程目录与离线交付流水线
```text
D:\elec-manual-rag\
├── frontend/                     # 新增 Vue 3 + TypeScript + Vite 独立前端源码
│   ├── package.json
│   ├── pnpm-lock.yaml            # 唯一锁定文件（供离线 CI 复现构建与审计）
│   ├── vite.config.ts            # build.outDir = "../app/web_dist"
│   ├── src/
│   │   ├── api/http.ts           # 统一携带 Cookie + X-CSRF-Token（零 localStorage）
│   │   ├── stores/auth.ts        # Pinia 认证与 7 类角色权限守卫
│   │   ├── components/
│   │   │   ├── PdfPreviewDrawer.vue   # W3-W4 P0 MVP：30s X-Preview-Token 续签 + 滚轮缩放瓦片 + 双页码条
│   │   │   └── SafeMarkdown.vue       # 全部 v-html 强制过 DOMPurify 白名单
│   │   └── views/                     # 按阶段渐进迁移：排查页 → 反馈飞轮看板 → 手册/词典/三员审批
│   └── tests/e2e/                # Playwright 7 类角色全链路自动化 E2E
└── app/
    ├── web/                      # V1 存量静态页（渐进替换期间保留平滑回退）
    └── web_dist/                 # CI 构建输出目录（FastAPI 优先挂载于 8000 端口）
```

### 6.2 `PdfPreviewDrawer.vue` 关键交互与防泄漏实现
- 绝不在 `<img src="/api/...">` 里拼接 Token；统一通过 `fetch(url, { headers: { "X-Preview-Token": token } })` 拉取 WebP 二进制 `Blob`，转 `URL.createObjectURL(blob)` 渲染，切页或关闭抽屉时立刻调用 `URL.revokeObjectURL()` 释放内存；
- 内置 25 秒静默续签定时器（携带旧 `X-Preview-Token` 调 `preview-token`，复用 `watermark_id` 不刷审计）；
- 滚轮放大超过 1.5x 时，按当前视口坐标切分成 `512×512` 网格，按需加载可见瓦片并在当前页缓存已取瓦片 `Blob`（避免来回平移重复请求）；完整处理异常态：① **`429`** 提示限流达到上限；② **`503 SERVICE_BUSY`** 读取 `Retry-After` 展示倒计时与一键重试；③ **`422 PDF_RENDER_UNSUPPORTED`** 提示该 PDF 加密或损坏暂不支持预览。

### 6.3 离线 CI 与供应链门禁
```bash
cd frontend
pnpm install --frozen-lockfile
pnpm audit --prod --audit-level=high   # 生产依赖零高危漏洞门禁
pnpm run build                         # 输出至 ../app/web_dist（随离线包交付内网）
pnpm exec playwright test              # 7 类角色全链路 E2E 门禁
```

---

## 7. V2.x 预留扩展模块设计（不阻塞 V2.0.0）

- **V2.1 云边混合 LLM 路由（`app/generation/llm_router.py` + `deploy/squid.conf`）**：
  - 预留 `SensitivityLLMRouter` 策略接口与 `sessions.route_mode ('local_only' | 'public_cloud_accelerated')` 不可变字段；
  - `deploy/docker-compose.cloud-proxy.yml` 独立编排 `squid-egress` 正向白名单代理，配合容器禁直连与 DNS 约束，由 `sys_admin` 部署 + `sec_admin` 激活双人控制。
- **V2.2 扫描件 OCR 与夜间 VLM 图注（`app/ingestion/ocr_vlm.py`）**：
  - `RapidOCR` 按行输出置信度，`< 0.85` 标 `chunk_type='ocr_low_conf'` 仅入 Qdrant 召回、在 `orchestrator` 拼 Prompt 与 `verifier` 校验阶段剔除；
  - 离线脚本 `scripts/nightly_vlm_caption.py` 在夜间窗口调用 Apache-2.0 `Qwen/Qwen2.5-VL-7B-Instruct` 生成 `chunk_type='diagram_caption'`，命中时前端仅展示关联页原图预览按钮。

---

## 8. V2.0.0 新增代码文件地图（按图施工清单）

| 阶段 | 新增 / 修改路径 | 职责说明 |
| :--- | :--- | :--- |
| **DB 迁移** | `app/storage/migrations/v2_0_schema.sql`、`app/storage/postgres.py` | 3 张新表、文档族 `auth_version` 递增、PG 滑动窗口限流与 `eval_cases` 加密读写 |
| **P0 预览** | `app/preview/render_pool.py`、`app/preview/watermark.py`、`app/api/routes_preview.py` | 进程池 `pypdfium2` 渲染、L1/L2 内存 LRU、明+盲双水印、30s `X-Preview-Token` 与限流 |
| **P1 去噪** | `app/ingestion/normalizer.py`、`app/ingestion/parsers/pdfplumber_parser.py`、`docling_parser.py` | `/PageLabels` 印刷页码抽取、`diagram_pages` 标记、表格+安全双免疫跨页去噪 |
| **P1 飞轮** | `app/api/routes_eval.py`、`eval/dedup.py`、`eval/paired_non_inferiority.py` | 反馈转 `regression`、`holdout` 去重录入、10,000 次 Paired Bootstrap 非劣效检验 |
| **P1 前端** | `frontend/`、`deploy/nginx.conf`、`app/main.py` | Vue 3 + TS + `pnpm` 工程、原图缩放水印抽屉 MVP、严格 CSP + `X-Real-IP`、Playwright E2E |
| **安全测试** | `tests/test_v2_preview_security.py`、`tests/test_v2_normalizer_and_eval.py` | **28 条表驱动权限矩阵（7 角色 × 4 密级）+ ≥ 12 条专项行为渗透（合计 ≥ 40 条）**、去噪/警示免疫与 `eval_cases` 零明文泄漏单测 |


---

## 9. V2.0.0 实机联调与交付对齐补充（`rev 2.2.1`）

- **统一前端收口**：原图预览面板、300 DPI 真像素全屏高清弹窗、手册库「📖 阅览原图」入口及按角色控制的「评测飞轮」面板均已直接集成至 `app/web/` 统一单端口主页，移除独立 `/v2/` 静态挂载以降低双套前端维护成本。
- **示意图精准裁剪（`mode=diagram`）**：[app/preview/renderer.py](../app/preview/renderer.py) 新增 `detect_diagram_bboxes()`（基于 `pdfplumber` 位图/矢量图元聚类 + 12pt 留白），并在 `preview_renderer/main.py` 与 `app/api/routes_preview.py` 透传 `X-Diagram-Count` / `X-Render-Mode` 响应头；WebP 默认编码质量提升至 `94`（[app/preview/watermark.py](../app/preview/watermark.py)），前端采用真实像素宽度重绘替代 `CSS transform: scale()` 彻底消除放大模糊。
- **实机安全修复**：
  1. `OutboundGuard.from_settings()` 默认并入单段内部容器名 `preview-renderer`，兼容 V1 升级的 `.env`；
  2. `bootstrap_schema_and_partitions()` 补全 `GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO app_rw`；
  3. `record_preview_success()` 调整为「先写防篡改审计日志取 `audit_id`，再一次性 `INSERT` 进 `preview_watermarks`」，全程零 `UPDATE`，严格维持 `preview_watermarks` 的 Append-Only 权限模型。
