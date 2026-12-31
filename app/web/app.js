/* ============================================================================
 * ElecManual RAG — Polished Industrial Console Client (Zero-Build, XSS-Safe)
 * Security invariants:
 *   1. ZERO auth tokens in localStorage (HttpOnly SameSite=Strict Cookie + X-CSRF-Token).
 *   2. Every user/PDF/LLM string is HTML-escaped BEFORE whitelist Markdown formatting
 *      (including Markdown tables!) and delegated to DOMPurify if loaded.
 * ============================================================================ */

const state = {
  user: null,
  currentSessionId: null,
  brandGroups: [],        // [{ brand, models: [...] }]
  selectedBrands: new Set(),
  selectedModels: new Set(),
  verifyMode: "standard",
  citationsByMessage: {},
  usersMap: {},
  departments: [],
  createManagedDepts: new Set(),
  editManagedDepts: new Set(),
  uploadAllowedDepts: new Set(),
  editModalMode: "super_full",
  feedbackTarget: null,
  lastFeedbackBtn: null,
  selectedFeedbackTags: new Set(),
};

const ALL_ROLE_OPTIONS = [
  { value: "field_engineer", label: "field_engineer（现场运维 · L1/L2）" },
  { value: "rd_engineer", label: "rd_engineer（研发工程师 · L1/L2/本部门L3）" },
  { value: "doc_admin", label: "doc_admin（文档管理员 · 上传/词典）" },
  { value: "guest_viewer", label: "guest_viewer（访客 · 仅L1公开）" },
  { value: "sys_admin", label: "sys_admin（系统管理员 · 三员）" },
  { value: "sec_admin", label: "sec_admin（安全保密员 · 三员）" },
  { value: "auditor", label: "auditor（安全审计员 · 三员）" },
  { value: "super_admin", label: "super_admin（超级管理员 · 全权）" },
];
const SYS_ADMIN_ROLE_OPTIONS = ALL_ROLE_OPTIONS.filter((r) =>
  ["field_engineer", "guest_viewer"].includes(r.value)
);

function populateRoleSelect(selectEl, options, selectedValue = null) {
  if (!selectEl) return;
  selectEl.innerHTML = options
    .map((o) => `<option value="${escapeHtml(o.value)}">${escapeHtml(o.label)}</option>`)
    .join("");
  if (selectedValue) selectEl.value = selectedValue;
}

function deptDisplayName(code) {
  const found = state.departments.find((d) => d.dept_code === code);
  return found && found.dept_name !== found.dept_code ? `${found.dept_name} (${code})` : code;
}

function renderDeptSelect(selectEl, preferredCode = null) {
  if (!selectEl) return;
  const prev = preferredCode || selectEl.value;
  if (!state.departments.length) {
    selectEl.innerHTML = `<option value="general">通用综合部 (general)</option>`;
    return;
  }
  selectEl.innerHTML = state.departments
    .map(
      (d) =>
        `<option value="${escapeHtml(d.dept_code)}">${escapeHtml(d.dept_name)} (${escapeHtml(d.dept_code)})</option>`
    )
    .join("");
  if (prev && state.departments.some((d) => d.dept_code === prev)) {
    selectEl.value = prev;
  }
}

function renderDeptMultiPicker(containerEl, selectedSet, deptList, onChange) {
  if (!containerEl) return;
  if (!deptList.length) {
    containerEl.innerHTML = `<span style="font-size:12px;color:var(--muted);">暂无可选部门，请先在上方创建部门</span>`;
    return;
  }
  // Remove stale codes no longer in available list
  const validCodes = new Set(deptList.map((d) => d.dept_code));
  for (const c of Array.from(selectedSet)) {
    if (!validCodes.has(c)) selectedSet.delete(c);
  }
  containerEl.innerHTML = "";
  for (const d of deptList) {
    const isSel = selectedSet.has(d.dept_code);
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "dept-opt" + (isSel ? " selected" : "");
    btn.title = d.description || d.dept_code;
    btn.innerHTML = `<span>${isSel ? "✓ " : ""}${escapeHtml(d.dept_name)}</span><small>${escapeHtml(d.dept_code)}</small>`;
    btn.onclick = () => {
      if (selectedSet.has(d.dept_code)) {
        selectedSet.delete(d.dept_code);
      } else {
        selectedSet.add(d.dept_code);
      }
      renderDeptMultiPicker(containerEl, selectedSet, deptList, onChange);
      if (onChange) onChange();
    };
    containerEl.appendChild(btn);
  }
}

function syncUploadAllowedDeptsHidden() {
  const hidden = document.getElementById("upload-allowed-depts-hidden");
  if (hidden) hidden.value = Array.from(state.uploadAllowedDepts).join(",");
}

function renderDeptChipsRegistry() {
  const wrap = document.getElementById("dept-chips-wrap");
  if (!wrap) return;
  const isSuper = state.user?.role === "super_admin";
  if (!state.departments.length) {
    wrap.innerHTML = `<span style="font-size:12px;color:var(--muted);">暂无已登记部门</span>`;
    return;
  }
  wrap.innerHTML = state.departments
    .map((d) => {
      const inUse = Number(d.user_count || 0) > 0 || Number(d.family_count || 0) > 0;
      const delBtn =
        isSuper && !inUse
          ? `<button type="button" class="dept-tag-del" data-dept-del="${escapeHtml(d.dept_code)}" title="删除未使用部门">✕</button>`
          : "";
      return `<span class="dept-tag-chip" title="${escapeHtml(d.description || "")}">
        <b>${escapeHtml(d.dept_name)}</b>
        <code>${escapeHtml(d.dept_code)}</code>
        <span style="font-size:11px;color:var(--muted);">${d.user_count || 0}人/${d.family_count || 0}族</span>
        ${delBtn}
      </span>`;
    })
    .join("");
}

function refreshAllDepartmentPickers() {
  renderDeptChipsRegistry();
  renderDeptSelect(document.getElementById("create-user-department"), document.getElementById("create-user-department")?.value || "field_service");
  renderDeptSelect(document.getElementById("edit-user-department"), document.getElementById("edit-user-department")?.value);
  renderDeptMultiPicker(document.getElementById("create-user-managed-picker"), state.createManagedDepts, state.departments);
  renderDeptMultiPicker(document.getElementById("edit-user-managed-picker"), state.editManagedDepts, state.departments);

  // For document upload: super_admin sees all departments; doc_admin sees their managed_departments (fallback all)
  const isDocOnly = state.user?.role === "doc_admin";
  const myManaged = new Set(state.user?.managed_departments || []);
  const uploadChoices =
    isDocOnly && myManaged.size
      ? state.departments.filter((d) => myManaged.has(d.dept_code))
      : state.departments;
  renderDeptMultiPicker(
    document.getElementById("upload-allowed-depts-picker"),
    state.uploadAllowedDepts,
    uploadChoices,
    syncUploadAllowedDeptsHidden
  );
  syncUploadAllowedDeptsHidden();
}

async function loadDepartments() {
  const resp = await apiFetch("/departments");
  if (!resp.ok) return;
  const data = await resp.json();
  state.departments = data.items || [];
  refreshAllDepartmentPickers();
}

const FEEDBACK_TAGS_POSITIVE = [
  { tag: "accurate_params", label: "参数准确" },
  { tag: "accurate_page", label: "页码精准" },
  { tag: "clear_safety", label: "安全警示到位" },
  { tag: "helpful_steps", label: "排查步骤清晰" },
];
const FEEDBACK_TAGS_NEGATIVE = [
  { tag: "hallucination", label: "参数幻觉" },
  { tag: "model_mixup", label: "跨型号串台" },
  { tag: "missing_safety", label: "漏安全警示" },
  { tag: "false_refusal", label: "误拒答" },
  { tag: "missed_recall", label: "未召回原文" },
];
const FEEDBACK_TAG_LABELS = Object.fromEntries(
  [...FEEDBACK_TAGS_POSITIVE, ...FEEDBACK_TAGS_NEGATIVE].map((x) => [x.tag, x.label])
);

function canViewFeedbackBoard(role) {
  return ["super_admin", "doc_admin", "sec_admin", "auditor"].includes(role);
}

const QUICK_PROMPTS = [
  { tag: "⚡ 精确故障码排查", q: "CP320 变频器报 Err14 模块过热故障的原因和解决对策是什么？" },
  { tag: "🔌 Profibus 终端电阻", q: "MD-SI-DP1 扩展卡的终端电阻怎么设置？" },
  { tag: "⛔ 安全警示与风扇维护", q: "CP320 变频器更换冷却风扇和断电保养前有哪些安全注意事项？" },
  { tag: "🚫 未收录防误召回测试", q: "XZ-9999 特高压变频器的液晶背光驱动电压是多少伏？" },
];

function getCookie(name) {
  const m = document.cookie.match(new RegExp("(^| )" + name + "=([^;]+)"));
  return m ? decodeURIComponent(m[2]) : "";
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function showToast(msg, kind = "ok") {
  const wrap = document.getElementById("toast-container");
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = msg;
  wrap.appendChild(el);
  setTimeout(() => el.remove(), 3400);
}

function sensitivityBadge(level) {
  const cls =
    level === "L4_RESTRICTED" ? "badge-l4" :
    level === "L3_CONFIDENTIAL" ? "badge-l3" :
    level === "L2_INTERNAL" ? "badge-l2" : "badge-l1";
  return `<span class="badge ${cls}">${escapeHtml(level || "L1_PUBLIC")}</span>`;
}

/* Safe whitelist Markdown renderer supporting electrical tables, lists, headings, bold, code, and [n] citations */
function renderInlineSafe(escapedText, msgKey) {
  let s = escapedText;
  s = s.replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>");
  s = s.replace(/`([^`]+)`/g, "<code>$1</code>");
  const validList = state.citationsByMessage[msgKey] || [];
  const validIndices = new Set(validList.map((c) => Number(c.index)));
  s = s.replace(/\[(\d+)\]/g, (_, n) => {
    const idx = Number(n);
    if (validIndices.has(idx)) {
      return `<span class="cite-pill" data-msg="${escapeHtml(msgKey)}" data-cite="${idx}" title="点击查看第 ${idx} 条原文切片">[${idx}]</span>`;
    }
    return `<span class="badge badge-warn" style="margin:0 2px;font-size:11px;" title="模型输出了超出本次引用范围的编号（非有效来源）">[${idx} 无效引用]</span>`;
  });
  return s;
}

function renderSafeMarkdown(rawText, msgKey) {
  const lines = escapeHtml(rawText || "").split(/\r?\n/);
  const out = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    // Markdown table block
    if (trimmed.startsWith("|") && i + 1 < lines.length && /^\|[\s:\-|]+\|$/.test(lines[i + 1].trim())) {
      const parseRow = (r) => r.trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
      const headers = parseRow(trimmed);
      i += 2;
      const bodyRows = [];
      while (i < lines.length && lines[i].trim().startsWith("|")) {
        bodyRows.push(parseRow(lines[i]));
        i++;
      }
      const th = headers.map((h) => `<th>${renderInlineSafe(h, msgKey)}</th>`).join("");
      const tb = bodyRows
        .map((r) => `<tr>${r.map((c) => `<td>${renderInlineSafe(c, msgKey)}</td>`).join("")}</tr>`)
        .join("");
      out.push(`<table><thead><tr>${th}</tr></thead><tbody>${tb}</tbody></table>`);
      continue;
    }

    // Headings
    const hm = trimmed.match(/^(#{1,4})\s+(.+)$/);
    if (hm) {
      out.push(`<h4>${renderInlineSafe(hm[2], msgKey)}</h4>`);
      i++;
      continue;
    }

    // Unordered list
    if (/^[-*•]\s+/.test(trimmed)) {
      const items = [];
      while (i < lines.length && /^[-*•]\s+/.test(lines[i].trim())) {
        items.push(`<li>${renderInlineSafe(lines[i].trim().replace(/^[-*•]\s+/, ""), msgKey)}</li>`);
        i++;
      }
      out.push(`<ul>${items.join("")}</ul>`);
      continue;
    }

    // Ordered list
    if (/^\d+\.\s+/.test(trimmed)) {
      const items = [];
      while (i < lines.length && /^\d+\.\s+/.test(lines[i].trim())) {
        items.push(`<li>${renderInlineSafe(lines[i].trim().replace(/^\d+\.\s+/, ""), msgKey)}</li>`);
        i++;
      }
      out.push(`<ol>${items.join("")}</ol>`);
      continue;
    }

    if (!trimmed) {
      out.push(`<div style="height:6px;"></div>`);
    } else {
      out.push(`<div>${renderInlineSafe(line, msgKey)}</div>`);
    }
    i++;
  }

  const html = out.join("");
  if (window.DOMPurify && typeof window.DOMPurify.sanitize === "function") {
    return window.DOMPurify.sanitize(html, {
      ALLOWED_TAGS: ["div", "h4", "strong", "code", "span", "ul", "ol", "li", "table", "thead", "tbody", "tr", "th", "td", "br"],
      ALLOWED_ATTR: ["class", "style", "data-msg", "data-cite"],
    });
  }
  return html;
}

async function apiFetch(path, options = {}) {
  const headers = Object.assign({}, options.headers || {});
  const method = (options.method || "GET").toUpperCase();
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
    const csrf = getCookie("csrf_token");
    if (csrf) headers["X-CSRF-Token"] = csrf;
  }
  const resp = await fetch(`/api/v1${path}`, Object.assign({ credentials: "same-origin" }, options, { headers }));
  if (resp.status === 401 && path !== "/auth/login") {
    showLogin();
    throw new Error("登录状态已失效，请重新登录。");
  }
  return resp;
}

function showLogin() {
  document.getElementById("login-overlay").classList.remove("hidden");
  document.getElementById("app-shell").classList.add("hidden");
}

function applyRoleVisibility(user) {
  document.getElementById("user-avatar").textContent = (user.username || "U")[0].toUpperCase();
  document.getElementById("user-name-text").textContent = `${user.username} (${user.department})`;
  document.getElementById("user-role-badge").textContent = user.role;

  const isSuper = user.role === "super_admin";
  const isAuditor = user.role === "auditor";
  const isDocAdmin = user.role === "doc_admin" || isSuper;
  const isSysOrSec = user.role === "sys_admin" || user.role === "sec_admin";

  document.getElementById("tab-btn-chat").classList.toggle("hidden", isAuditor);
  document.getElementById("tab-btn-docs").classList.toggle("hidden", isAuditor);
  document.getElementById("tab-btn-models").classList.toggle("hidden", isAuditor);
  const usersTabBtn = document.getElementById("tab-btn-users");
  usersTabBtn.classList.toggle("hidden", !(isSuper || isSysOrSec || isAuditor));
  usersTabBtn.textContent = isSuper ? "账号管理" : "三员治理";
  const fwTabBtn = document.getElementById("tab-btn-flywheel");
  if (fwTabBtn) {
    fwTabBtn.classList.toggle("hidden", !(isSuper || user.role === "doc_admin" || user.role === "sec_admin" || isAuditor));
  }
  document.getElementById("tab-btn-audit").classList.toggle("hidden", !isAuditor);

  document.getElementById("upload-card").classList.toggle("hidden", !isDocAdmin);
  document.getElementById("model-dict-form-card").classList.toggle("hidden", !isDocAdmin);
  document.getElementById("dept-mgmt-card").classList.toggle("hidden", !(isSuper || user.role === "sys_admin"));
  document.getElementById("create-user-card").classList.toggle("hidden", !(isSuper || user.role === "sys_admin"));
  document.getElementById("approvals-card").classList.toggle("hidden", !(isSuper || isSysOrSec || isAuditor));
  document.getElementById("grant-create-section").classList.toggle("hidden", user.role !== "sec_admin");
  document.getElementById("feedback-card").classList.toggle("hidden", !canViewFeedbackBoard(user.role));
  const evalRunControls = document.getElementById("eval-run-controls");
  if (evalRunControls) evalRunControls.classList.toggle("hidden", !isDocAdmin);

  populateRoleSelect(
    document.getElementById("create-user-role"),
    isSuper ? ALL_ROLE_OPTIONS : SYS_ADMIN_ROLE_OPTIONS,
    "field_engineer"
  );
  populateRoleSelect(document.getElementById("edit-user-role"), ALL_ROLE_OPTIONS);
  document.getElementById("create-user-title").textContent = isSuper
    ? "👤 新建企业账号（root 超级管理员 · 支持全角色增删改查）"
    : "👤 新建基础业务账号（仅 sys_admin · 高密级角色须由 sec_admin 分配）";
  document.getElementById("create-user-pw-label").textContent = isSuper
    ? "登录密码（≥4位）"
    : "初始一次性密码（≥8位）";
  document.getElementById("create-user-password").minLength = isSuper ? 4 : 8;
  document.getElementById("create-user-managed-wrap").classList.toggle("hidden", !isSuper);
  document.getElementById("create-user-must-change-wrap").classList.toggle("hidden", !isSuper);
  document.getElementById("create-user-submit-btn").textContent = isSuper
    ? "创建账号"
    : "创建账号（首登强改密）";

  switchTab(isAuditor ? "audit" : "chat");
}

function switchTab(tabName) {
  document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tabName}`));
  if (tabName === "docs") { loadDepartments(); loadDocuments(); }
  if (tabName === "models") loadModelsTable();
  if (tabName === "traces") {
    loadTraces();
    if (canViewFeedbackBoard(state.user?.role)) loadFeedback();
  }
  if (tabName === "flywheel") { loadEvalRuns(); loadEvalFlywheel(); }
  if (tabName === "users") { loadDepartments(); loadUsers(); loadApprovals(); }
  if (tabName === "audit") loadAuditLogs();
}

function switchInspectorTab(name) {
  document.querySelectorAll(".insp-tab").forEach((b) => b.classList.toggle("active", b.dataset.insp === name));
  document.getElementById("inspector-citations").classList.toggle("hidden", name !== "citations");
  const diagEl = document.getElementById("inspector-diagram");
  if (diagEl) diagEl.classList.toggle("hidden", name !== "diagram");
  document.getElementById("inspector-trace").classList.toggle("hidden", name !== "trace");
}

function renderWelcomeScreen() {
  const listEl = document.getElementById("message-list");
  const cards = QUICK_PROMPTS.map(
    (p) => `<div class="prompt-card" data-quick-q="${escapeHtml(p.q)}">
      <div class="prompt-card-tag">${escapeHtml(p.tag)}</div>
      <div class="prompt-card-q">${escapeHtml(p.q)}</div>
    </div>`
  ).join("");
  listEl.innerHTML = `<div class="welcome-hero">
    <div class="welcome-icon">⚡</div>
    <h2>电气设备说明书智能排查助手</h2>
    <p>基于您的角色与部门权限实时检索手册，自动置顶高压/断电安全警示，并对电气数值与引用页码执行确定性核验。</p>
    <div class="prompt-grid">${cards}</div>
  </div>`;
}

async function initSession() {
  try {
    const resp = await apiFetch("/auth/me");
    if (!resp.ok) return showLogin();
    const user = await resp.json();
    state.user = user;
    document.getElementById("login-overlay").classList.add("hidden");
    if (user.must_change_password) {
      document.getElementById("pw-change-overlay").classList.remove("hidden");
      return;
    }
    document.getElementById("pw-change-overlay").classList.add("hidden");
    document.getElementById("app-shell").classList.remove("hidden");
    applyRoleVisibility(user);
    renderWelcomeScreen();
    await loadDepartments();
    if (user.role !== "auditor") {
      await Promise.all([loadModelPills(), loadSessions()]);
    }
  } catch {
    showLogin();
  }
}

function renderSeriesPills(filterText = "") {
  const wrap = document.getElementById("model-pills");
  wrap.innerHTML = "";
  const kw = filterText.trim().toLowerCase();
  const visible = state.brandGroups.filter(
    (g) => !kw || g.brand.toLowerCase().includes(kw) || g.models.some((m) => m.toLowerCase().includes(kw))
  );
  if (!visible.length) {
    wrap.innerHTML = `<div style="font-size:11.5px;color:var(--muted);">无匹配品牌</div>`;
    return;
  }
  for (const g of visible) {
    const btn = document.createElement("button");
    btn.type = "button";
    const isSel = state.selectedBrands.has(g.brand);
    btn.className = "model-pill" + (isSel ? " selected" : "");
    btn.title = `包含型号：${g.models.join(", ")}`;
    btn.innerHTML = `<span>${escapeHtml(g.brand)}</span><small>${g.models.length}款</small>`;
    btn.onclick = () => {
      if (state.selectedBrands.has(g.brand)) {
        state.selectedBrands.delete(g.brand);
      } else {
        state.selectedBrands.add(g.brand);
      }
      renderSeriesPills(document.getElementById("series-search-input").value || "");
      updateActiveModelHint();
    };
    wrap.appendChild(btn);
  }
}

async function loadModelPills() {
  const resp = await apiFetch("/models-dict");
  if (!resp.ok) return;
  const data = await resp.json();
  // Group strictly by top-level Brand so the sidebar stays ultra-clean (e.g., 汇川 / ABB / 施耐德 / 西门子)
  const groupMap = new Map();
  for (const item of data.items || []) {
    const brand = (item.brand || "通用").trim();
    if (!groupMap.has(brand)) {
      groupMap.set(brand, { brand, models: [] });
    }
    const grp = groupMap.get(brand);
    if (!grp.models.includes(item.canonical_model)) {
      grp.models.push(item.canonical_model);
    }
  }
  state.brandGroups = Array.from(groupMap.values());
  renderSeriesPills(document.getElementById("series-search-input")?.value || "");
  updateActiveModelHint();
}

function updateActiveModelHint() {
  const el = document.getElementById("active-models-hint");
  if (state.selectedBrands.size) {
    el.textContent = `已限定品牌：${Array.from(state.selectedBrands).join(", ")}`;
  } else if (state.selectedModels.size) {
    el.textContent = `已限定型号：${Array.from(state.selectedModels).join(", ")}`;
  } else {
    el.textContent = "范围：自动识别品牌与型号";
  }
}

async function loadSessions() {
  const resp = await apiFetch("/sessions");
  if (!resp.ok) return;
  const data = await resp.json();
  const listEl = document.getElementById("session-list");
  listEl.innerHTML = "";
  if (!(data.items || []).length) {
    listEl.innerHTML = `<div style="font-size:12px;color:var(--muted);padding:6px;">暂无历史排查会话</div>`;
    return;
  }
  for (const s of data.items) {
    const row = document.createElement("div");
    row.className = "session-item" + (s.session_id === state.currentSessionId ? " active" : "");
    row.innerHTML = `<span class="session-title">${escapeHtml(s.title || "电气咨询")}</span>
      <button class="session-del" title="删除会话">✕</button>`;
    row.querySelector(".session-title").onclick = () => selectSession(s.session_id);
    row.querySelector(".session-del").onclick = async (ev) => {
      ev.stopPropagation();
      await apiFetch(`/sessions/${s.session_id}`, { method: "DELETE" });
      if (state.currentSessionId === s.session_id) {
        state.currentSessionId = null;
        renderWelcomeScreen();
      }
      loadSessions();
    };
    listEl.appendChild(row);
  }
}

async function selectSession(sessionId) {
  state.currentSessionId = sessionId;
  await loadSessions();
  const resp = await apiFetch(`/sessions/${sessionId}/messages`);
  if (!resp.ok) return;
  const data = await resp.json();
  const listEl = document.getElementById("message-list");
  listEl.innerHTML = "";
  if (!(data.items || []).length) return renderWelcomeScreen();
  for (const m of data.items) appendHistoryMessage(m);
}

function renderSafetyBanners(payload) {
  const expanded = payload.expanded || [];
  const collapsed = payload.collapsed || [];
  let html = "";
  for (const w of expanded) {
    const isDanger = w.severity === "DANGER";
    const cls = isDanger ? "danger" : "warning";
    const title = isDanger ? "⛔ DANGER · 危险警示（强制展开不可折叠）" : `⚠️ ${escapeHtml(w.severity)} · 安全警示`;
    const pageSuffix = w.page_num != null && w.page_num !== "" ? ` P.${escapeHtml(w.page_num)}` : "";
    html += `<div class="safety-banner ${cls}">
      <div class="safety-banner-head">
        <span>${title}</span>
        <span>${escapeHtml(w.file_name || "")}${pageSuffix}</span>
      </div>
      <div>${escapeHtml(w.text)}</div>
    </div>`;
  }
  if (collapsed.length) {
    html += `<details class="safety-banner warning"><summary>展开其余 ${collapsed.length} 条一般注意事项（防警告疲劳折叠）</summary>`;
    for (const w of collapsed) {
      const cPage = w.page_num != null && w.page_num !== "" ? ` <span style="opacity:.75;">(P.${escapeHtml(w.page_num)})</span>` : "";
      html += `<div style="margin-top:6px;">• ${escapeHtml(w.text)}${cPage}</div>`;
    }
    html += `</details>`;
  }
  return html;
}

function appendHistoryMessage(m) {
  const listEl = document.getElementById("message-list");
  const key = m.message_id || `h_${Date.now()}`;
  state.citationsByMessage[key] = m.citations || [];
  const wrap = document.createElement("div");
  wrap.className = `msg ${m.role}`;
  if (m.role === "user") {
    wrap.innerHTML = `<div class="msg-bubble">${escapeHtml(m.content || "")}</div>`;
  } else {
    const warns = (m.safety_warnings || []).length
      ? renderSafetyBanners({ expanded: m.safety_warnings, collapsed: [] })
      : "";
    const canFb = m.trace_id && m.message_id && m.trace_created_at && !m.revoked;
    const fbBtns = canFb
      ? `<button class="btn-ghost fb-open" data-rating="1" data-msg-id="${escapeHtml(m.message_id)}" data-trace="${escapeHtml(m.trace_id)}" data-trace-ts="${escapeHtml(m.trace_created_at)}">👍 准确</button>
         <button class="btn-ghost fb-open" data-rating="-1" data-msg-id="${escapeHtml(m.message_id)}" data-trace="${escapeHtml(m.trace_id)}" data-trace-ts="${escapeHtml(m.trace_created_at)}">👎 纠错</button>`
      : "";
    const traceBtn = m.trace_id
      ? `<button class="btn-ghost" data-trace-id="${escapeHtml(m.trace_id)}">🔍 透视 Trace</button>`
      : "";
    wrap.innerHTML = `<div class="msg-card">
      ${warns}
      <div class="md-body">${renderSafeMarkdown(m.content || "", key)}</div>
      <div class="msg-footer">
        <span>${m.revoked ? "⚠️ 已按权限策略遮蔽" : `引用数: ${(m.citations || []).length}`}</span>
        <div class="msg-actions">${fbBtns}${traceBtn}</div>
      </div>
    </div>`;
  }
  listEl.appendChild(wrap);
  listEl.scrollTop = listEl.scrollHeight;
}

function showCitationsInDrawer(citations, highlightIndex = null) {
  switchInspectorTab("citations");
  const body = document.getElementById("inspector-citations");
  if (!citations || !citations.length) {
    body.innerHTML = `<div style="color:var(--muted);font-size:12.5px;text-align:center;margin-top:40px;">当前回复未关联原文切片。</div>`;
    return;
  }
  body.innerHTML = citations
    .map((c) => {
      const pct = Math.min(100, Math.max(8, Math.round((Number(c.rerank_score) || 0) * 100)));
      const hl = highlightIndex && Number(highlightIndex) === Number(c.index) ? " highlight" : "";
      return `<div class="cite-card${hl}" id="cite-card-${c.index}">
        <div class="cite-card-top">
          <span class="cite-title">[${escapeHtml(c.index)}] 《${escapeHtml(c.file_name)}》</span>
          <span style="display:inline-flex;align-items:center;gap:6px;">
            <button type="button" class="btn-ghost v1-tbtn" data-open-diag-doc="${escapeHtml(c.doc_id || "")}" data-open-diag-name="${escapeHtml(c.file_name || "")}" data-open-diag-page="${escapeHtml(c.page_start || 1)}">查看原图</button>
            <span class="badge badge-l2">${escapeHtml(c.page_label)}</span>
          </span>
        </div>
        <div class="score-bar-track"><div class="score-bar-fill" style="width:${pct}%"></div></div>
        <div class="cite-meta">
          <span>精排分: <b>${escapeHtml(c.rerank_score)}</b></span>
          <span>章节: ${escapeHtml(c.section_path || "正文")}</span>
          <span>型号: ${escapeHtml((c.applicable_models || []).join(", ") || "通用")}</span>
        </div>
        <div class="cite-snippet">${escapeHtml(c.snippet || "")}</div>
      </div>`;
    })
    .join("");
  if (highlightIndex) {
    const target = document.getElementById(`cite-card-${highlightIndex}`);
    if (target) target.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }
  if (typeof window.openV1DiagramPreview === "function" && citations[0] && citations[0].doc_id) {
    window.openV1DiagramPreview(citations[0].doc_id, citations[0].file_name, citations[0].page_start || 1, false);
  }
}

async function inspectTrace(traceId) {
  switchInspectorTab("trace");
  const body = document.getElementById("inspector-trace");
  body.innerHTML = `<div style="color:var(--muted);padding:16px;">正在从 PostgreSQL 加载 Trace 明细...</div>`;
  const resp = await apiFetch(`/traces/${encodeURIComponent(traceId)}`);
  if (!resp.ok) {
    body.innerHTML = `<div class="error-box">无法读取该 Trace（可能无权限）。</div>`;
    return;
  }
  const t = await resp.json();
  const hitsHtml = (t.rerank_meta || [])
    .map((h, i) => {
      const pct = Math.min(100, Math.round((Number(h.rerank_score) || 0) * 100));
      return `<div class="cite-card" style="padding:9px;margin-bottom:8px;">
        <div class="cite-card-top">
          <span style="font-size:12px;font-weight:600;">#${i + 1} P.${escapeHtml(h.page_start)} · ${escapeHtml((h.models || []).join(",") || "通用")}</span>
          <code>${escapeHtml(h.rerank_score)}</code>
        </div>
        <div class="score-bar-track"><div class="score-bar-fill" style="width:${pct}%"></div></div>
      </div>`;
    })
    .join("");

  body.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
      <code>${escapeHtml(t.trace_id.slice(0, 14))}...</code>
      ${sensitivityBadge(t.max_sensitivity)}
    </div>
    <div class="trace-kpi-grid">
      <div class="kpi-mini"><span>首字延迟 TTFT</span><b>${escapeHtml(t.ttft_ms ?? "-")} ms</b></div>
      <div class="kpi-mini"><span>端到端总耗时</span><b>${escapeHtml(t.total_ms)} ms</b></div>
      <div class="kpi-mini"><span>查询路径</span><b>${escapeHtml(t.query_path)}</b></div>
      <div class="kpi-mini"><span>Token (入/出)</span><b>${escapeHtml(t.prompt_tokens)}/${escapeHtml(t.completion_tokens)}</b></div>
    </div>
    <div class="cite-card" style="font-size:12px;">
      <div><b>路由轨道：</b><code>${escapeHtml(t.route_track || "A")}</code>${t.router_confidence != null ? ` (置信度 ${escapeHtml(Number(t.router_confidence).toFixed(2))})` : ""}${t.fallback_reason ? ` · <b>回退/拦截：</b><code>${escapeHtml(t.fallback_reason)}</code>` : ""}</div>
      ${t.cloud_consent || t.gateway_decision || t.react_steps ? `<div><b>云端授权：</b>${t.cloud_consent ? "是" : "否"}${t.gateway_decision ? ` · <b>网关决策：</b><code>${escapeHtml(t.gateway_decision)}</code>` : ""}${t.react_steps ? ` · <b>ReAct：</b>${escapeHtml(t.react_steps)} 轮 / ${escapeHtml(t.react_tool_calls || 0)} 次工具` : ""}</div>` : ""}
      <div><b>识别型号：</b>${escapeHtml((t.detected_models || []).join(", ") || "无")}</div>
      <div><b>CRAG 重试：</b>${t.crag_retried ? "是" : "否"} · <b>降级纯检索：</b>${t.degraded_retrieval_only ? "是" : "否"} · <b>排队：</b>${escapeHtml(t.queued_ms || 0)} ms</div>
      ${t.rewritten_query ? `<div style="margin-top:4px;"><b>改写问句：</b>${escapeHtml(t.rewritten_query)}</div>` : ""}
    </div>
    <div class="side-title" style="margin:10px 0 6px;">Rerank 精排 Top 命中分布</div>
    ${hitsHtml || `<div style="font-size:12px;color:var(--muted);">无命中记录</div>`}
  `;
}

function renderImageAnalysisNotice(ia) {
  if (!ia) return "";
  if (ia.status === "ocr_vlm_hybrid" || ia.status === "ocr_ok" || ia.status === "vlm_ok") {
    const modeLabel =
      ia.status === "ocr_vlm_hybrid"
        ? "OCR + VLM 混合识图"
        : ia.status === "ocr_ok"
          ? "OCR 识图"
          : "VLM 视觉识图";
    const ocrConfNum = Number(ia.ocr_confidence || 0);
    const confBadge =
      ocrConfNum > 0
        ? ` · OCR 置信度 <b>${Math.round(ocrConfNum * 100)}%</b>`
        : "";
    const vlmText = String(ia.vlm_caption || "").trim();
    const ocrText = String(ia.ocr_text_full || "").trim();
    const fallbackHint = String(ia.extracted_hint || "").trim();

    const sections = [];
    if (vlmText) {
      sections.push(
        `<div style="margin-top:8px;padding:8px 10px;border-radius:6px;background:rgba(255,255,255,0.04);border:1px solid rgba(255,255,255,0.08);">` +
          `<div style="font-size:11.5px;color:#34d399;font-weight:600;margin-bottom:3px;">视觉图注（仅用于检索定位）</div>` +
          `<div style="font-size:12.5px;line-height:1.55;white-space:pre-wrap;">${escapeHtml(vlmText)}</div>` +
          `</div>`
      );
    }
    if (ocrText) {
      sections.push(
        `<div style="margin-top:6px;padding:8px 10px;border-radius:6px;background:rgba(0,0,0,0.22);border:1px solid rgba(255,255,255,0.08);">` +
          `<div style="font-size:11.5px;color:var(--muted);font-weight:600;margin-bottom:3px;">OCR 原始提取文字（${ocrText.length} 字 · 仅供参考）</div>` +
          `<div style="font-size:12px;line-height:1.55;white-space:pre-wrap;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;color:var(--text-secondary);max-height:160px;overflow:auto;">${escapeHtml(ocrText)}</div>` +
          `</div>`
      );
    }
    if (!sections.length && fallbackHint) {
      sections.push(
        `<div style="margin-top:8px;padding:8px 10px;border-radius:6px;background:rgba(255,255,255,0.04);font-size:12.5px;line-height:1.55;white-space:pre-wrap;">${escapeHtml(fallbackHint)}</div>`
      );
    }

    const totalInfo = ocrText ? ` · 提取 ${ocrText.length} 字` : "";
    return `<details class="verify-banner ok" data-keep-img-notice="1" style="display:block;padding:8px 12px;cursor:pointer;">
      <summary style="list-style:none;display:flex;justify-content:space-between;align-items:center;gap:8px;font-size:12.5px;">
        <span>📷 <b>${modeLabel}完成</b>${confBadge}${totalInfo} <span style="opacity:0.7;font-size:11.5px;">(${escapeHtml(ia.engine || "local")})</span></span>
        <span style="font-size:11.5px;opacity:0.85;white-space:nowrap;">展开原始明细 ▾</span>
      </summary>
      ${sections.join("")}
    </details>`;
  }
  if (ia.message) {
    return `<div class="verify-banner warn" data-keep-img-notice="1">📷 ${escapeHtml(ia.message)}</div>`;
  }
  return "";
}

async function sendChat(queryText, allowCloud = false) {
  const listEl = document.getElementById("message-list");
  if (listEl.querySelector(".welcome-hero")) listEl.innerHTML = "";

  const pendingImg = state.pendingChatImageBase64 || null;
  if (typeof window.clearPendingChatImage === "function") window.clearPendingChatImage();
  const effectiveAllowCloud = Boolean(allowCloud && !pendingImg);

  const uMsg = document.createElement("div");
  uMsg.className = "msg user";
  const bubble = document.createElement("div");
  bubble.className = "msg-bubble";
  if (pendingImg) {
    const imgWrap = document.createElement("div");
    imgWrap.style.marginBottom = "8px";
    const imgEl = document.createElement("img");
    imgEl.src = pendingImg;
    imgEl.alt = "上传的现场图片";
    imgEl.title = "点击放大查看";
    imgEl.style.cssText =
      "display:block;max-width:260px;max-height:200px;border-radius:8px;border:1px solid rgba(255,255,255,0.22);cursor:zoom-in;object-fit:contain;background:#fff;";
    imgEl.addEventListener("click", () => {
      const ov = document.createElement("div");
      ov.style.cssText =
        "position:fixed;inset:0;z-index:200;background:rgba(5,8,15,0.86);display:flex;align-items:center;justify-content:center;padding:24px;cursor:zoom-out;";
      const big = document.createElement("img");
      big.src = pendingImg;
      big.style.cssText =
        "max-width:94vw;max-height:92vh;border-radius:10px;background:#fff;box-shadow:0 24px 80px rgba(0,0,0,0.7);";
      ov.appendChild(big);
      ov.addEventListener("click", () => ov.remove());
      document.body.appendChild(ov);
    });
    imgWrap.appendChild(imgEl);
    bubble.appendChild(imgWrap);
  }
  const textDiv = document.createElement("div");
  textDiv.textContent = queryText;
  bubble.appendChild(textDiv);
  uMsg.appendChild(bubble);
  listEl.appendChild(uMsg);

  const msgKey = `live_${Date.now()}`;
  const aMsg = document.createElement("div");
  aMsg.className = "msg assistant";
  aMsg.innerHTML = `<div class="msg-card">
    <div class="pipeline-bar">
      <span class="step-dot active" data-step="auth">1. 权限白名单与召回</span>
      <span class="step-dot" data-step="safety">2. 安全警示置顶</span>
      <span class="step-dot" data-step="gen">3. 本地生成</span>
      <span class="step-dot" data-step="verify">4. 数值引用校验</span>
    </div>
    <div class="slot-notice"></div>
    <div class="slot-safety"></div>
    <div class="md-body slot-body"></div>
    <div class="slot-verify"></div>
    <div class="slot-footer"></div>
  </div>`;
  listEl.appendChild(aMsg);
  listEl.scrollTop = listEl.scrollHeight;

  const setStep = (stepName, cls) => {
    const el = aMsg.querySelector(`[data-step="${stepName}"]`);
    if (el) el.className = `step-dot ${cls}`;
  };

  const resp = await apiFetch("/chat/stream", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      query: queryText,
      session_id: state.currentSessionId,
      selected_brands: Array.from(state.selectedBrands),
      selected_models: Array.from(state.selectedModels),
      verification_mode: state.verifyMode,
      image_base64: pendingImg,
      allow_cloud: effectiveAllowCloud,
    }),
  });
  if (!resp.ok) {
    const err = await resp.json().catch(() => ({}));
    aMsg.querySelector(".slot-notice").innerHTML =
      `<div class="error-box">${escapeHtml(err?.error?.message || "请求失败")}</div>`;
    return;
  }

  const reader = resp.body.getReader();
  const decoder = new TextDecoder("utf-8");
  let buf = "";
  let accumulated = "";
  let traceId = null;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buf += decoder.decode(value, { stream: true });
    const rawEvents = buf.split("\n\n");
    buf = rawEvents.pop() || "";

    for (const rawEv of rawEvents) {
      let evName = "message";
      let evData = "";
      for (const line of rawEv.split("\n")) {
        if (line.startsWith("event:")) evName = line.slice(6).trim();
        if (line.startsWith("data:")) evData += line.slice(5).trim();
      }
      if (!evData) continue;
      const data = JSON.parse(evData);

      if (evName === "queued") {
        aMsg.querySelector(".slot-notice").innerHTML =
          `<div class="verify-banner warn">⏳ ${escapeHtml(data.message)}</div>`;
      } else if (evName === "react_step") {
        const cls = data.status === "fallback" ? "warn" : "ok";
        const icon = data.status === "fallback" ? "↩️" : "🔎";
        aMsg.querySelector(".slot-notice").innerHTML =
          `<div class="verify-banner ${cls}">${icon} ${escapeHtml(data.message || "正在执行受控跨手册取证...")}</div>`;
      } else if (evName === "meta") {
        traceId = data.trace_id;
        state.currentSessionId = data.session_id;
        if (data.image_analysis) {
          const noticeEl = aMsg.querySelector(".slot-notice");
          if (noticeEl) {
            noticeEl.innerHTML = renderImageAnalysisNotice(data.image_analysis);
          }
        }
        setStep("auth", "done");
        setStep("safety", "active");
      } else if (evName === "safety_warning") {
        aMsg.querySelector(".slot-safety").innerHTML = renderSafetyBanners(data);
        setStep("safety", "done");
      } else if (evName === "citations") {
        state.citationsByMessage[msgKey] = data.citations || [];
        showCitationsInDrawer(data.citations || []);
        setStep("safety", "done");
        setStep("gen", "active");
      } else if (evName === "token") {
        const noticeEl = aMsg.querySelector(".slot-notice");
        if (noticeEl && !noticeEl.querySelector("[data-keep-img-notice]")) {
          noticeEl.innerHTML = "";
        }
        accumulated += data.delta;
        aMsg.querySelector(".slot-body").innerHTML = renderSafeMarkdown(accumulated, msgKey);
      } else if (evName === "refused" || evName === "degraded") {
        setStep("gen", "done");
        setStep("verify", "done");
        if (evName === "refused") {
          aMsg.querySelector(".slot-safety").innerHTML = "";
          showCitationsInDrawer([]);
        }
        const isPerm = data.reason === "PERMISSION_DENIED";
        const isMissing = data.reason === "DOCUMENT_NOT_FOUND" || data.reason === "BELOW_RERANK_THRESHOLD";
        let bannerHtml;
        if (isPerm) {
          bannerHtml = `<div class="safety-banner danger" style="margin-bottom:0;"><div class="safety-banner-head"><span>🔒 暂无访问权限</span><span>RBAC / 密级拦截</span></div><div>${escapeHtml(data.message)}</div></div>`;
        } else if (evName === "refused" && isMissing) {
          bannerHtml = `<div class="safety-banner warning" style="margin-bottom:0;"><div class="safety-banner-head"><span>📭 知识库暂未收录对应手册 · 已拦截无关召回</span><span>请联系文档管理员更新</span></div><div>${escapeHtml(data.message)}</div></div>`;
        } else {
          bannerHtml = `<div class="verify-banner warn">⚠️ ${escapeHtml(data.message)}</div>`;
        }
        aMsg.querySelector(".slot-body").innerHTML = bannerHtml;
      } else if (evName === "clarify") {
        setStep("gen", "done");
        const chips = (data.candidate_models || [])
          .map((m) => `<button type="button" class="btn-ghost clarify-pick" data-model="${escapeHtml(m)}">${escapeHtml(m)}</button>`)
          .join("");
        aMsg.querySelector(".slot-body").innerHTML =
          `<div style="margin-bottom:10px;">${escapeHtml(data.message)}</div><div style="display:flex;gap:8px;flex-wrap:wrap;">${chips}</div>`;
      } else if (evName === "verification") {
        setStep("gen", "done");
        setStep("verify", "done");
        const cls = data.passed ? "ok" : "warn";
        const text = data.passed
          ? "✓ 确定性后置校验通过：引用编号合法，关键电气数值与故障码均在原版手册中匹配。"
          : (data.warnings || []).map((w) => w.message).join(" | ");
        aMsg.querySelector(".slot-verify").innerHTML = `<div class="verify-banner ${cls}">${escapeHtml(text)}</div>`;
      } else if (evName === "done") {
        setStep("gen", "done");
        setStep("verify", "done");
        aMsg.querySelector(".slot-footer").innerHTML = `<div class="msg-footer">
          <div class="msg-metrics">
            <span>TTFT: <b>${escapeHtml(data.ttft_ms ?? "-")} ms</b></span>
            <span>总耗时: <b>${escapeHtml(data.total_ms)} ms</b></span>
            <span>Tokens: <b>${escapeHtml(data.prompt_tokens || 0)}/${escapeHtml(data.completion_tokens || 0)}</b></span>
            ${data.route_track && data.route_track !== "A" ? `<span>轨道: <b>${escapeHtml(data.route_track)}</b></span>` : ""}
          </div>
          <div class="msg-actions">
            ${traceId && data.message_id ? `<button class="btn-ghost fb-open" data-rating="1" data-msg-id="${escapeHtml(data.message_id)}" data-trace="${escapeHtml(traceId)}" data-trace-ts="${escapeHtml(data.trace_created_at || '')}">👍 准确</button>` : ""}
            ${traceId && data.message_id ? `<button class="btn-ghost fb-open" data-rating="-1" data-msg-id="${escapeHtml(data.message_id)}" data-trace="${escapeHtml(traceId)}" data-trace-ts="${escapeHtml(data.trace_created_at || '')}">👎 纠错</button>` : ""}
            ${traceId ? `<button class="btn-ghost" data-trace-id="${escapeHtml(traceId)}">🔍 透视 Trace</button>` : ""}
          </div>
        </div>`;
        loadSessions();
      }
      listEl.scrollTop = listEl.scrollHeight;
    }
  }
}

/* ==================== Documents, Versions, Dictionary, Traces, Governance ==================== */
async function loadDocuments() {
  const resp = await apiFetch("/documents?page=1&page_size=50&include_inactive=true");
  if (!resp.ok) return;
  const data = await resp.json();
  const items = data.items || [];
  const activeCount = items.filter((d) => d.is_active && d.status === "ready").length;
  const totalChunks = items.reduce((s, d) => s + (Number(d.chunk_count) || 0), 0);
  const totalPages = items.reduce((s, d) => s + (Number(d.page_count) || 0), 0);

  document.getElementById("docs-kpi-row").innerHTML = `
    <div class="kpi-card"><div class="kpi-label">可见手册总数</div><div class="kpi-val">${items.length}</div></div>
    <div class="kpi-card"><div class="kpi-label">当前生效版本</div><div class="kpi-val" style="color:#34d399;">${activeCount}</div></div>
    <div class="kpi-card"><div class="kpi-label">已解析总页数</div><div class="kpi-val">${totalPages}</div></div>
    <div class="kpi-card"><div class="kpi-label">向量索引子块数</div><div class="kpi-val" style="color:var(--accent);">${totalChunks}</div></div>
  `;

  const isDocAdmin = state.user?.role === "doc_admin" || state.user?.role === "super_admin";
  const rows = items
    .map(
      (d) => `<tr>
      <td><b>${escapeHtml(d.file_name)}</b></td>
      <td><code>${escapeHtml(d.doc_family_id)}</code></td>
      <td>${escapeHtml(d.brand)}</td>
      <td>${escapeHtml((d.device_models || []).join(", ") || "-")}</td>
      <td>${escapeHtml(d.doc_version)} ${d.is_active ? `<span class="badge badge-ok">生效</span>` : ""}</td>
      <td>${sensitivityBadge(d.sensitivity)}</td>
      <td><span class="badge">${escapeHtml(d.status)}</span></td>
      <td>${escapeHtml(d.page_count || 0)} 页 / ${escapeHtml(d.chunk_count || 0)} 块</td>
      <td>
        <span style="display:inline-flex;gap:5px;flex-wrap:wrap;">
          ${state.user?.role !== "auditor" ? `<button class="btn-primary doc-preview-btn" style="padding:4px 9px;font-size:11.5px;" data-open-hd-doc="${escapeHtml(d.doc_id)}" data-open-hd-name="${escapeHtml(d.file_name)}">📖 阅览原图</button>` : ""}
          ${isDocAdmin ? `<button class="btn-ghost doc-versions-btn" data-doc="${escapeHtml(d.doc_id)}">版本</button>
          <button class="btn-ghost btn-danger-ghost doc-del-btn" data-doc="${escapeHtml(d.doc_id)}">软删</button>` : ""}
        </span>
      </td>
    </tr>`
    )
    .join("");
  document.getElementById("docs-table-wrap").innerHTML = `<table class="data-table">
    <thead><tr><th>文件名</th><th>文档族</th><th>品牌</th><th>型号</th><th>版本</th><th>密级</th><th>状态</th><th>页/块</th><th>操作</th></tr></thead>
    <tbody>${rows || `<tr><td colspan="9" style="text-align:center;color:var(--muted);padding:24px;">暂无已入库说明书，请使用上方拖拽区上传 PDF。</td></tr>`}</tbody>
  </table>`;
}

async function openVersionsModal(docId) {
  const resp = await apiFetch(`/documents/${docId}/versions`);
  if (!resp.ok) return showToast("获取版本历史失败", "err");
  const data = await resp.json();
  document.getElementById("versions-modal-title").textContent = `文档族版本历史 · ${data.doc_family_id}`;
  const rows = (data.versions || [])
    .map(
      (v) => `<tr>
      <td><b>${escapeHtml(v.doc_version)}</b></td>
      <td>${escapeHtml(v.file_name)}</td>
      <td>${v.is_active ? `<span class="badge badge-ok">当前生效</span>` : `<span class="badge">${escapeHtml(v.status)}</span>`}</td>
      <td>${sensitivityBadge(v.sensitivity)}</td>
      <td>${!v.is_active && v.status === "superseded" ? `<button class="btn-primary doc-rollback-btn" style="padding:4px 10px;" data-doc="${escapeHtml(v.doc_id)}">回滚此版</button>` : "-"}</td>
    </tr>`
    )
    .join("");
  document.getElementById("versions-modal-body").innerHTML = `<table class="data-table">
    <thead><tr><th>版本</th><th>文件名</th><th>状态</th><th>文档族密级</th><th>操作</th></tr></thead><tbody>${rows}</tbody></table>`;
  document.getElementById("versions-overlay").classList.remove("hidden");
}

async function loadModelsTable() {
  const resp = await apiFetch("/models-dict");
  if (!resp.ok) return;
  const data = await resp.json();
  const isDocAdmin = state.user?.role === "doc_admin" || state.user?.role === "super_admin";
  const rows = (data.items || [])
    .map(
      (m) => `<tr>
      <td><b>${escapeHtml(m.brand)}</b></td>
      <td><code>${escapeHtml(m.canonical_model)}</code></td>
      <td>${escapeHtml((m.aliases || []).join(", ") || "-")}</td>
      <td>${escapeHtml(m.series || "-")}</td>
      ${isDocAdmin ? `<td><code>${escapeHtml((m.fault_code_patterns || []).join(" | ") || "-")}</code></td>` : ""}
      ${isDocAdmin ? `<td><button class="btn-ghost btn-danger-ghost model-del-btn" data-id="${escapeHtml(m.id)}">删除</button></td>` : ""}
    </tr>`
    )
    .join("");
  const adminHeaders = isDocAdmin ? "<th>故障码正则（仅管理员）</th><th>操作</th>" : "";
  document.getElementById("models-table-wrap").innerHTML = `<table class="data-table">
    <thead><tr><th>品牌</th><th>标准型号</th><th>别名</th><th>所属大系列</th>${adminHeaders}</tr></thead><tbody>${rows}</tbody></table>`;
}

async function loadTraces() {
  const resp = await apiFetch("/traces?page=1&page_size=30");
  if (!resp.ok) return;
  const data = await resp.json();
  const rows = (data.items || [])
    .map(
      (t) => `<tr>
      <td><code>${escapeHtml(t.trace_id.slice(0, 10))}</code></td>
      <td>${escapeHtml(t.redacted_summary)}</td>
      <td>${sensitivityBadge(t.max_sensitivity)}</td>
      <td><code>${escapeHtml(t.query_path)}</code></td>
      <td><b>${escapeHtml(t.ttft_ms ?? "-")} ms</b> / ${escapeHtml(t.total_ms)} ms</td>
      <td>${t.refused ? `<span class="badge badge-warn">拒答</span>` : t.degraded_retrieval_only ? `<span class="badge badge-danger">降级</span>` : `<span class="badge badge-ok">正常</span>`}</td>
      <td><button class="btn-ghost" data-trace-id="${escapeHtml(t.trace_id)}">透视详情</button></td>
    </tr>`
    )
    .join("");
  document.getElementById("traces-table-wrap").innerHTML = `<table class="data-table">
    <thead><tr><th>Trace ID</th><th>脱敏摘要</th><th>最高密级</th><th>路径</th><th>TTFT / 总耗时</th><th>状态</th><th>操作</th></tr></thead>
    <tbody>${rows || `<tr><td colspan="7" style="text-align:center;color:var(--muted);padding:24px;">暂无查询记录</td></tr>`}</tbody></table>`;
}

async function loadFeedback() {
  if (!canViewFeedbackBoard(state.user?.role)) return;
  const wrap = document.getElementById("feedback-table-wrap");
  if (!wrap) return;
  const resp = await apiFetch("/feedback?page=1&page_size=30");
  if (!resp.ok) return;
  const data = await resp.json();
  const canPromote = state.user?.role === "doc_admin" || state.user?.role === "super_admin";
  const rows = (data.items || [])
    .map(
      (f) => `<tr>
      <td>${escapeHtml((f.created_at || "").slice(0, 19).replace("T", " "))}</td>
      <td><b>${escapeHtml(f.username || f.user_id)}</b></td>
      <td>${sensitivityBadge(f.max_sensitivity)}</td>
      <td style="max-width:240px;">${escapeHtml(f.question_preview || "-")}</td>
      <td><code>${escapeHtml(f.returned_pages || "无引用页")}</code>${f.returned_page_count ? ` <span class="badge">${escapeHtml(f.returned_page_count)}处</span>` : ""}</td>
      <td>${f.rating > 0 ? `<span class="badge badge-ok">👍 准确</span>` : `<span class="badge badge-danger">👎 纠错</span>`}</td>
      <td>${(f.issue_tags || []).map((t) => `<span class="badge ${f.rating > 0 ? "badge-ok" : "badge-warn"}">${escapeHtml(FEEDBACK_TAG_LABELS[t] || t)}</span>`).join(" ") || "-"}</td>
      <td>${escapeHtml(f.comment || "-")}</td>
      <td>
        <span style="display:inline-flex;gap:5px;flex-wrap:wrap;">
          <button class="btn-ghost v1-tbtn" data-trace-id="${escapeHtml(f.trace_id)}">透视 Trace</button>
          ${canPromote && f.max_sensitivity !== "L4_RESTRICTED" ? `<button class="btn-primary v1-tbtn" data-promote-fb="${escapeHtml(f.feedback_id)}">沉淀至评测集</button>` : ""}
        </span>
      </td>
    </tr>`
    )
    .join("");
  wrap.innerHTML = `<table class="data-table">
    <thead><tr><th>提交时间</th><th>提交人</th><th>密级</th><th>简单问题</th><th>返回手册/页数</th><th>评价</th><th>标签</th><th>补充说明</th><th>关联溯源</th></tr></thead>
    <tbody>${rows || `<tr><td colspan="9" style="text-align:center;color:var(--muted);padding:20px;">暂无质量反馈记录。</td></tr>`}</tbody></table>`;
}

async function loadUsers(keywordOverride = null) {
  const kw = (keywordOverride !== null ? keywordOverride : (document.getElementById("users-search-input")?.value || "")).trim();
  const qs = kw ? `&keyword=${encodeURIComponent(kw)}` : "";
  const resp = await apiFetch(`/users?page=1&page_size=100${qs}`);
  if (!resp.ok) return;
  const data = await resp.json();
  const isSuper = state.user?.role === "super_admin";
  const isSys = state.user?.role === "sys_admin";
  const isSec = state.user?.role === "sec_admin";
  state.usersMap = {};
  for (const u of data.items || []) state.usersMap[u.user_id] = u;

  // Populate sec_admin grant target user dropdown (excluding self to enforce Anti-Bypass #3)
  const grantUserSel = document.getElementById("grant-target-user");
  if (grantUserSel) {
    const others = (data.items || []).filter((u) => u.user_id !== state.user?.user_id && u.is_active);
    grantUserSel.innerHTML = others
      .map((u) => `<option value="${escapeHtml(u.user_id)}">${escapeHtml(u.username)} · ${escapeHtml(u.role)} (${escapeHtml(u.department)})</option>`)
      .join("");
  }

  const rows = (data.items || [])
    .map((u) => {
      const isSelf = u.user_id === state.user?.user_id;
      const roleCls = u.role === "super_admin" ? "badge-l4" : "badge-role";
      const managed = (u.managed_departments || []).map((c) => deptDisplayName(c)).join("、") || "-";
      let actionsHtml = "-";
      if (isSuper) {
        actionsHtml = `<div class="table-actions">
          <button class="btn-ghost user-edit-btn" data-uid="${escapeHtml(u.user_id)}">编辑</button>
          ${!isSelf ? `<button class="btn-ghost user-toggle-btn" data-uid="${escapeHtml(u.user_id)}" data-next="${!u.is_active}">${u.is_active ? "停用" : "启用"}</button>` : ""}
          ${!isSelf ? `<button class="btn-ghost btn-danger-ghost user-del-btn" data-uid="${escapeHtml(u.user_id)}" data-uname="${escapeHtml(u.username)}">删除</button>` : ""}
        </div>`;
      } else if (isSys && !isSelf) {
        actionsHtml = `<div class="table-actions">
          <button class="btn-ghost user-toggle-btn" data-uid="${escapeHtml(u.user_id)}" data-next="${!u.is_active}">${u.is_active ? "停用" : "启用"}</button>
          <button class="btn-ghost user-reset-pw-btn" data-uid="${escapeHtml(u.user_id)}" data-uname="${escapeHtml(u.username)}">重置密码</button>
        </div>`;
      } else if (isSec && !isSelf) {
        actionsHtml = `<button class="btn-ghost user-sec-role-btn" data-uid="${escapeHtml(u.user_id)}">分配角色</button>`;
      }
      return `<tr>
        <td><b>${escapeHtml(u.username)}</b> ${isSelf ? `<span class="badge badge-l2">当前</span>` : ""}</td>
        <td><span class="badge ${roleCls}">${escapeHtml(u.role)}</span></td>
        <td>${escapeHtml(deptDisplayName(u.department))}</td>
        <td>${escapeHtml(managed)}</td>
        <td>${u.is_active ? `<span class="badge badge-ok">正常</span>` : `<span class="badge badge-danger">停用</span>`}</td>
        <td>${u.must_change_password ? "待改一次性密码" : "已激活"}</td>
        <td>${actionsHtml}</td>
      </tr>`;
    })
    .join("");
  document.getElementById("users-table-wrap").innerHTML = `<table class="data-table">
    <thead><tr><th>用户名</th><th>角色</th><th>所属部门</th><th>受托部门</th><th>状态</th><th>密码态</th><th>操作</th></tr></thead>
    <tbody>${rows || `<tr><td colspan="7" style="text-align:center;color:var(--muted);padding:24px;">未找到匹配的企业账号</td></tr>`}</tbody></table>`;
}

function openEditUserModal(userId, mode = "super_full") {
  const u = state.usersMap[userId];
  if (!u) return showToast("未找到账号信息，请刷新后重试", "err");
  const isSelf = u.user_id === state.user?.user_id;
  const isSecRole = mode === "sec_role";
  state.editModalMode = mode;

  document.getElementById("edit-user-modal-title").textContent = isSecRole
    ? "分配角色与部门（sec_admin 三员分立）"
    : "编辑企业账号";
  document.getElementById("edit-user-id").value = u.user_id;
  document.getElementById("edit-user-username-label").textContent = `账号：${u.username}（ID: ${u.user_id}）`;
  const roleSel = document.getElementById("edit-user-role");
  populateRoleSelect(
    roleSel,
    isSecRole ? ALL_ROLE_OPTIONS.filter((r) => r.value !== "super_admin") : ALL_ROLE_OPTIONS,
    u.role
  );
  roleSel.disabled = isSelf;
  roleSel.title = isSelf ? "禁止修改当前登录账号自身角色" : "";
  renderDeptSelect(document.getElementById("edit-user-department"), u.department || "general");
  state.editManagedDepts = new Set(u.managed_departments || []);
  renderDeptMultiPicker(document.getElementById("edit-user-managed-picker"), state.editManagedDepts, state.departments);
  document.getElementById("edit-user-pw-wrap").classList.toggle("hidden", isSecRole);
  document.getElementById("edit-user-flags-wrap").classList.toggle("hidden", isSecRole);
  document.getElementById("edit-user-password").value = "";
  const activeChk = document.getElementById("edit-user-active");
  activeChk.checked = Boolean(u.is_active);
  activeChk.disabled = isSelf;
  document.getElementById("edit-user-must-change").checked = Boolean(u.must_change_password);
  const errEl = document.getElementById("edit-user-error");
  errEl.classList.add("hidden");
  errEl.textContent = "";
  document.getElementById("edit-user-overlay").classList.remove("hidden");
}

async function loadApprovals() {
  const role = state.user?.role;
  const isSec = role === "sec_admin";
  const isSuper = role === "super_admin";
  const isSys = role === "sys_admin";
  const isAud = role === "auditor";
  if (!(isSuper || isSys || isSec || isAud)) return;

  // 1. Password Reset Dual-Review Queue
  const rResp = await apiFetch("/users/reset-approvals");
  if (rResp.ok) {
    const rData = await rResp.json();
    const rRows = (rData.items || [])
      .map((r) => {
        const canApprove = isSec && r.status === "pending" && r.requested_by !== state.user.user_id;
        const badgeCls = r.status === "approved" ? "badge-ok" : r.status === "pending" ? "badge-warn" : "badge";
        return `<tr>
          <td><code>${escapeHtml(r.request_id)}</code></td>
          <td><b>${escapeHtml(r.target_username || r.target_user_id)}</b> <span class="badge badge-role">${escapeHtml(r.target_role || "")}</span></td>
          <td>${escapeHtml(r.requested_by_username || r.requested_by)}</td>
          <td>${escapeHtml(r.reason || "-")}</td>
          <td><span class="badge ${badgeCls}">${escapeHtml(r.status)}</span></td>
          <td>${escapeHtml(r.approved_by_username || "-")}</td>
          <td>${canApprove ? `<button class="btn-primary approve-reset-btn" style="padding:4px 10px;font-size:12px;" data-req-id="${escapeHtml(r.request_id)}">复核签发口令</button>` : "-"}</td>
        </tr>`;
      })
      .join("");
    document.getElementById("reset-approvals-wrap").innerHTML = `<table class="data-table">
      <thead><tr><th>审批单号</th><th>目标高密账号</th><th>申请人</th><th>事由</th><th>状态</th><th>复核人</th><th>操作</th></tr></thead>
      <tbody>${rRows || `<tr><td colspan="7" style="text-align:center;color:var(--muted);padding:16px;">暂无高密账号密码重置复核记录</td></tr>`}</tbody></table>`;
  }

  // 2. Document families dropdown for sec_admin grant creation
  if (isSec) {
    const fResp = await apiFetch("/documents/families");
    if (fResp.ok) {
      const fData = await fResp.json();
      const sel = document.getElementById("grant-doc-family");
      sel.innerHTML = (fData.items || [])
        .map((f) => `<option value="${escapeHtml(f.doc_family_id)}">[${escapeHtml(f.sensitivity)}] ${escapeHtml(f.brand)} · ${escapeHtml(f.doc_family_id)}</option>`)
        .join("") || `<option value="">暂无已建档文档族</option>`;
    }
  }

  // 3. Grant Requests & L4 Dual-Countersign Queue (sys_admin has no grant access per Three-Officer Separation)
  const grantReqSec = document.getElementById("grant-requests-section");
  const activeGrantSec = document.getElementById("active-grants-section");
  const canSeeGrants = isSuper || isSec || isAud;
  grantReqSec.classList.toggle("hidden", !canSeeGrants);
  activeGrantSec.classList.toggle("hidden", !canSeeGrants);

  if (canSeeGrants) {
    const gResp = await apiFetch("/grants/requests");
    if (gResp.ok) {
      const gData = await gResp.json();
      const gRows = (gData.items || [])
        .map((g) => {
          const canCountersign =
            g.status === "partially_approved" &&
            (isSec || g.owner_user_id === state.user.user_id) &&
            g.approver_1 !== state.user.user_id &&
            g.target_user_id !== state.user.user_id;
          const stCls = g.status === "approved" ? "badge-ok" : g.status === "partially_approved" ? "badge-warn" : "badge";
          return `<tr>
            <td><code>${escapeHtml(g.request_id)}</code></td>
            <td><b>${escapeHtml(g.target_username || g.target_user_id)}</b></td>
            <td>${sensitivityBadge(g.sensitivity)} <code>${escapeHtml(g.doc_family_id)}</code></td>
            <td>${escapeHtml(g.approver_1_username || "-")} / ${escapeHtml(g.approver_2_username || "待会签")}</td>
            <td><span class="badge ${stCls}">${escapeHtml(g.status)}</span></td>
            <td>${escapeHtml(g.reason || "-")}</td>
            <td>${canCountersign ? `<button class="btn-primary approve-grant-btn" style="padding:4px 10px;font-size:12px;" data-req-id="${escapeHtml(g.request_id)}">二次会签批准</button>` : "-"}</td>
          </tr>`;
        })
        .join("");
      document.getElementById("grant-requests-wrap").innerHTML = `<table class="data-table">
        <thead><tr><th>申请单号</th><th>目标用户</th><th>文档族与密级</th><th>一审 / 二审</th><th>状态</th><th>事由</th><th>操作</th></tr></thead>
        <tbody>${gRows || `<tr><td colspan="7" style="text-align:center;color:var(--muted);padding:16px;">暂无文档族授权审批记录</td></tr>`}</tbody></table>`;
    }

    const aResp = await apiFetch("/grants");
    if (aResp.ok) {
      const aData = await aResp.json();
      const aRows = (aData.items || [])
        .map(
          (g) => `<tr>
          <td><b>${escapeHtml(g.username || g.user_id)}</b></td>
          <td>${sensitivityBadge(g.sensitivity)} <code>${escapeHtml(g.doc_family_id)}</code></td>
          <td>${escapeHtml(g.granted_by_username || g.granted_by)}</td>
          <td>${escapeHtml((g.expires_at || "永久").slice(0, 10))}</td>
          <td>${isSec ? `<button class="btn-ghost btn-danger-ghost revoke-grant-btn" data-grant-id="${escapeHtml(g.grant_id)}">撤销授权</button>` : "-"}</td>
        </tr>`
        )
        .join("");
      document.getElementById("active-grants-wrap").innerHTML = `<table class="data-table">
        <thead><tr><th>被授权用户</th><th>文档族与密级</th><th>授权人</th><th>到期日</th><th>操作</th></tr></thead>
        <tbody>${aRows || `<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:16px;">暂无生效的特许文档族授权</td></tr>`}</tbody></table>`;
    }
  }
}

async function loadAuditLogs() {
  const resp = await apiFetch("/audit-logs?page=1&page_size=50");
  if (!resp.ok) return;
  const data = await resp.json();
  const rows = (data.items || [])
    .map(
      (a) => `<tr>
      <td>${escapeHtml(a.created_at)}</td>
      <td><b>${escapeHtml(a.actor_user_id)}</b> <span class="badge badge-role">${escapeHtml(a.actor_role)}</span></td>
      <td><code>${escapeHtml(a.action)}</code></td>
      <td>${escapeHtml(a.target_type)}:${escapeHtml(a.target_id)}</td>
      <td><code>${escapeHtml((a.row_hash || "").slice(0, 16))}...</code></td>
    </tr>`
    )
    .join("");
  document.getElementById("audit-table-wrap").innerHTML = `<table class="data-table">
    <thead><tr><th>时间</th><th>操作者</th><th>动作</th><th>目标</th><th>防篡改 SHA-256 链哈希</th></tr></thead><tbody>${rows}</tbody></table>`;
}

/* ==================== Event Wiring ==================== */
document.getElementById("theme-toggle").addEventListener("click", () => {
  const root = document.documentElement;
  root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
});

document.getElementById("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = document.getElementById("login-error");
  errEl.classList.add("hidden");
  const resp = await apiFetch("/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      username: document.getElementById("login-username").value.trim(),
      password: document.getElementById("login-password").value,
    }),
  });
  if (!resp.ok) {
    const data = await resp.json().catch(() => ({}));
    errEl.textContent = data?.error?.message || "登录失败";
    errEl.classList.remove("hidden");
    return;
  }
  showToast("身份认证通过，已建立安全会话");
  await initSession();
});

document.getElementById("pw-change-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = document.getElementById("pw-change-error");
  errEl.classList.add("hidden");
  const resp = await apiFetch("/auth/change-password", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      old_password: document.getElementById("old-pw").value,
      new_password: document.getElementById("new-pw").value,
    }),
  });
  if (!resp.ok) {
    const data = await resp.json().catch(() => ({}));
    errEl.textContent = data?.error?.message || "修改失败";
    errEl.classList.remove("hidden");
    return;
  }
  showToast("密码已更新，令牌已刷新");
  await initSession();
});

document.getElementById("logout-btn").addEventListener("click", async () => {
  await apiFetch("/auth/logout", { method: "POST" }).catch(() => {});
  state.user = null;
  state.currentSessionId = null;
  showLogin();
});

document.getElementById("main-tabs").addEventListener("click", (e) => {
  const btn = e.target.closest(".tab");
  if (btn) switchTab(btn.dataset.tab);
});

document.querySelector(".inspector-tabs").addEventListener("click", (e) => {
  if (e.target.matches(".insp-tab")) switchInspectorTab(e.target.dataset.insp);
});

document.getElementById("verify-mode-toggle").addEventListener("click", (e) => {
  if (!e.target.matches(".mode-opt")) return;
  state.verifyMode = e.target.dataset.mode;
  document.querySelectorAll(".mode-opt").forEach((b) => b.classList.toggle("active", b === e.target));
});

document.getElementById("series-search-input").addEventListener("input", (e) => {
  renderSeriesPills(e.target.value);
});

document.getElementById("clear-models-btn").addEventListener("click", () => {
  state.selectedBrands.clear();
  state.selectedModels.clear();
  document.getElementById("series-search-input").value = "";
  renderSeriesPills("");
  updateActiveModelHint();
});

document.getElementById("new-session-btn").addEventListener("click", () => {
  state.currentSessionId = null;
  renderWelcomeScreen();
  loadSessions();
});

document.getElementById("chat-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const inp = document.getElementById("chat-input");
  const q = inp.value.trim();
  if (!q) return;
  const cb = document.getElementById("cloud-consent-checkbox");
  const wantCloud = Boolean(cb && cb.checked && !cb.disabled && !state.pendingChatImageBase64);
  if (wantCloud && typeof window.openCloudPreviewModal === "function") {
    window.openCloudPreviewModal(q, async (confirmed) => {
      inp.value = "";
      if (!confirmed && cb) cb.checked = false;
      await sendChat(q, Boolean(confirmed));
    });
    return;
  }
  inp.value = "";
  await sendChat(q, false);
});

document.getElementById("chat-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey) {
    e.preventDefault();
    document.getElementById("chat-form").requestSubmit();
  }
});

// Drag & Drop PDF Zone
const dropzone = document.getElementById("pdf-dropzone");
const fileInput = document.getElementById("pdf-file-input");
dropzone.addEventListener("click", () => fileInput.click());
dropzone.addEventListener("dragover", (e) => { e.preventDefault(); dropzone.classList.add("dragover"); });
dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
dropzone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropzone.classList.remove("dragover");
  if (e.dataTransfer.files.length) {
    fileInput.files = e.dataTransfer.files;
    document.getElementById("dropzone-filename").textContent = `已选文件：${e.dataTransfer.files[0].name}`;
  }
});
fileInput.addEventListener("change", () => {
  if (fileInput.files.length) {
    document.getElementById("dropzone-filename").textContent = `已选文件：${fileInput.files[0].name}`;
  }
});

document.getElementById("upload-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const statusEl = document.getElementById("upload-status");
  const pWrap = document.getElementById("upload-progress-wrap");
  const pFill = document.getElementById("upload-progress-fill");
  statusEl.textContent = "正在校验 PDF 魔数并提交异步队列...";
  pWrap.classList.remove("hidden");
  pFill.style.width = "10%";

  const resp = await apiFetch("/documents/upload", { method: "POST", body: new FormData(e.target) });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    statusEl.textContent = data?.error?.message || "上传失败";
    pWrap.classList.add("hidden");
    return showToast(statusEl.textContent, "err");
  }
  showToast("已进入沙箱异步解析队列");
  const poll = setInterval(async () => {
    const jr = await apiFetch(`/jobs/${data.job_id}`);
    if (!jr.ok) return clearInterval(poll);
    const j = await jr.json();
    pFill.style.width = `${Math.max(12, j.progress_pct || 0)}%`;
    statusEl.textContent = `状态: ${j.status} · 阶段: ${j.stage} (${j.progress_pct}%)`;
    if (["completed", "failed", "dead_letter"].includes(j.status)) {
      clearInterval(poll);
      showToast(j.status === "completed" ? "手册解析入库完成并已生效！" : `入库异常: ${j.error_message}`, j.status === "completed" ? "ok" : "err");
      loadDocuments();
    }
  }, 2000);
});

document.getElementById("model-dict-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const split = (k) => String(fd.get(k) || "").split(",").map((s) => s.trim()).filter(Boolean);
  const resp = await apiFetch("/models-dict", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      brand: fd.get("brand"),
      canonical_model: fd.get("canonical_model"),
      aliases: split("aliases"),
      series: fd.get("series") || "",
      fault_code_patterns: split("fault_code_patterns"),
    }),
  });
  if (resp.ok) {
    showToast("设备型号词典已保存");
    e.target.reset();
    loadModelsTable();
    loadModelPills();
  } else {
    showToast("保存失败", "err");
  }
});

document.getElementById("create-dept-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const deptCode = String(fd.get("dept_code") || "").trim().toLowerCase();
  const deptName = String(fd.get("dept_name") || "").trim();
  const resp = await apiFetch("/departments", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      dept_code: deptCode,
      dept_name: deptName,
      description: String(fd.get("description") || "").trim(),
    }),
  });
  if (resp.ok) {
    showToast(`部门「${deptName} (${deptCode})」创建成功，全站下拉与受托/受控部门选项已自动更新`);
    e.target.reset();
    await loadDepartments();
  } else {
    const d = await resp.json().catch(() => ({}));
    showToast(d?.error?.message || "创建部门失败（编码需为小写英文/数字/下划线）", "err");
  }
});

// Department Poka-Yoke quick helper buttons & role/department linkage
document.getElementById("create-user-department").addEventListener("change", (e) => {
  const roleVal = document.getElementById("create-user-role").value;
  if (["doc_admin", "super_admin"].includes(roleVal) && state.createManagedDepts.size === 0 && e.target.value) {
    state.createManagedDepts.add(e.target.value);
    renderDeptMultiPicker(document.getElementById("create-user-managed-picker"), state.createManagedDepts, state.departments);
  }
});
document.getElementById("create-user-role").addEventListener("change", (e) => {
  const deptVal = document.getElementById("create-user-department").value;
  if (["doc_admin", "super_admin"].includes(e.target.value) && state.createManagedDepts.size === 0 && deptVal) {
    state.createManagedDepts.add(deptVal);
    renderDeptMultiPicker(document.getElementById("create-user-managed-picker"), state.createManagedDepts, state.departments);
  }
});
document.getElementById("create-managed-sync-btn").addEventListener("click", () => {
  const d = document.getElementById("create-user-department").value;
  if (d) state.createManagedDepts.add(d);
  renderDeptMultiPicker(document.getElementById("create-user-managed-picker"), state.createManagedDepts, state.departments);
});
document.getElementById("create-managed-all-btn").addEventListener("click", () => {
  state.createManagedDepts = new Set(state.departments.map((d) => d.dept_code));
  renderDeptMultiPicker(document.getElementById("create-user-managed-picker"), state.createManagedDepts, state.departments);
});
document.getElementById("create-managed-clear-btn").addEventListener("click", () => {
  state.createManagedDepts.clear();
  renderDeptMultiPicker(document.getElementById("create-user-managed-picker"), state.createManagedDepts, state.departments);
});
document.getElementById("edit-managed-sync-btn").addEventListener("click", () => {
  const d = document.getElementById("edit-user-department").value;
  if (d) state.editManagedDepts.add(d);
  renderDeptMultiPicker(document.getElementById("edit-user-managed-picker"), state.editManagedDepts, state.departments);
});
document.getElementById("edit-managed-all-btn").addEventListener("click", () => {
  state.editManagedDepts = new Set(state.departments.map((d) => d.dept_code));
  renderDeptMultiPicker(document.getElementById("edit-user-managed-picker"), state.editManagedDepts, state.departments);
});
document.getElementById("edit-managed-clear-btn").addEventListener("click", () => {
  state.editManagedDepts.clear();
  renderDeptMultiPicker(document.getElementById("edit-user-managed-picker"), state.editManagedDepts, state.departments);
});
document.getElementById("upload-depts-clear-btn").addEventListener("click", () => {
  state.uploadAllowedDepts.clear();
  refreshAllDepartmentPickers();
});

document.getElementById("create-user-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const isSuper = state.user?.role === "super_admin";
  const managed = isSuper ? Array.from(state.createManagedDepts) : [];
  const mustChange = isSuper ? e.target.querySelector('[name="must_change_password"]').checked : true;
  const resp = await apiFetch("/users", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      username: String(fd.get("username") || "").trim(),
      password: fd.get("password"),
      role: fd.get("role"),
      department: String(fd.get("department") || "general").trim(),
      managed_departments: managed,
      must_change_password: mustChange,
    }),
  });
  if (resp.ok) {
    showToast(mustChange ? "账号创建成功（首次登录强制修改密码）" : "账号创建成功，可直接使用");
    e.target.reset();
    state.createManagedDepts.clear();
    if (isSuper) document.getElementById("create-user-role").value = "field_engineer";
    await Promise.all([loadDepartments(), loadUsers()]);
  } else {
    const d = await resp.json().catch(() => ({}));
    showToast(d?.error?.message || "创建失败", "err");
  }
});

document.getElementById("edit-user-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = document.getElementById("edit-user-error");
  errEl.classList.add("hidden");
  const uid = document.getElementById("edit-user-id").value;
  const isSelf = uid === state.user?.user_id;

  let resp;
  if (state.editModalMode === "sec_role") {
    resp = await apiFetch(`/users/${encodeURIComponent(uid)}/role`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        role: document.getElementById("edit-user-role").value,
        department: document.getElementById("edit-user-department").value.trim(),
        managed_departments: Array.from(state.editManagedDepts),
      }),
    });
  } else {
    const newPw = document.getElementById("edit-user-password").value;
    const payload = {
      department: document.getElementById("edit-user-department").value.trim(),
      managed_departments: Array.from(state.editManagedDepts),
      must_change_password: document.getElementById("edit-user-must-change").checked,
    };
    if (!isSelf) {
      payload.role = document.getElementById("edit-user-role").value;
      payload.is_active = document.getElementById("edit-user-active").checked;
    }
    if (newPw) payload.new_password = newPw;

    resp = await apiFetch(`/users/${encodeURIComponent(uid)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  }
  if (!resp.ok) {
    const d = await resp.json().catch(() => ({}));
    errEl.textContent = d?.error?.message || "保存修改失败";
    errEl.classList.remove("hidden");
    return;
  }
  document.getElementById("edit-user-overlay").classList.add("hidden");
  const changedSelfPw = state.editModalMode === "super_full" && isSelf && document.getElementById("edit-user-password").value;
  showToast(state.editModalMode === "sec_role" ? "角色与部门已重新分配（旧会话已秒级吊销）" : "账号信息已更新并记录审计日志");
  if (changedSelfPw) {
    showLogin();
  } else {
    await Promise.all([loadDepartments(), loadUsers(), loadApprovals()]);
  }
});

document.getElementById("grant-create-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const resp = await apiFetch("/grants/requests", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      target_user_id: fd.get("target_user_id"),
      doc_family_id: fd.get("doc_family_id"),
      expires_days: Number(fd.get("expires_days") || 90),
      reason: String(fd.get("reason") || "").trim(),
    }),
  });
  const d = await resp.json().catch(() => ({}));
  if (resp.ok) {
    showToast(
      d.status === "partially_approved"
        ? "L4 绝密授权已进入双人会签队列，待另一名 sec_admin 或业务负责人二次会签"
        : "文档族授权已生效并记入审计链"
    );
    e.target.reset();
    await loadApprovals();
  } else {
    showToast(d?.error?.message || "授权提交失败", "err");
  }
});

document.getElementById("edit-user-cancel").addEventListener("click", () => {
  document.getElementById("edit-user-overlay").classList.add("hidden");
});

let userSearchTimer = null;
document.getElementById("users-search-input").addEventListener("input", () => {
  clearTimeout(userSearchTimer);
  userSearchTimer = setTimeout(() => loadUsers(), 220);
});

// Delegated dynamic clicks
document.body.addEventListener("click", async (e) => {
  const quickCard = e.target.closest("[data-quick-q]");
  if (quickCard) {
    return sendChat(quickCard.dataset.quickQ);
  }
  if (e.target.matches(".cite-pill")) {
    return showCitationsInDrawer(state.citationsByMessage[e.target.dataset.msg] || [], e.target.dataset.cite);
  }
  if (e.target.matches("[data-trace-id]")) {
    if (state.user?.role !== "auditor") switchTab("chat");
    return inspectTrace(e.target.dataset.traceId);
  }
  if (e.target.matches(".clarify-pick")) {
    state.selectedModels.add(e.target.dataset.model);
    loadModelPills();
    document.getElementById("chat-input").focus();
  }
  if (e.target.matches(".doc-versions-btn")) return openVersionsModal(e.target.dataset.doc);
  if (e.target.matches(".doc-rollback-btn")) {
    const r = await apiFetch(`/documents/${e.target.dataset.doc}/rollback`, { method: "POST" });
    if (r.ok) {
      showToast("版本已回滚生效（严格继承文档族当前密级）");
      document.getElementById("versions-overlay").classList.add("hidden");
      loadDocuments();
    }
  }
  if (e.target.matches(".doc-del-btn")) {
    if (!confirm("确认软删除该文档？（立即从检索隐藏，保留 180 天审计墓碑）")) return;
    const r = await apiFetch(`/documents/${e.target.dataset.doc}`, { method: "DELETE" });
    if (r.ok) { showToast("已软删除并清理向量索引"); loadDocuments(); }
  }
  if (e.target.matches(".model-del-btn")) {
    const r = await apiFetch(`/models-dict/${e.target.dataset.id}`, { method: "DELETE" });
    if (r.ok) { showToast("已删除型号词条"); loadModelsTable(); loadModelPills(); }
  }
  if (e.target.matches(".user-edit-btn")) {
    return openEditUserModal(e.target.dataset.uid, "super_full");
  }
  if (e.target.matches(".user-sec-role-btn")) {
    return openEditUserModal(e.target.dataset.uid, "sec_role");
  }
  if (e.target.matches(".user-reset-pw-btn")) {
    const uname = e.target.dataset.uname || e.target.dataset.uid;
    const reason = prompt(`发起重置账号「${uname}」的密码，请输入原因（高密账号将自动进入 sec_admin 双人复核）：`, "员工遗忘密码");
    if (reason === null) return;
    const r = await apiFetch(`/users/${encodeURIComponent(e.target.dataset.uid)}/reset-password`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ reason }),
    });
    const d = await r.json().catch(() => ({}));
    if (r.ok) {
      if (d.one_time_password) {
        prompt(`已为「${uname}」签发一次性密码（首次登录强制修改），请复制并通过安全通道发送给本人：`, d.one_time_password);
      } else {
        showToast(d.message || "已提交高密账号重置复核单，请等待 sec_admin 审批");
      }
      await Promise.all([loadUsers(), loadApprovals()]);
    } else {
      showToast(d?.error?.message || "发起重置失败", "err");
    }
  }
  if (e.target.matches(".approve-reset-btn")) {
    const r = await apiFetch(`/users/reset-approvals/${encodeURIComponent(e.target.dataset.reqId)}/approve`, {
      method: "POST",
    });
    const d = await r.json().catch(() => ({}));
    if (r.ok) {
      if (d.one_time_password) {
        prompt("复核通过！已签发一次性密码（首次登录强制修改），请复制并通过安全通道通知本人：", d.one_time_password);
      }
      showToast("高密账号密码重置已复核生效");
      await Promise.all([loadUsers(), loadApprovals()]);
    } else {
      showToast(d?.error?.message || "复核失败", "err");
    }
  }
  if (e.target.matches(".approve-grant-btn")) {
    const r = await apiFetch(`/grants/requests/${encodeURIComponent(e.target.dataset.reqId)}/approve`, {
      method: "POST",
    });
    const d = await r.json().catch(() => ({}));
    if (r.ok) {
      showToast("L4 双人会签批准成功，授权已即时生效！");
      await loadApprovals();
    } else {
      showToast(d?.error?.message || "二次会签失败", "err");
    }
  }
  if (e.target.matches(".revoke-grant-btn")) {
    if (!confirm("确认撤销该文档族特许授权？（立即从检索白名单移除）")) return;
    const r = await apiFetch(`/grants/${encodeURIComponent(e.target.dataset.grantId)}`, { method: "DELETE" });
    if (r.ok) {
      showToast("已撤销特许授权并写入审计链");
      await loadApprovals();
    } else {
      const d = await r.json().catch(() => ({}));
      showToast(d?.error?.message || "撤销失败", "err");
    }
  }
  if (e.target.matches(".user-toggle-btn")) {
    const r = await apiFetch(`/users/${e.target.dataset.uid}/status`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ is_active: e.target.dataset.next === "true" }),
    });
    if (r.ok) {
      showToast("账号状态已更新并秒级吊销旧令牌");
      loadUsers();
    } else {
      const d = await r.json().catch(() => ({}));
      showToast(d?.error?.message || "操作失败", "err");
    }
  }
  if (e.target.matches("[data-dept-del]")) {
    const code = e.target.dataset.deptDel;
    if (!confirm(`确认删除未使用部门「${deptDisplayName(code)}」？`)) return;
    const r = await apiFetch(`/departments/${encodeURIComponent(code)}`, { method: "DELETE" });
    if (r.ok) {
      showToast(`已删除部门 ${code}`);
      await loadDepartments();
    } else {
      const d = await r.json().catch(() => ({}));
      showToast(d?.error?.message || "删除部门失败", "err");
    }
  }
  if (e.target.matches(".user-del-btn")) {
    const uname = e.target.dataset.uname || e.target.dataset.uid;
    if (!confirm(`确认永久删除账号「${uname}」？\n（删除操作将记入防篡改审计日志；如该账号名下有已上传手册记录，请改用停用。）`)) return;
    const r = await apiFetch(`/users/${encodeURIComponent(e.target.dataset.uid)}`, { method: "DELETE" });
    if (r.ok) {
      showToast(`已删除账号「${uname}」`);
      await Promise.all([loadDepartments(), loadUsers()]);
    } else {
      const d = await r.json().catch(() => ({}));
      showToast(d?.error?.message || "删除失败", "err");
    }
  }
  if (e.target.matches(".fb-open")) {
    const rating = Number(e.target.dataset.rating);
    const isPositive = rating > 0;
    state.feedbackTarget = {
      message_id: e.target.dataset.msgId,
      trace_id: e.target.dataset.trace,
      trace_created_at: e.target.dataset.traceTs,
      rating,
    };
    state.lastFeedbackBtn = e.target;
    state.selectedFeedbackTags.clear();

    document.getElementById("fb-modal-title").textContent = isPositive
      ? "👍 确认回答准确"
      : "👎 提交回答纠错反馈";
    document.getElementById("fb-modal-subtitle").textContent = isPositive
      ? "感谢认可！可勾选本次回答的亮点标签（可选），帮助沉淀高质量样本。"
      : "请勾选本次回答存在的问题并补充正确页码，管理员将据此持续优化召回与防幻觉。";
    document.getElementById("fb-neg-disclaimer").classList.toggle("hidden", isPositive);
    document.getElementById("fb-comment-label").textContent = isPositive
      ? "补充备注（可选）"
      : "问题说明 / 正确手册页码";
    const commentEl = document.getElementById("fb-comment");
    commentEl.value = "";
    commentEl.placeholder = isPositive
      ? "可选：例如 110Ω 终端电阻和接线说明非常准确..."
      : "例如：应参考 CP320 手册 P.49 Err14 故障表...";
    document.getElementById("fb-submit-btn").textContent = isPositive ? "确认好评" : "提交纠错";

    const tags = isPositive ? FEEDBACK_TAGS_POSITIVE : FEEDBACK_TAGS_NEGATIVE;
    document.getElementById("fb-tag-row").innerHTML = tags
      .map((t) => `<button type="button" class="role-chip fb-tag" data-tag="${escapeHtml(t.tag)}">${escapeHtml(t.label)}</button>`)
      .join("");
    document.getElementById("feedback-overlay").classList.remove("hidden");
  }
  if (e.target.matches(".fb-tag")) {
    const tag = e.target.dataset.tag;
    if (state.selectedFeedbackTags.has(tag)) {
      state.selectedFeedbackTags.delete(tag);
      e.target.style.borderColor = "";
    } else {
      state.selectedFeedbackTags.add(tag);
      e.target.style.borderColor = "var(--accent)";
    }
  }
});

document.getElementById("fb-cancel").addEventListener("click", () => {
  document.getElementById("feedback-overlay").classList.add("hidden");
});
document.getElementById("feedback-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const ft = state.feedbackTarget;
  if (!ft || !ft.message_id || !ft.trace_id || !ft.trace_created_at) {
    showToast("该历史消息缺少反馈元数据，无法提交", "err");
    document.getElementById("feedback-overlay").classList.add("hidden");
    return;
  }
  const resp = await apiFetch("/feedback", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      message_id: ft.message_id,
      trace_id: ft.trace_id,
      trace_created_at: ft.trace_created_at,
      rating: ft.rating,
      issue_tags: Array.from(state.selectedFeedbackTags),
      comment: document.getElementById("fb-comment").value.trim(),
    }),
  });
  const d = await resp.json().catch(() => ({}));
  document.getElementById("feedback-overlay").classList.add("hidden");
  if (resp.ok) {
    if (state.lastFeedbackBtn) {
      state.lastFeedbackBtn.style.borderColor = ft.rating > 0 ? "var(--ok-border)" : "var(--warn-border)";
      state.lastFeedbackBtn.style.color = ft.rating > 0 ? "var(--ok-text)" : "var(--warn-text)";
    }
    if (ft.rating < 0) {
      document.getElementById("disclaimer-fb-id").textContent =
        `纠错记录已写入管理员维护台账（单号：${d.feedback_id}），root / 文档管理员将结合本次问题与返回页码尽快核查修正。`;
      document.getElementById("disclaimer-overlay").classList.remove("hidden");
    } else {
      showToast(`感谢好评！已沉淀至质量反馈台账（${d.feedback_id}）`);
    }
  } else {
    showToast(d?.error?.message || "反馈提交失败", "err");
  }
});
document.getElementById("disclaimer-close").addEventListener("click", () => {
  document.getElementById("disclaimer-overlay").classList.add("hidden");
});
document.getElementById("versions-close").addEventListener("click", () => {
  document.getElementById("versions-overlay").classList.add("hidden");
});

document.getElementById("refresh-docs-btn").addEventListener("click", loadDocuments);
document.getElementById("refresh-models-btn").addEventListener("click", loadModelsTable);
document.getElementById("refresh-traces-btn").addEventListener("click", () => {
  loadTraces();
  if (canViewFeedbackBoard(state.user?.role)) loadFeedback();
});
document.getElementById("refresh-feedback-btn").addEventListener("click", loadFeedback);
document.getElementById("refresh-users-btn").addEventListener("click", () => { loadUsers(); loadApprovals(); });
document.getElementById("refresh-approvals-btn").addEventListener("click", loadApprovals);
document.getElementById("refresh-audit-btn").addEventListener("click", loadAuditLogs);

initSession();


// ==================== V2 Integrated Diagram Inspector in V1 Chat ====================
(function initV1DiagramPreview() {
  const diag = {
    docId: "",
    fileName: "",
    page: 1,
    pageCount: 0,
    mode: "diagram",
    diagramIndex: 0,
    diagramCount: 0,
    dpi: 200,
    hdModal: false,
    token: "",
    blobUrl: "",
    scale: 1,
    baseW: 0,
    panX: 0,
    panY: 0,
    dragging: false,
    sx: 0,
    sy: 0,
    ox: 0,
    oy: 0,
  };

  function computeBaseWidth() {
    const img = document.getElementById("v1-diag-img");
    const stage = document.getElementById("v1-diag-stage");
    if (!img || !stage || !img.naturalWidth || !img.naturalHeight) return 0;
    const availW = Math.max(240, stage.clientWidth - 24);
    const availH = Math.max(240, stage.clientHeight - 24);
    const fitScale = Math.min(availW / img.naturalWidth, availH / img.naturalHeight, 1);
    return Math.max(120, Math.round(img.naturalWidth * fitScale));
  }

  function applyTransform() {
    const layer = document.getElementById("v1-diag-layer");
    const img = document.getElementById("v1-diag-img");
    const resetBtn = document.getElementById("v1-diag-zoom-reset");
    if (!diag.baseW) diag.baseW = computeBaseWidth();
    if (img && diag.baseW > 0) {
      // 直接改变真实像素宽度（不用 CSS scale），浏览器直接从 300 DPI 原图全分辨率重采样，绝不发虚！
      img.style.width = `${Math.round(diag.baseW * diag.scale)}px`;
      img.style.height = "auto";
    }
    if (layer) {
      layer.style.transform = `translate(${Math.round(diag.panX)}px, ${Math.round(diag.panY)}px)`;
      layer.classList.toggle("dragging", diag.dragging);
    }
    if (resetBtn) resetBtn.textContent = `${Math.round(diag.scale * 100)}%`;
  }

  function resetTransform() {
    diag.baseW = computeBaseWidth();
    diag.scale = 1;
    diag.panX = 0;
    diag.panY = 0;
    applyTransform();
  }

  function setErr(msg) {
    const el = document.getElementById("v1-diag-err");
    if (!el) return;
    el.textContent = msg || "";
    el.classList.toggle("hidden", !msg);
  }

  function renderModeButtons() {
    const wrap = document.getElementById("v1-diag-mode-btns");
    if (!wrap) return;
    const btns = [];
    if (diag.diagramCount > 1) {
      for (let i = 0; i < diag.diagramCount; i += 1) {
        const active = diag.mode === "diagram" && diag.diagramIndex === i ? " active" : "";
        btns.push(`<button type="button" class="btn-ghost v1-tbtn${active}" data-v1-didx="${i}">图示 ${i + 1}</button>`);
      }
    } else {
      const active = diag.mode === "diagram" ? " active" : "";
      btns.push(`<button type="button" class="btn-ghost v1-tbtn${active}" data-v1-didx="0">图示裁剪</button>`);
    }
    const fullActive = diag.mode === "full" ? " active" : "";
    btns.push(`<button type="button" class="btn-ghost v1-tbtn${fullActive}" data-v1-full="1">整页原图</button>`);
    wrap.innerHTML = btns.join("");
  }

  async function fetchImage() {
    if (!diag.docId || !diag.token) return;
    setErr("");
    const foot = document.getElementById("v1-diag-foot");
    const reqDpi = diag.hdModal ? 300 : diag.dpi;
    if (foot) foot.textContent = `独立沙箱 ${reqDpi} DPI 高清渲染中...`;
    const params = new URLSearchParams({ dpi: String(reqDpi), mode: diag.mode });
    if (diag.mode === "diagram") params.set("diagram_index", String(diag.diagramIndex));
    try {
      const res = await fetch(
        `/api/v1/documents/${encodeURIComponent(diag.docId)}/pages/${diag.page}/preview?${params}`,
        {
          credentials: "same-origin",
          headers: { "X-Preview-Token": diag.token, Accept: "image/webp,image/jpeg,*/*" },
        }
      );
      if (!res.ok) {
        let msg = `预览失败（HTTP ${res.status}）`;
        try {
          const j = await res.json();
          msg = j?.error?.message || j?.detail || msg;
        } catch (_) {}
        throw new Error(msg);
      }
      if (diag.mode === "diagram") {
        const cnt = Number(res.headers.get("X-Diagram-Count") || "0");
        if (!Number.isNaN(cnt)) diag.diagramCount = cnt;
      }
      const actualMode = res.headers.get("X-Render-Mode") || "full";
      const blob = await res.blob();
      if (diag.blobUrl) URL.revokeObjectURL(diag.blobUrl);
      diag.blobUrl = URL.createObjectURL(blob);
      const img = document.getElementById("v1-diag-img");
      const layer = document.getElementById("v1-diag-layer");
      const empty = document.getElementById("v1-diag-empty");
      if (layer) layer.classList.remove("hidden");
      if (empty) empty.classList.add("hidden");
      if (img) {
        img.onload = () => {
          diag.baseW = 0;
          resetTransform();
        };
        img.src = diag.blobUrl;
      }
      renderModeButtons();
      if (foot) {
        const label = actualMode === "diagram" ? `示意图 ${diag.diagramIndex + 1}/${Math.max(1, diag.diagramCount)}` : "整页原图";
        foot.textContent = `${label} · ${reqDpi} DPI · ${(blob.size / 1024).toFixed(1)} KB · 滚轮缩放 / 左键拖拉 / 双击复位`;
      }
    } catch (err) {
      setErr(err.message || String(err));
    }
  }

  let diagHomeParent = null;
  let diagHomeNextSibling = null;

  function setHdModalState(open) {
    const pane = document.getElementById("inspector-diagram");
    const btn = document.getElementById("v1-diag-open-hd");
    if (!pane) return;
    diag.hdModal = Boolean(open);
    if (diag.hdModal) {
      if (pane.parentNode !== document.body) {
        diagHomeParent = pane.parentNode;
        diagHomeNextSibling = pane.nextSibling;
        document.body.appendChild(pane);
      }
      pane.classList.remove("hidden");
      pane.classList.add("hd-modal");
    } else {
      pane.classList.remove("hd-modal");
      if (diagHomeParent && pane.parentNode === document.body) {
        diagHomeParent.insertBefore(pane, diagHomeNextSibling);
        const activeInsp = document.querySelector(".insp-tab.active")?.dataset?.insp;
        pane.classList.toggle("hidden", activeInsp !== "diagram");
      }
    }
    if (btn) btn.textContent = diag.hdModal ? "✕ 关闭大图 (ESC)" : "🔍 高清大图";
    diag.baseW = 0;
  }

  async function openDiagram(docId, fileName, page, switchTab = true, options = {}) {
    if (!docId) return;
    const openFullscreen = Boolean(options.fullscreen);
    if (openFullscreen) {
      setHdModalState(true);
    } else if (switchTab) {
      switchInspectorTab("diagram");
    }
    diag.docId = docId;
    diag.fileName = fileName || docId;
    diag.page = Math.max(1, Number(page) || 1);
    diag.mode = options.mode || "diagram";
    diag.diagramIndex = 0;
    diag.diagramCount = 0;
    const titleEl = document.getElementById("v1-diag-title");
    const pageEl = document.getElementById("v1-diag-page");
    const pageInp = document.getElementById("v1-diag-page-input");
    if (titleEl) titleEl.textContent = diag.fileName;
    if (pageEl) pageEl.textContent = `P.${diag.page}`;
    if (pageInp) pageInp.value = String(diag.page);
    setErr("");
    try {
      const res = await apiFetch(
        `/documents/${encodeURIComponent(diag.docId)}/pages/${diag.page}/preview-token`,
        { method: "POST" }
      );
      if (!res.ok) {
        const j = await res.json().catch(() => ({}));
        throw new Error(j?.error?.message || `签发预览令牌失败（HTTP ${res.status}）`);
      }
      const data = await res.json();
      diag.token = data.preview_token;
      diag.pageCount = Number(data.page_count || 0);
      if (pageInp && diag.pageCount > 0) pageInp.max = String(diag.pageCount);
      if (pageEl) {
        const total = diag.pageCount > 0 ? ` / ${diag.pageCount}` : "";
        const printed = data.printed_page_label ? ` · 印${data.printed_page_label}` : "";
        pageEl.textContent = `P.${diag.page}${total}${printed}`;
      }
      await fetchImage();
    } catch (err) {
      setErr(err.message || String(err));
    }
  }

  window.openV1DiagramPreview = openDiagram;

  // Bind delegated click events for citation "查看示意图" & toolbar controls
  document.addEventListener("click", (e) => {
    const hdDocBtn = e.target.closest("[data-open-hd-doc]");
    if (hdDocBtn) {
      openDiagram(
        hdDocBtn.dataset.openHdDoc,
        hdDocBtn.dataset.openHdName,
        1,
        false,
        { fullscreen: true, mode: "full" }
      );
      return;
    }
    const openBtn = e.target.closest("[data-open-diag-doc]");
    if (openBtn) {
      openDiagram(
        openBtn.dataset.openDiagDoc,
        openBtn.dataset.openDiagName,
        Number(openBtn.dataset.openDiagPage) || 1,
        true
      );
      return;
    }
    const idxBtn = e.target.closest("[data-v1-didx]");
    if (idxBtn && diag.docId) {
      diag.mode = "diagram";
      diag.diagramIndex = Number(idxBtn.dataset.v1Didx) || 0;
      fetchImage();
      return;
    }
    if (e.target.closest("[data-v1-full]") && diag.docId) {
      diag.mode = "full";
      fetchImage();
      return;
    }
    if (e.target.id === "v1-diag-open-hd") {
      setHdModalState(!diag.hdModal);
      if (diag.docId && diag.token) fetchImage();
    } else if (e.target.id === "v1-diag-zoom-in") {
      diag.scale = Math.min(5, Number((diag.scale + 0.25).toFixed(2)));
      applyTransform();
    } else if (e.target.id === "v1-diag-zoom-out") {
      diag.scale = Math.max(0.5, Number((diag.scale - 0.25).toFixed(2)));
      applyTransform();
    } else if (e.target.id === "v1-diag-zoom-reset") {
      resetTransform();
    } else if (e.target.id === "v1-diag-prev" && diag.docId && diag.page > 1) {
      openDiagram(diag.docId, diag.fileName, diag.page - 1, false, { fullscreen: diag.hdModal, mode: diag.mode });
    } else if (e.target.id === "v1-diag-next" && diag.docId) {
      if (!diag.pageCount || diag.page < diag.pageCount) {
        openDiagram(diag.docId, diag.fileName, diag.page + 1, false, { fullscreen: diag.hdModal, mode: diag.mode });
      }
    }
  });

  const pageInpEl = document.getElementById("v1-diag-page-input");
  if (pageInpEl) {
    pageInpEl.addEventListener("keydown", (e) => {
      if (e.key !== "Enter" || !diag.docId) return;
      const target = Math.max(1, Number(pageInpEl.value) || 1);
      const bounded = diag.pageCount > 0 ? Math.min(diag.pageCount, target) : target;
      openDiagram(diag.docId, diag.fileName, bounded, false, { fullscreen: diag.hdModal, mode: diag.mode });
    });
  }

  window.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && diag.hdModal) {
      setHdModalState(false);
    }
  });

  // Mouse wheel direct zoom + left-button drag pan + double-click reset
  const stage = document.getElementById("v1-diag-stage");
  if (stage) {
    stage.addEventListener(
      "wheel",
      (e) => {
        if (!diag.blobUrl) return;
        e.preventDefault();
        const factor = e.deltaY < 0 ? 1.15 : 1 / 1.15;
        diag.scale = Math.min(4, Math.max(0.5, Number((diag.scale * factor).toFixed(3))));
        applyTransform();
      },
      { passive: false }
    );
    stage.addEventListener("mousedown", (e) => {
      if (e.button !== 0 || !diag.blobUrl) return;
      e.preventDefault();
      diag.dragging = true;
      diag.sx = e.clientX;
      diag.sy = e.clientY;
      diag.ox = diag.panX;
      diag.oy = diag.panY;
      applyTransform();
    });
    stage.addEventListener("dblclick", resetTransform);
  }
  window.addEventListener("mousemove", (e) => {
    if (!diag.dragging) return;
    diag.panX = diag.ox + (e.clientX - diag.sx);
    diag.panY = diag.oy + (e.clientY - diag.sy);
    applyTransform();
  });
  window.addEventListener("mouseup", () => {
    if (!diag.dragging) return;
    diag.dragging = false;
    applyTransform();
  });
})();


// ==================== Encrypted Evaluation Flywheel Tab ====================
let cachedEvalRuns = [];

function fmtPct(v) {
  if (v === null || v === undefined || Number.isNaN(Number(v))) return "-";
  return `${(Number(v) * 100).toFixed(1)}%`;
}

function fmtNum(v, digits = 3) {
  if (v === null || v === undefined || Number.isNaN(Number(v))) return "-";
  return Number(v).toFixed(digits);
}

function renderEvalMetricCard(label, valueText, subText, ok, pctWidth) {
  const badgeCls = ok ? "badge-ok" : "badge-l4";
  const badgeTxt = ok ? "达标" : "未达标";
  const barW = Math.max(0, Math.min(100, Math.round(Number(pctWidth || 0))));
  const barBg = ok
    ? "linear-gradient(90deg, #0ea5e9, #10b981)"
    : "linear-gradient(90deg, #f59e0b, #ef4444)";
  const valFontSize = String(valueText).length > 8 ? "19px" : "24px";
  return `<div class="kpi-card" style="display:flex;flex-direction:column;justify-content:space-between;">
    <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px;min-height:36px;">
      <span class="kpi-label" style="line-height:1.35;">${escapeHtml(label)}</span>
      <span class="badge ${badgeCls}" style="font-size:10.5px;padding:2px 7px;white-space:nowrap;flex-shrink:0;">${badgeTxt}</span>
    </div>
    <div>
      <div class="kpi-val" style="font-size:${valFontSize};white-space:nowrap;line-height:1.25;">${escapeHtml(valueText)}</div>
      <div class="score-bar-track" style="margin:8px 0 6px;">
        <div class="score-bar-fill" style="width:${barW}%;background:${barBg};"></div>
      </div>
      <div style="font-size:11.5px;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;" title="${escapeHtml(subText)}">${escapeHtml(subText)}</div>
    </div>
  </div>`;
}

function renderEvalRunOverview(run, showDetails = false) {
  const kpiRow = document.getElementById("eval-kpi-row");
  const banner = document.getElementById("eval-kpi-banner");
  const detWrap = document.getElementById("eval-case-details-wrap");
  const detTitle = document.getElementById("eval-case-details-title");
  const detTable = document.getElementById("eval-case-details-table");
  if (!kpiRow || !banner) return;

  if (!run) {
    banner.classList.add("hidden");
    kpiRow.innerHTML = `<div style="grid-column:1/-1;text-align:center;color:var(--muted);padding:18px;border:1px dashed var(--border-strong);border-radius:10px;">
      暂无评测记录。点击右上角「▶ 一键运行评测」或在命令行执行 <code>python eval/run_ablation.py</code> 后，此处将实时展示 Recall@5、Context Recall@3、MRR@5 与准确率指标。
    </div>`;
    if (detWrap) detWrap.classList.add("hidden");
    return;
  }

  const s = run.summary_metrics || {};
  const r5 = Number(s.recall_at_5 ?? 0);
  const r3 = Number(s.context_recall_at_3 ?? 0);
  const mrr = Number(s.mrr_at_5 ?? 0);
  const modelAcc = Number(s.model_accuracy ?? 0);
  const safetyRet = Number(s.safety_warning_retention ?? 0);
  const refAcc = Number(s.refusal_accuracy ?? 0);
  const frr = Number(s.false_refusal_rate ?? 0);
  const vTpr = Number(s.verifier_tpr ?? 0);
  const vFpr = Number(s.verifier_fpr ?? 0);
  const passed = Boolean(run.passed_acceptance ?? s.passed_acceptance);
  const failedGates = Array.isArray(s.failed_gates) ? s.failed_gates : [];
  const srcLabel = (run.config_snapshot && run.config_snapshot.source) || "-";
  const caseCnt = s.case_count ?? (Array.isArray(run.case_details) ? run.case_details.length : "-");

  banner.classList.remove("hidden");
  const bannerCls = passed ? "verify-banner ok" : "safety-banner warning";
  const modeLabel = run.mode === "fixed_baseline_dense_only" ? "对照组：纯向量 Baseline" : "生产组：混合检索 + Rerank";
  const gatesHtml = passed
    ? `全部验收门禁通过（<code>${escapeHtml(run.run_id)}</code> · ${escapeHtml(modeLabel)} · 数据源 <code>${escapeHtml(srcLabel)}</code> · ${escapeHtml(caseCnt)} 题）`
    : `<b>存在未达标门禁：</b>${failedGates.map((g) => `<code>${escapeHtml(g)}</code>`).join(" · ")} （<code>${escapeHtml(run.run_id)}</code> · ${escapeHtml(modeLabel)}）`;
  banner.innerHTML = `<div class="${bannerCls}" style="display:block;padding:10px 12px;border-radius:9px;font-size:12.5px;line-height:1.6;">
    ${passed ? "✅ " : "⚠️ "}${gatesHtml}
  </div>`;

  kpiRow.innerHTML = [
    renderEvalMetricCard("Recall@5（页级召回率）", fmtPct(r5), "PRD 验收门槛 ≥ 90.0%", r5 >= 0.9, r5 * 100),
    renderEvalMetricCard("Context Recall@3（上下文召回）", fmtPct(r3), "PRD 验收门槛 ≥ 88.0%", r3 >= 0.88, r3 * 100),
    renderEvalMetricCard("MRR@5（首命中倒数排名）", fmtNum(mrr, 3), "PRD 验收门槛 ≥ 0.800", mrr >= 0.8, mrr * 100),
    renderEvalMetricCard("防串台准确率 / 安全警示保留", `${fmtPct(modelAcc)} / ${fmtPct(safetyRet)}`, "门槛：型号 ≥ 98% · 警示 = 100%", modelAcc >= 0.98 && safetyRet >= 1.0, modelAcc * 100),
    renderEvalMetricCard("拒答准确率 / 误拒率 (FRR)", `${fmtPct(refAcc)} / ${fmtPct(frr)}`, "门槛：拒答 ≥ 95% · 误拒 ≤ 5%", refAcc >= 0.95 && frr <= 0.05, refAcc * 100),
    renderEvalMetricCard("校验器抓错率 TPR / 误报 FPR", `${fmtPct(vTpr)} / ${fmtPct(vFpr)}`, "门槛：TPR ≥ 95% · FPR ≤ 5%", vTpr >= 0.95 && vFpr <= 0.05, vTpr * 100),
  ].join("");

  if (detWrap && detTable && detTitle) {
    const details = Array.isArray(run.case_details) ? run.case_details : [];
    if (showDetails && details.length) {
      detWrap.classList.remove("hidden");
      detTitle.textContent = `逐题命中明细 · ${run.run_id}（共 ${details.length} 题）`;
      const hitBadge = (v) =>
        v === null || v === undefined
          ? `<span style="color:var(--muted);">-</span>`
          : v
            ? `<span class="badge badge-ok">命中</span>`
            : `<span class="badge badge-l4">未中</span>`;
      const dRows = details
        .map(
          (d) => `<tr>
          <td><code>${escapeHtml(d.case_id)}</code></td>
          <td><span class="badge">${escapeHtml(d.category || "-")}</span></td>
          <td style="max-width:260px;">${escapeHtml(d.query || "-")}</td>
          <td>${hitBadge(d.recall_at_5_hit)}</td>
          <td>${hitBadge(d.context_recall_at_3_hit)}</td>
          <td><code>${fmtNum(d.mrr_at_5, 3)}</code></td>
          <td>${hitBadge(d.model_match_ok)}</td>
          <td>${d.should_refuse ? (d.refused ? `<span class="badge badge-ok">正确拒答</span>` : `<span class="badge badge-l4">漏拒答</span>`) : (d.refused ? `<span class="badge badge-l4">误拒答</span>` : `<span class="badge badge-ok">正常放行</span>`)}</td>
          <td><code>${fmtNum(d.top1_score, 4)}</code></td>
          <td><code>${escapeHtml((d.returned_pages || []).join(", ") || "-")}</code></td>
        </tr>`
        )
        .join("");
      detTable.innerHTML = `<table class="data-table">
        <thead><tr><th>用例ID</th><th>类别</th><th>问题</th><th>R@5</th><th>CR@3</th><th>MRR@5</th><th>型号</th><th>拒答状态</th><th>Top1分</th><th>返回页码</th></tr></thead>
        <tbody>${dRows}</tbody>
      </table>`;
    } else {
      detWrap.classList.add("hidden");
    }
  }
}

async function loadEvalRuns(preferredRunId = null, showDetails = false) {
  const wrap = document.getElementById("eval-runs-table-wrap");
  const errEl = document.getElementById("eval-runs-err");
  if (!wrap) return;
  if (errEl) {
    errEl.textContent = "";
    errEl.classList.add("hidden");
  }
  wrap.innerHTML = `<div style="color:var(--muted);padding:16px;text-align:center;">正在加载召回率与准确率评测记录...</div>`;
  try {
    const resp = await apiFetch("/eval/runs?limit=20");
    if (!resp.ok) {
      const j = await resp.json().catch(() => ({}));
      throw new Error(j?.error?.message || `加载评测记录失败（HTTP ${resp.status}）`);
    }
    const data = await resp.json();
    cachedEvalRuns = data.items || [];
    const activeRun =
      (preferredRunId && cachedEvalRuns.find((r) => r.run_id === preferredRunId)) ||
      cachedEvalRuns[0] ||
      null;
    renderEvalRunOverview(activeRun, showDetails);

    const rows = cachedEvalRuns
      .map((r) => {
        const s = r.summary_metrics || {};
        const passed = Boolean(r.passed_acceptance ?? s.passed_acceptance);
        const ts = String(r.created_at || "").slice(0, 19).replace("T", " ");
        const src = (r.config_snapshot && r.config_snapshot.source) || "-";
        return `<tr>
          <td><code>${escapeHtml(r.run_id)}</code></td>
          <td><code>${escapeHtml(r.mode)}</code><div style="font-size:11px;color:var(--muted);">${escapeHtml(r.collection_name)} · ${escapeHtml(src)}</div></td>
          <td><b>${fmtPct(s.recall_at_5)}</b></td>
          <td>${fmtPct(s.context_recall_at_3)}</td>
          <td><code>${fmtNum(s.mrr_at_5, 3)}</code></td>
          <td>${fmtPct(s.model_accuracy)}</td>
          <td>${fmtPct(s.safety_warning_retention)}</td>
          <td>${fmtPct(s.refusal_accuracy)} / ${fmtPct(s.false_refusal_rate)}</td>
          <td>${fmtPct(s.verifier_tpr)} / ${fmtPct(s.verifier_fpr)}</td>
          <td><span class="badge ${passed ? "badge-ok" : "badge-l4"}">${passed ? "PASS" : "FAIL"}</span></td>
          <td style="font-size:11.5px;color:var(--muted);">${escapeHtml(ts)}</td>
          <td><button type="button" class="btn-ghost v1-tbtn" data-view-eval-run="${escapeHtml(r.run_id)}">查看明细</button></td>
        </tr>`;
      })
      .join("");

    wrap.innerHTML = `<table class="data-table">
      <thead><tr><th>评测单号</th><th>实验组 / 库</th><th>Recall@5</th><th>CR@3</th><th>MRR@5</th><th>防串台</th><th>警示保留</th><th>拒答/误拒</th><th>校验TPR/FPR</th><th>验收</th><th>时间</th><th>操作</th></tr></thead>
      <tbody>${rows || `<tr><td colspan="12" style="text-align:center;color:var(--muted);padding:20px;">暂无历史评测记录</td></tr>`}</tbody>
    </table>`;
  } catch (err) {
    if (errEl) {
      errEl.textContent = err.message || String(err);
      errEl.classList.remove("hidden");
    }
    wrap.innerHTML = "";
  }
}

async function loadEvalFlywheel() {
  const wrap = document.getElementById("flywheel-table-wrap");
  const errEl = document.getElementById("flywheel-err");
  const splitSel = document.getElementById("flywheel-split-select");
  if (!wrap) return;
  if (errEl) {
    errEl.textContent = "";
    errEl.classList.add("hidden");
  }
  const split = splitSel ? splitSel.value : "regression";
  wrap.innerHTML = `<div style="color:var(--muted);padding:20px;text-align:center;">正在查询加密评测库...</div>`;
  try {
    const resp = await apiFetch(`/eval/cases?split=${encodeURIComponent(split)}`);
    if (!resp.ok) {
      const j = await resp.json().catch(() => ({}));
      throw new Error(j?.error?.message || `加载评测库失败（HTTP ${resp.status}）`);
    }
    const data = await resp.json();
    const items = data.items || [];
    const isSecAdmin = state.user?.role === "sec_admin";
    const rows = items
      .map((c) => {
        const qText = c.question_plain || "[L3 AES-256-GCM 密文保护 · 仅元数据可见]";
        const pages = Array.isArray(c.expected_pages) && c.expected_pages.length ? c.expected_pages.join(", ") : "-";
        const actionHtml =
          isSecAdmin && c.review_status === "pending"
            ? `<button type="button" class="btn-primary v1-tbtn" data-eval-review-id="${escapeHtml(c.case_id)}" data-eval-decision="approved">通过</button>
               <button type="button" class="btn-ghost v1-tbtn" data-eval-review-id="${escapeHtml(c.case_id)}" data-eval-decision="rejected">驳回</button>`
            : `<span style="color:var(--muted);font-size:12px;">${isSecAdmin ? "已处理" : "仅 sec_admin 可审"}</span>`;
        return `<tr>
          <td><code>${escapeHtml(c.case_id)}</code></td>
          <td>${sensitivityBadge(c.sensitivity)}</td>
          <td><span class="badge">${escapeHtml(c.review_status)}</span></td>
          <td>${escapeHtml(qText)}</td>
          <td><code>${escapeHtml(pages)}</code></td>
          <td><code>${escapeHtml(c.content_reviewed_by || "-")}</code></td>
          <td>${actionHtml}</td>
        </tr>`;
      })
      .join("");
    wrap.innerHTML = `<table class="data-table">
      <thead><tr><th>样本编号</th><th>密级</th><th>审核状态</th><th>问题内容 / 加密态</th><th>期望页码</th><th>内容复核人</th><th>元数据审核</th></tr></thead>
      <tbody>${rows || `<tr><td colspan="7" style="text-align:center;color:var(--muted);padding:24px;">当前分层（${escapeHtml(split)}）暂无评测样本。</td></tr>`}</tbody>
    </table>`;
  } catch (err) {
    if (errEl) {
      errEl.textContent = err.message || String(err);
      errEl.classList.remove("hidden");
    }
    wrap.innerHTML = "";
  }
}

document.addEventListener("click", async (e) => {
  if (e.target.id === "refresh-flywheel-btn") {
    loadEvalFlywheel();
    return;
  }
  if (e.target.id === "refresh-eval-runs-btn") {
    loadEvalRuns();
    return;
  }
  if (e.target.id === "eval-case-details-close") {
    const detWrap = document.getElementById("eval-case-details-wrap");
    if (detWrap) detWrap.classList.add("hidden");
    return;
  }
  const viewRunBtn = e.target.closest("[data-view-eval-run]");
  if (viewRunBtn) {
    const run = cachedEvalRuns.find((r) => r.run_id === viewRunBtn.dataset.viewEvalRun);
    if (run) {
      renderEvalRunOverview(run, true);
      if (!Array.isArray(run.case_details) || !run.case_details.length) {
        showToast("已切换指标看板至该次记录（离线脚本记录无逐题明细）");
      }
    }
    return;
  }
  if (e.target.id === "run-eval-btn") {
    const btn = e.target;
    const errEl = document.getElementById("eval-runs-err");
    const source = document.getElementById("eval-run-source")?.value || "sample";
    const mode = document.getElementById("eval-run-mode")?.value || "prod_hybrid_rerank";
    if (errEl) {
      errEl.textContent = "";
      errEl.classList.add("hidden");
    }
    btn.disabled = true;
    const oldText = btn.textContent;
    btn.textContent = "⏳ 正在评测检索指标...";
    try {
      const resp = await apiFetch("/eval/runs/execute", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ source, mode }),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        throw new Error(data?.error?.message || `评测执行失败（HTTP ${resp.status}）`);
      }
      const s = data.summary_metrics || {};
      showToast(
        `评测完成（${data.run_id}）：Recall@5 ${fmtPct(s.recall_at_5)} · MRR@5 ${fmtNum(s.mrr_at_5, 3)}`,
        data.passed_acceptance ? "ok" : "err"
      );
      await loadEvalRuns(data.run_id, true);
    } catch (err) {
      if (errEl) {
        errEl.textContent = err.message || String(err);
        errEl.classList.remove("hidden");
      }
      showToast(err.message || "评测失败", "err");
    } finally {
      btn.disabled = false;
      btn.textContent = oldText;
    }
    return;
  }
  const revBtn = e.target.closest("[data-eval-review-id]");
  if (revBtn) {
    const caseId = revBtn.dataset.evalReviewId;
    const decision = revBtn.dataset.evalDecision;
    const resp = await apiFetch(`/eval/cases/${encodeURIComponent(caseId)}/review`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ decision, review_note: `主控制台审核：${decision}` }),
    });
    if (resp.ok) {
      showToast(`评测样本已${decision === "approved" ? "通过" : "驳回"}`);
      loadEvalFlywheel();
    } else {
      const j = await resp.json().catch(() => ({}));
      showToast(j?.error?.message || "审核操作失败", "err");
    }
  }
});

document.addEventListener("change", (e) => {
  if (e.target.id === "flywheel-split-select") loadEvalFlywheel();
});


// ==================== V2.2 Chat Image Upload & Paste (PNG/JPEG/WebP <= 4MB) ====================
(function initChatImageUpload() {
  const MAX_BYTES = 4 * 1024 * 1024;
  const ALLOWED_TYPES = new Set(["image/png", "image/jpeg", "image/webp"]);

  function clearPendingChatImage() {
    state.pendingChatImageBase64 = null;
    const bar = document.getElementById("chat-img-preview-bar");
    const inp = document.getElementById("chat-img-input");
    const thumb = document.getElementById("chat-img-thumb");
    if (bar) bar.classList.add("hidden");
    if (inp) inp.value = "";
    if (thumb) thumb.removeAttribute("src");
  }
  window.clearPendingChatImage = clearPendingChatImage;

  function loadImageFile(file) {
    if (!file) return;
    if (!ALLOWED_TYPES.has(file.type)) {
      showToast("仅支持 PNG、JPEG 或 WebP 格式图片", "err");
      return;
    }
    if (file.size > MAX_BYTES) {
      showToast("图片体积超过 4 MB 上限，请压缩后再上传", "err");
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      state.pendingChatImageBase64 = String(reader.result || "");
      const bar = document.getElementById("chat-img-preview-bar");
      const thumb = document.getElementById("chat-img-thumb");
      const nameEl = document.getElementById("chat-img-name");
      if (thumb) thumb.src = state.pendingChatImageBase64;
      if (nameEl) nameEl.textContent = `${file.name || "粘贴截图"} (${(file.size / 1024).toFixed(1)} KB)`;
      if (bar) bar.classList.remove("hidden");
    };
    reader.readAsDataURL(file);
  }

  const btn = document.getElementById("chat-img-btn");
  const fileInp = document.getElementById("chat-img-input");
  const clearBtn = document.getElementById("chat-img-clear");
  const chatInput = document.getElementById("chat-input");

  if (btn && fileInp) btn.addEventListener("click", () => fileInp.click());
  if (fileInp) fileInp.addEventListener("change", () => loadImageFile(fileInp.files?.[0]));
  if (clearBtn) clearBtn.addEventListener("click", clearPendingChatImage);
  if (chatInput) {
    chatInput.addEventListener("paste", (e) => {
      const items = e.clipboardData?.items || [];
      for (const item of items) {
        if (item.type && item.type.startsWith("image/")) {
          const f = item.getAsFile();
          if (f) {
            e.preventDefault();
            loadImageFile(f);
            break;
          }
        }
      }
    });
  }
})();


// ==================== V2.0 Feedback Promote-to-Eval & Auditor Watermark Trace ====================
document.addEventListener("click", async (e) => {
  const promoBtn = e.target.closest("[data-promote-fb]");
  if (promoBtn) {
    const fbId = promoBtn.dataset.promoteFb;
    const pagesRaw = window.prompt("可选：输入期望命中的 PDF 物理页码（多个用逗号分隔，如 12,13；留空直接提交）：", "");
    if (pagesRaw === null) return;
    const expectedPages = pagesRaw
      .split(/[,，\s]+/)
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isInteger(n) && n > 0);
    const resp = await apiFetch(`/feedback/${encodeURIComponent(fbId)}/promote-to-eval`, {
      method: "POST",
      body: JSON.stringify({ expected_pages: expectedPages, expected_points: [] }),
    });
    if (resp.ok) {
      const data = await resp.json();
      showToast(`已沉淀至加密评测回归集（${data.case_id}），等待 sec_admin 审核`);
    } else {
      const j = await resp.json().catch(() => ({}));
      showToast(j?.error?.message || `沉淀失败（HTTP ${resp.status}）`, "err");
    }
    return;
  }

  if (e.target.id === "wm-lookup-btn") {
    const inp = document.getElementById("wm-lookup-input");
    const out = document.getElementById("wm-lookup-result");
    const wid = (inp?.value || "").trim();
    if (!wid) {
      showToast("请输入 16 位 watermark_id", "err");
      return;
    }
    if (out) out.innerHTML = `<div style="color:var(--muted);font-size:12.5px;">正在取证查询并写入审计日志...</div>`;
    const resp = await apiFetch(`/audit/watermarks/${encodeURIComponent(wid)}`);
    if (!resp.ok) {
      const j = await resp.json().catch(() => ({}));
      if (out) out.innerHTML = `<div class="error-box">${escapeHtml(j?.error?.message || `未找到记录（HTTP ${resp.status}）`)}</div>`;
      if (typeof loadAuditLogs === "function") loadAuditLogs();
      return;
    }
    const r = await resp.json();
    if (out) {
      out.innerHTML = `<div class="verify-banner ok" style="display:block;line-height:1.7;">
        <b>✅ 盲水印溯源命中：</b><code>${escapeHtml(r.watermark_id)}</code><br/>
        查看人：<b>${escapeHtml(r.username)}</b>（<code>${escapeHtml(r.user_id)}</code>） · 出口 IP：<code>${escapeHtml(r.client_ip)}</code><br/>
        文档 ID：<code>${escapeHtml(r.doc_id)}</code> · 物理页码：<b>P.${escapeHtml(r.pdf_page_index)}</b> · 时间：<code>${escapeHtml(String(r.created_at || "").slice(0, 19).replace("T", " "))}</code>
      </div>`;
    }
    if (typeof loadAuditLogs === "function") loadAuditLogs();
  }
});

// ==================== V2.4/V2.6 Cloud Track-C Consent & Pre-Send Preview Modal ====================
(function initCloudTrackCControls() {
  state.cloudStatus = { enabled: false, eligible_docs: [], eligible_doc_count: 0, provider_mode: "", model: "" };

  async function refreshCloudStatus() {
    if (!state.user) return;
    const wrap = document.getElementById("cloud-consent-wrap");
    const cb = document.getElementById("cloud-consent-checkbox");
    const lbl = document.getElementById("cloud-consent-label");
    if (!wrap || !cb) return;
    try {
      const resp = await apiFetch("/chat/cloud-status");
      if (!resp.ok) {
        wrap.classList.add("hidden");
        return;
      }
      const data = await resp.json();
      state.cloudStatus = data;
      if (data.enabled) {
        wrap.classList.remove("hidden");
        const modelLabel = (data.model || "").trim();
        const cnt = data.eligible_doc_count || 0;
        let detail = "";
        if (!data.gateway_reachable) {
          detail = `网关离线·自动回退本地`;
        } else if (data.upstream_reachable === false) {
          detail = `主算力离线·低密容灾就绪·${cnt}本已授权`;
        } else if (data.provider_mode === "self_hosted_sglang") {
          detail = `私有算力${modelLabel ? "·" + modelLabel : ""}·无历史·${cnt}本已授权`;
        } else {
          detail = `外部API${modelLabel ? "·" + modelLabel : ""}·仅低密·无历史·${cnt}本已授权`;
        }
        if (lbl) {
          lbl.textContent = `跨手册深度排查（${detail}）`;
        }
        syncCloudCheckboxImageGuard();
      } else {
        cb.checked = false;
        wrap.classList.add("hidden");
      }
    } catch (_err) {
      wrap.classList.add("hidden");
    }
  }

  function syncCloudCheckboxImageGuard() {
    const cb = document.getElementById("cloud-consent-checkbox");
    const wrap = document.getElementById("cloud-consent-wrap");
    if (!cb || !wrap) return;
    const hasImg = Boolean(state.pendingChatImageBase64);
    if (hasImg) {
      cb.checked = false;
      cb.disabled = true;
      wrap.style.opacity = "0.55";
      wrap.title = "带图请求仅走本地处理，禁止进入外部云端通道";
    } else {
      cb.disabled = false;
      wrap.style.opacity = "1";
      wrap.title = "开启后仅检索已授权外发的 L1 公开手册，不带历史对话";
    }
  }

  // Keep image guard synced whenever user attaches/clears a chat photo
  const origClear = window.clearPendingChatImage;
  window.clearPendingChatImage = function patchedClearPendingChatImage() {
    if (typeof origClear === "function") origClear();
    syncCloudCheckboxImageGuard();
  };
  document.addEventListener("change", (e) => {
    if (e.target && e.target.id === "chat-img-input") {
      setTimeout(syncCloudCheckboxImageGuard, 120);
    }
  });
  document.addEventListener("paste", () => {
    setTimeout(syncCloudCheckboxImageGuard, 120);
  });

  // Pre-send preview & explicit confirmation modal
  let pendingCallback = null;
  window.openCloudPreviewModal = async function openCloudPreviewModal(queryText, onDone) {
    await refreshCloudStatus();
    const overlay = document.getElementById("cloud-preview-overlay");
    const qEl = document.getElementById("cloud-preview-query");
    const cntEl = document.getElementById("cloud-preview-doc-count");
    const listEl = document.getElementById("cloud-preview-doc-list");
    const badgeEl = document.getElementById("cloud-preview-mode-badge");
    if (!overlay || !qEl || !listEl) {
      if (typeof onDone === "function") await onDone(true);
      return;
    }
    const st = state.cloudStatus || {};
    qEl.textContent = queryText;
    if (cntEl) cntEl.textContent = String(st.eligible_doc_count || 0);
    if (badgeEl) {
      badgeEl.textContent =
        st.provider_mode === "self_hosted_sglang"
          ? `自建 SGLang · ${st.model || ""}`
          : `外部 API · ${st.model || ""}`;
    }
    const docs = st.eligible_docs || [];
    listEl.innerHTML = docs.length
      ? docs
          .map(
            (d) =>
              `<div style="padding:2px 0;">• <b>${escapeHtml(d.file_name)}</b>（${escapeHtml(d.brand)} · <code>${escapeHtml(d.doc_id)}</code>）</div>`
          )
          .join("")
      : `<div style="color:var(--warn);">当前暂无已开启外发授权（allow_cloud_egress=true）的 L1 手册，发送后将自动降级回本地轨道 A。</div>`;
    pendingCallback = onDone;
    overlay.classList.remove("hidden");
  };

  const cancelBtn = document.getElementById("cloud-preview-cancel");
  const confirmBtn = document.getElementById("cloud-preview-confirm");
  const overlay = document.getElementById("cloud-preview-overlay");
  if (cancelBtn && overlay) {
    cancelBtn.addEventListener("click", async () => {
      overlay.classList.add("hidden");
      const cbFn = pendingCallback;
      pendingCallback = null;
      if (typeof cbFn === "function") await cbFn(false);
    });
  }
  if (confirmBtn && overlay) {
    confirmBtn.addEventListener("click", async () => {
      overlay.classList.add("hidden");
      const cbFn = pendingCallback;
      pendingCallback = null;
      if (typeof cbFn === "function") await cbFn(true);
    });
  }

  // Trigger initial refresh once workspace user state is loaded
  window.refreshCloudTrackStatus = refreshCloudStatus;
  setTimeout(refreshCloudStatus, 900);
  document.addEventListener("click", (e) => {
    if (e.target && e.target.id === "new-session-btn") refreshCloudStatus();
  });
})();
