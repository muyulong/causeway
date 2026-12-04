"use strict";

/* ============================================================
 * Causeway console — vanilla JS, no build step.
 * All rendering is text-escaped; actions use data-* delegation.
 * ============================================================ */

const TOKEN_KEY = "causeway_token";
const THEME_KEY = "causeway_theme";

const state = {
  token: localStorage.getItem(TOKEN_KEY) || "",
  me: null,
  servers: [],
  users: [],
  view: "servers",
  filter: "all",
  search: "",
  drawer: { id: null, tab: "overview" },
  term: { id: null, ws: null, term: null, fit: null, size: 13 },
  audit: { logs: [], offset: 0, hasMore: false, loading: false },
  poll: null,
};

const $ = (id) => document.getElementById(id);

/* ---------------- helpers ---------------- */

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

function relTime(iso) {
  if (!iso) return "—";
  const t = Date.parse(iso);
  if (!t) return "—";
  const diff = Math.max(0, Date.now() - t);
  if (diff < 60e3) return "刚刚";
  if (diff < 3600e3) return Math.floor(diff / 60e3) + " 分钟前";
  if (diff < 86400e3) return Math.floor(diff / 3600e3) + " 小时前";
  if (diff < 30 * 86400e3) return Math.floor(diff / 86400e3) + " 天前";
  return new Date(t).toLocaleDateString();
}

const KIND_LABELS = {
  online: "上线",
  offline: "下线",
  server_created: "创建服务器",
  server_deleted: "删除服务器",
  admin_toggle: "启停服务器",
  proxy_toggle: "代理开关",
  proxy: "代理访问",
  proxy_denied: "代理拒绝",
  proxy_failed: "代理失败",
  reconnect_requested: "手动重连",
  upgrade: "升级 Agent",
  upgrade_failed: "升级失败",
  token_rotated: "轮换 Token",
  default_user: "默认用户",
  terminal_session: "终端会话",
  server_update: "下发配置",
  ssh_open: "连接",
  ssh_close: "断开",
  ssh_command: "命令",
  ssh_auth_failed: "认证失败",
};

const AUDIT_KIND_GROUPS = {
  ssh: "ssh_open,ssh_close,ssh_command,ssh_auth_failed",
  terminal: "terminal_session",
  proxy: "proxy,proxy_denied,proxy_failed,proxy_toggle",
  admin: "server_created,server_deleted,admin_toggle,reconnect_requested,upgrade,upgrade_failed,token_rotated,default_user,online,offline",
};

function kindLabel(kind) {
  return KIND_LABELS[kind] || kind;
}

function b64utf8(text) {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

async function copyText(text) {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    toast("已复制到剪贴板", "success");
  } catch {
    toast("复制失败，请手动选择文本", "error");
  }
}

function toast(message, type = "info") {
  const node = document.createElement("div");
  node.className = "toast " + type;
  node.textContent = message;
  $("toasts").appendChild(node);
  setTimeout(() => {
    node.classList.add("out");
    setTimeout(() => node.remove(), 300);
  }, 3400);
}

/* ---------------- API ---------------- */

async function api(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  if (state.token) headers.Authorization = "Bearer " + state.token;
  if (opts.body && typeof opts.body !== "string") {
    headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(opts.body);
  }
  const res = await fetch(path, Object.assign({}, opts, { headers }));
  if (res.status === 401) {
    showLogin();
    throw new Error("登录已失效，请重新登录");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 403) throw new Error("需要管理员权限");
    throw new Error(data.error || res.statusText || "请求失败");
  }
  return data;
}

/* ---------------- modal ---------------- */

const modalStack = [];

function openModal({ title, sub, bodyHTML, bodyNode, actions, wide, onClose }) {
  const wrap = document.createElement("div");
  wrap.className = "modal";
  wrap.innerHTML = `
    <div class="modal-card ${wide ? "wide" : ""}" role="dialog" aria-modal="true">
      <h3>${esc(title || "")}</h3>
      ${sub ? `<p class="modal-sub">${esc(sub)}</p>` : ""}
      <div class="modal-body"></div>
      <div class="modal-actions"></div>
    </div>`;
  const card = wrap.querySelector(".modal-card");
  const body = wrap.querySelector(".modal-body");
  if (bodyHTML) body.innerHTML = bodyHTML;
  if (bodyNode) body.appendChild(bodyNode);

  const actionsEl = wrap.querySelector(".modal-actions");
  for (const action of actions || []) {
    const btn = document.createElement("button");
    btn.className = "btn " + (action.kind || "");
    btn.textContent = action.label;
    btn.addEventListener("click", () => action.onClick?.(close));
    actionsEl.appendChild(btn);
  }

  let closed = false;
  function close() {
    if (closed) return;
    closed = true;
    wrap.remove();
    const idx = modalStack.indexOf(close);
    if (idx >= 0) modalStack.splice(idx, 1);
    onClose?.();
  }

  wrap.addEventListener("mousedown", (e) => {
    if (e.target === wrap) close();
  });
  modalStack.push(close);
  $("modal-root").appendChild(wrap);
  setTimeout(() => {
    const focus = card.querySelector("input:not([type=hidden]), select, textarea, .btn.primary");
    focus?.focus();
  }, 0);
  return { close, wrap, card, body };
}

function confirmDialog({ title, text, confirmLabel = "确定", danger = true }) {
  return new Promise((resolve) => {
    let answered = false;
    const done = (value, close) => {
      if (answered) return;
      answered = true;
      close();
      resolve(value);
    };
    openModal({
      title,
      sub: text,
      actions: [
        { label: "取消", kind: "ghost", onClick: (close) => done(false, close) },
        { label: confirmLabel, kind: danger ? "danger" : "primary", onClick: (close) => done(true, close) },
      ],
      onClose: () => {
        if (!answered) {
          answered = true;
          resolve(false);
        }
      },
    });
  });
}

function promptDialog({ title, sub, label, type = "text", placeholder = "", confirmLabel = "保存" }) {
  return new Promise((resolve) => {
    let answered = false;
    const field = document.createElement("label");
    field.className = "field";
    field.innerHTML = `<span>${esc(label || "")}</span>`;
    const input = document.createElement("input");
    input.type = type;
    input.placeholder = placeholder;
    field.appendChild(input);

    const done = (close) => {
      if (answered) return;
      answered = true;
      const value = input.value.trim();
      close();
      resolve(value || null);
    };

    openModal({
      title,
      sub,
      bodyNode: field,
      actions: [
        { label: "取消", kind: "ghost", onClick: (close) => { answered = true; close(); resolve(null); } },
        { label: confirmLabel, kind: "primary", onClick: done },
      ],
      onClose: () => {
        if (!answered) {
          answered = true;
          resolve(null);
        }
      },
    });
    input.addEventListener("keydown", (e) => {
      if (e.key !== "Enter") return;
      e.preventDefault();
      const card = input.closest(".modal-card");
      card?.querySelector(".modal-actions .btn.primary")?.click();
    });
    setTimeout(() => input.focus(), 0);
  });
}

/* ---------------- theme / auth ---------------- */

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  localStorage.setItem(THEME_KEY, theme);
  const dark = theme === "dark";
  $("theme-icon").textContent = dark ? "◐" : "☀";
  $("theme-label").textContent = dark ? "深色" : "浅色";
}

function showLogin() {
  state.token = "";
  state.me = null;
  localStorage.removeItem(TOKEN_KEY);
  stopPolling();
  closeDrawer();
  $("app").classList.add("hidden");
  $("terminal-view").classList.add("hidden");
  $("login").classList.remove("hidden");
  $("login-msg").textContent = "";
  setTimeout(() => $("login-username").focus(), 0);
}

function showApp() {
  $("login").classList.add("hidden");
  $("app").classList.remove("hidden");
  const me = state.me || { username: "?", role: "" };
  $("whoami").textContent = me.username;
  $("avatar").textContent = (me.username || "?").slice(0, 1);
  $("who-role").textContent = me.role === "admin" ? "管理员" : "成员";
  document.querySelectorAll(".admin-only").forEach((node) => {
    node.classList.toggle("hidden", me.role !== "admin");
  });
  switchView("servers");
  startPolling();
}

async function loginWithToken(token) {
  state.token = token;
  localStorage.setItem(TOKEN_KEY, token);
  state.me = await api("/api/me");
  showApp();
}

function bindLogin() {
  document.querySelectorAll("[data-login-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tab = btn.dataset.loginTab;
      document.querySelectorAll("[data-login-tab]").forEach((b) => b.classList.toggle("active", b === btn));
      $("login-account-form").classList.toggle("hidden", tab !== "account");
      $("login-token-form").classList.toggle("hidden", tab !== "token");
      $("login-msg").textContent = "";
    });
  });

  $("login-account-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("login-msg").textContent = "";
    try {
      const res = await fetch("/api/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: $("login-username").value.trim(),
          password: $("login-password").value,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "登录失败");
      state.token = data.token;
      localStorage.setItem(TOKEN_KEY, data.token);
      state.me = { username: data.username, role: data.role };
      $("login-password").value = "";
      showApp();
    } catch (err) {
      $("login-msg").textContent = err.message;
    }
  });

  $("login-token-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("login-msg").textContent = "";
    try {
      await loginWithToken($("login-token").value.trim());
    } catch (err) {
      localStorage.removeItem(TOKEN_KEY);
      state.token = "";
      $("login-msg").textContent = err.message;
    }
  });

  $("logout-btn").addEventListener("click", async () => {
    try { await api("/api/logout", { method: "POST" }); } catch { /* ignore */ }
    showLogin();
  });
}

/* ---------------- view switching ---------------- */

function switchView(view) {
  state.view = view;
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === view);
  });
  $("view-servers").classList.toggle("hidden", view !== "servers");
  $("view-users").classList.toggle("hidden", view !== "users");
  $("view-audit").classList.toggle("hidden", view !== "audit");

  const isServers = view === "servers";
  document.querySelector(".page-actions .search").classList.toggle("hidden", !isServers);
  $("add-server-btn").classList.toggle("hidden", !isServers || state.me?.role !== "admin");

  if (view === "servers") {
    $("page-title").textContent = "服务器";
    $("page-sub").textContent = "管理目标机与连接状态";
    loadServers().catch((e) => toast(e.message, "error"));
  } else if (view === "users") {
    $("page-title").textContent = "用户管理";
    $("page-sub").textContent = "成员账号、角色与 SSH 密钥";
    loadUsers().catch((e) => toast(e.message, "error"));
  } else if (view === "audit") {
    $("page-title").textContent = "审计日志";
    $("page-sub").textContent = "全局连接、命令与操作记录";
    ensureAuditServers().catch(() => {});
    loadAudit(true);
  }
}

/* ---------------- servers ---------------- */

async function loadServers() {
  const data = await api("/api/servers");
  state.servers = data.servers || [];
  renderServers();
  if (state.drawer.id) renderDrawerHeader();
}

function filteredServers() {
  const q = state.search.trim().toLowerCase();
  return state.servers.filter((s) => {
    if (state.filter === "online" && !s.online) return false;
    if (state.filter === "offline" && s.online) return false;
    if (!q) return true;
    return `${s.name} ${s.hostname || ""}`.toLowerCase().includes(q);
  });
}

function renderServers() {
  const all = state.servers;
  const online = all.filter((s) => s.online).length;
  $("stat-total").textContent = all.length;
  $("stat-online").textContent = online;
  $("stat-offline").textContent = all.length - online;
  $("stat-proxy").textContent = all.filter((s) => s.proxy_enabled).length;
  $("nav-online").textContent = online;

  const list = filteredServers();
  const isAdmin = state.me?.role === "admin";
  const tbody = $("servers-body");
  tbody.innerHTML = list.map((s) => `
    <tr class="${s.online ? "" : "offline"}">
      <td>
        <div class="srv-cell">
          <button data-act="open" data-id="${s.id}">${esc(s.name)}</button>
          <span>${esc(s.hostname || "未上报主机名")}</span>
        </div>
      </td>
      <td><span class="pill ${s.online ? "on" : "off"}">${s.online ? "在线" : "离线"}</span></td>
      <td><code class="tag">${s.port}</code></td>
      <td>${esc(s.default_user || "—")}</td>
      <td><span class="mono muted">${esc(s.agent_version || "—")}</span></td>
      <td title="${esc(s.last_seen || "")}">${relTime(s.last_seen)}</td>
      <td class="col-actions">
        <div class="row-actions">
          <button class="btn" data-act="terminal" data-id="${s.id}" ${s.online ? "" : "disabled"}>终端</button>
          <button class="btn" data-act="logs" data-id="${s.id}">日志</button>
          <button class="btn" data-act="open" data-id="${s.id}">${isAdmin ? "管理" : "详情"}</button>
        </div>
      </td>
    </tr>`).join("");

  const empty = $("servers-empty");
  empty.classList.toggle("hidden", list.length > 0);
  if (list.length === 0) {
    const searching = Boolean(state.search.trim()) || state.filter !== "all";
    $("servers-empty-text").textContent = searching ? "没有匹配的服务器" : "还没有服务器";
    $("servers-empty-hint").textContent = searching
      ? "换个关键词或切换状态筛选试试。"
      : "添加服务器后会生成一次性安装命令。";
  }
  $("list-note").textContent = list.length === all.length
    ? `共 ${all.length} 台`
    : `显示 ${list.length} / ${all.length} 台`;
}

/* ---------------- drawer ---------------- */

function openDrawer(id, tab = "overview") {
  state.drawer.id = id;
  state.drawer.tab = tab;
  $("overlay").classList.remove("hidden");
  $("drawer").classList.remove("hidden");
  $("drawer").setAttribute("aria-hidden", "false");
  renderDrawer();
}

function closeDrawer() {
  state.drawer.id = null;
  $("overlay").classList.add("hidden");
  $("drawer").classList.add("hidden");
  $("drawer").setAttribute("aria-hidden", "true");
}

function renderDrawerHeader() {
  const server = state.servers.find((s) => s.id === state.drawer.id);
  if (!server) { closeDrawer(); return; }
  $("drawer-title").textContent = server.name;
  $("drawer-sub").textContent = `${server.hostname || "未上报主机名"} · ${server.online ? "在线" : "离线"}`;
  document.querySelectorAll("[data-drawer-tab]").forEach((tab) => {
    tab.classList.toggle("active", tab.dataset.drawerTab === state.drawer.tab);
  });
}

function renderDrawer() {
  renderDrawerHeader();
  const server = state.servers.find((s) => s.id === state.drawer.id);
  if (!server) return;
  if (state.drawer.tab === "overview") renderDrawerOverview(server);
  else renderDrawerLogs(server);
}

function renderDrawerOverview(server) {
  const isAdmin = state.me?.role === "admin";
  const host = location.hostname || "工作站";
  const sshUser = state.me?.username && state.me.username !== "admin"
    ? state.me.username
    : "你的用户名";
  const sshCmd = `ssh -p ${server.port} ${sshUser}@${host}`;

  $("drawer-body").innerHTML = `
    <dl class="info-grid">
      <div class="info-item"><dt>状态</dt><dd><span class="pill ${server.online ? "on" : "off"}">${server.online ? "在线" : "离线"}</span></dd></div>
      <div class="info-item"><dt>中继端口</dt><dd><code class="tag">${server.port}</code></dd></div>
      <div class="info-item"><dt>默认用户</dt><dd>${esc(server.default_user || "Agent 自身用户")}</dd></div>
      <div class="info-item"><dt>Agent 版本</dt><dd class="mono">${esc(server.agent_version || "—")}</dd></div>
      <div class="info-item"><dt>最后心跳</dt><dd>${relTime(server.last_seen)}</dd></div>
      <div class="info-item"><dt>反向代理</dt><dd>${server.proxy_enabled ? "已开启" : "已关闭"}</dd></div>
    </dl>

    <div class="section-label">SSH 直连</div>
    <div class="cmd-box">
      <code>${esc(sshCmd)}</code>
      <button class="icon-btn" data-act="copy-ssh" title="复制命令" aria-label="复制命令">
        <svg viewBox="0 0 24 24" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a1 1 0 0 1 1-1h10"/></svg>
      </button>
    </div>

    <div class="section-label">操作</div>
    <div class="action-grid">
      <button class="btn primary wide" data-act="terminal" data-id="${server.id}" ${server.online ? "" : "disabled"}>打开 Web 终端</button>
      ${isAdmin ? `
        <button class="btn" data-act="upgrade" data-id="${server.id}" ${server.online ? "" : "disabled"}>升级 Agent</button>
        <button class="btn" data-act="reconnect" data-id="${server.id}" ${server.online ? "" : "disabled"}>手动重连</button>
        <button class="btn" data-act="install" data-id="${server.id}">安装命令</button>
        <button class="btn" data-act="default-user" data-id="${server.id}" ${server.online ? "" : "disabled"}>设置默认用户</button>
        <button class="btn" data-act="proxy" data-id="${server.id}">${server.proxy_enabled ? "关闭反向代理" : "开启反向代理"}</button>
        <button class="btn" data-act="toggle" data-id="${server.id}">${server.admin_enabled ? "停用服务器" : "启用服务器"}</button>
        <button class="btn danger wide" data-act="delete" data-id="${server.id}">删除服务器</button>
      ` : ""}
    </div>`;
}

async function renderDrawerLogs(server) {
  const body = $("drawer-body");
  body.innerHTML = `<p class="muted">加载日志…</p>`;
  try {
    const data = await api(`/api/servers/${server.id}/logs?limit=200`);
    if (state.drawer.id !== server.id || state.drawer.tab !== "logs") return;
    const logs = data.logs || [];
    body.innerHTML = `
      <div class="panel-head" style="padding:0 0 12px;border-bottom:1px solid var(--line)">
        <span class="muted">最近 ${logs.length} 条</span>
        <span class="spacer"></span>
        <button class="btn sm ghost" data-act="refresh-logs" data-id="${server.id}">刷新</button>
      </div>
      <div class="log-list">
        ${logs.map((l) => `
          <div class="log-row">
            <div class="log-time">${esc((l.ts || "").replace("T", " ").slice(5, 19))}</div>
            <div class="log-main">
              <div class="log-head">
                <span class="kind ${esc(l.kind)}" title="${esc(l.kind)}">${esc(kindLabel(l.kind))}</span>
                ${l.user ? `<span class="muted">${esc(l.user)}</span>` : ""}
              </div>
              <div class="log-detail">${esc(l.detail || "")}</div>
            </div>
          </div>`).join("") || `<p class="muted">暂无日志</p>`}
      </div>`;
  } catch (err) {
    body.innerHTML = `<p class="error">${esc(err.message)}</p>`;
  }
}

/* ---------------- server actions ---------------- */

async function addServer() {
  const name = await promptDialog({
    title: "添加服务器",
    sub: "名称用于生成中继端口和安装命令，建议用 web-01 这类短名。",
    label: "服务器名称",
    placeholder: "web-01",
    confirmLabel: "创建",
  });
  if (!name) return;
  if (!/^[a-zA-Z0-9._-]{1,64}$/.test(name)) {
    toast("名称只能包含字母、数字、. _ -", "error");
    return;
  }
  try {
    const data = await api("/api/servers", { method: "POST", body: { name } });
    await loadServers();
    openInstallModal(data.server.name, data.install);
    toast(`服务器 ${data.server.name} 已创建`, "success");
  } catch (err) {
    toast(err.message, "error");
  }
}

function openInstallModal(name, script) {
  const body = document.createElement("div");
  body.innerHTML = `
    <div class="notice warn">
      复制下面这一行到目标机执行即可。Token 只显示一次；重新获取安装命令会轮换 Token，已安装的 Agent 将掉线。
    </div>`;
  const ta = document.createElement("textarea");
  ta.readOnly = true;
  ta.spellcheck = false;
  ta.value = script;
  ta.style.minHeight = "220px";
  body.appendChild(ta);

  openModal({
    title: `安装命令 · ${name}`,
    sub: "在目标机上以你的用户执行一次（经堡垒机 → su 到你的用户）",
    bodyNode: body,
    wide: true,
    actions: [
      { label: "复制命令", kind: "primary", onClick: () => copyText(script) },
      { label: "关闭", kind: "ghost", onClick: (close) => close() },
    ],
  });
}

async function upgradeServer(id) {
  const server = state.servers.find((s) => s.id === id);
  if (!server) return;
  const ok = await confirmDialog({
    title: "升级 Agent",
    text: `升级 ${server.name} 的 Agent？升级期间会短暂离线，完成后自动重连。`,
    confirmLabel: "开始升级",
    danger: false,
  });
  if (!ok) return;
  try {
    const data = await api(`/api/servers/${id}/upgrade`, { method: "POST" });
    toast(`${server.name} 升级中，目标版本 ${data.version}`, "success");
    setTimeout(() => loadServers().catch(() => {}), 2500);
    setTimeout(() => loadServers().catch(() => {}), 6000);
  } catch (err) {
    toast("升级失败: " + err.message, "error");
  }
}

async function reconnectServer(id) {
  const server = state.servers.find((s) => s.id === id);
  try {
    await api(`/api/servers/${id}/reconnect`, { method: "POST" });
    toast(`已请求 ${server?.name || ""} 重连`, "success");
    setTimeout(() => loadServers().catch(() => {}), 2500);
  } catch (err) {
    toast(err.message, "error");
  }
}

async function rotateInstall(id) {
  const server = state.servers.find((s) => s.id === id);
  const ok = await confirmDialog({
    title: "重新生成安装命令",
    text: "这会轮换该服务器的 Token，已安装的 Agent 会立即掉线，需要用新命令重新安装。确定继续？",
    confirmLabel: "轮换并生成",
  });
  if (!ok) return;
  try {
    const data = await api(`/api/servers/${id}/install`);
    openInstallModal(server?.name || "", data.install);
  } catch (err) {
    toast(err.message, "error");
  }
}

async function chooseDefaultUser(id) {
  try {
    const data = await api(`/api/servers/${id}/users`);
    const options = (data.users || []).map((u) => `<option value="${esc(u)}">${esc(u)}</option>`).join("");
    const body = document.createElement("div");
    body.innerHTML = `
      <div class="notice">会话将以该 OS 用户执行（Agent 用 sudo 切换）。列表来自目标机真实用户。</div>
      <label class="field"><span>默认用户</span>
        <select id="du-select">
          <option value="">（Agent 自身用户）</option>
          ${options}
        </select>
      </label>`;
    openModal({
      title: "设置默认用户",
      sub: "修改后会立即下发到该 Agent",
      bodyNode: body,
      actions: [
        { label: "取消", kind: "ghost", onClick: (close) => close() },
        {
          label: "保存", kind: "primary", onClick: async (close) => {
            const value = body.querySelector("#du-select").value;
            try {
              await api(`/api/servers/${id}`, { method: "PUT", body: { default_user: value } });
              close();
              toast("默认用户已更新", "success");
              await loadServers();
              if (state.drawer.id === id) renderDrawer();
            } catch (err) {
              toast(err.message, "error");
            }
          },
        },
      ],
    });
    const select = body.querySelector("#du-select");
    if (data.default_user) select.value = data.default_user;
  } catch (err) {
    toast(err.message, "error");
  }
}

async function toggleProxy(id) {
  const server = state.servers.find((s) => s.id === id);
  if (!server) return;
  const next = !server.proxy_enabled;
  const ok = await confirmDialog({
    title: next ? "开启反向代理" : "关闭反向代理",
    text: next
      ? `开启后 ${server.name} 上的程序可借用工作站网络访问外网，所有代理目标都会记入审计。`
      : `关闭后 ${server.name} 的代理请求会被立即拒绝。`,
    confirmLabel: next ? "开启" : "关闭",
    danger: !next,
  });
  if (!ok) return;
  try {
    await api(`/api/servers/${id}`, { method: "PUT", body: { proxy_enabled: next } });
    toast(next ? "代理已开启" : "代理已关闭", "success");
    await loadServers();
    if (state.drawer.id === id) renderDrawer();
  } catch (err) {
    toast(err.message, "error");
  }
}

async function toggleServer(id) {
  const server = state.servers.find((s) => s.id === id);
  if (!server) return;
  const next = !server.admin_enabled;
  const ok = await confirmDialog({
    title: next ? "启用服务器" : "停用服务器",
    text: next
      ? `启用 ${server.name}？Agent 可以重新连接。`
      : `停用 ${server.name}？隧道会立即断开，Agent 重连会被拒绝。`,
    confirmLabel: next ? "启用" : "停用",
    danger: !next,
  });
  if (!ok) return;
  try {
    await api(`/api/servers/${id}`, { method: "PUT", body: { admin_enabled: next } });
    toast(next ? "已启用" : "已停用", "success");
    await loadServers();
    if (state.drawer.id === id) renderDrawer();
  } catch (err) {
    toast(err.message, "error");
  }
}

async function deleteServer(id) {
  const server = state.servers.find((s) => s.id === id);
  if (!server) return;
  const ok = await confirmDialog({
    title: "删除服务器",
    text: `确定删除 ${server.name}？删除后需要重新安装 Agent 才能恢复。`,
    confirmLabel: "删除",
  });
  if (!ok) return;
  try {
    await api(`/api/servers/${id}`, { method: "DELETE" });
    if (state.drawer.id === id) closeDrawer();
    toast("已删除 " + server.name, "success");
    await loadServers();
  } catch (err) {
    toast(err.message, "error");
  }
}

/* ---------------- users ---------------- */

async function loadUsers() {
  const data = await api("/api/users");
  state.users = data.users || [];
  renderUsers();
}

function renderUsers() {
  const tbody = $("users-body");
  tbody.innerHTML = state.users.map((u) => `
    <tr>
      <td><strong>${esc(u.username)}</strong></td>
      <td><span class="pill ${u.role === "admin" ? "warn" : "off"}">${u.role === "admin" ? "管理员" : "成员"}</span></td>
      <td><span class="pill ${u.enabled ? "on" : "off"}">${u.enabled ? "启用" : "禁用"}</span></td>
      <td>${u.key_count} 把</td>
      <td class="col-actions">
        <div class="row-actions">
          <button class="btn" data-act="keys" data-id="${u.id}">密钥</button>
          <button class="btn" data-act="toggle" data-id="${u.id}">${u.enabled ? "禁用" : "启用"}</button>
          <button class="btn" data-act="role" data-id="${u.id}">${u.role === "admin" ? "降为成员" : "设为管理员"}</button>
          <button class="btn" data-act="password" data-id="${u.id}">重置密码</button>
          <button class="btn danger" data-act="delete" data-id="${u.id}">删除</button>
        </div>
      </td>
    </tr>`).join("");
  $("users-empty").classList.toggle("hidden", state.users.length > 0);
}

function findUser(id) {
  return state.users.find((u) => u.id === id);
}

async function addUser() {
  const body = document.createElement("div");
  body.innerHTML = `
    <label class="field"><span>用户名</span><input id="nu-name" placeholder="alice" autocomplete="off"></label>
    <label class="field"><span>初始密码</span><input id="nu-pass" type="password" placeholder="至少 8 位" autocomplete="new-password"></label>
    <label class="field"><span>角色</span>
      <select id="nu-role"><option value="member">成员</option><option value="admin">管理员</option></select>
    </label>`;
  openModal({
    title: "添加用户",
    sub: "成员用账号密码登录 Web，用登记的 SSH 密钥直连服务器。",
    bodyNode: body,
    actions: [
      { label: "取消", kind: "ghost", onClick: (close) => close() },
      {
        label: "创建", kind: "primary", onClick: async (close) => {
          const username = body.querySelector("#nu-name").value.trim();
          const password = body.querySelector("#nu-pass").value;
          const role = body.querySelector("#nu-role").value;
          if (!username) return toast("请输入用户名", "error");
          if (password.length < 8) return toast("密码至少 8 位", "error");
          try {
            await api("/api/users", { method: "POST", body: { username, password, role } });
            close();
            toast(`用户 ${username} 已创建`, "success");
            await loadUsers();
          } catch (err) {
            toast(err.message, "error");
          }
        },
      },
    ],
  });
}

async function toggleUser(id) {
  const user = findUser(id);
  if (!user) return;
  try {
    await api(`/api/users/${id}`, { method: "PUT", body: { enabled: !user.enabled } });
    toast(user.enabled ? "已禁用 " + user.username : "已启用 " + user.username, "success");
    await loadUsers();
  } catch (err) {
    toast(err.message, "error");
  }
}

async function changeUserRole(id) {
  const user = findUser(id);
  if (!user) return;
  const next = user.role === "admin" ? "member" : "admin";
  try {
    await api(`/api/users/${id}`, { method: "PUT", body: { role: next } });
    toast(`${user.username} 已${next === "admin" ? "设为管理员" : "降为成员"}`, "success");
    await loadUsers();
  } catch (err) {
    toast(err.message, "error");
  }
}

async function resetPassword(id) {
  const user = findUser(id);
  if (!user) return;
  const password = await promptDialog({
    title: "重置密码",
    sub: `为 ${user.username} 设置新密码（至少 8 位）`,
    label: "新密码",
    type: "password",
    placeholder: "至少 8 位",
  });
  if (!password) return;
  if (password.length < 8) return toast("密码至少 8 位", "error");
  try {
    await api(`/api/users/${id}`, { method: "PUT", body: { password } });
    toast("密码已重置", "success");
  } catch (err) {
    toast(err.message, "error");
  }
}

async function deleteUser(id) {
  const user = findUser(id);
  if (!user) return;
  const ok = await confirmDialog({
    title: "删除用户",
    text: `确定删除 ${user.username}？其密钥和登录态会立即失效。`,
    confirmLabel: "删除",
  });
  if (!ok) return;
  try {
    await api(`/api/users/${id}`, { method: "DELETE" });
    toast("用户已删除", "success");
    await loadUsers();
  } catch (err) {
    toast(err.message, "error");
  }
}

async function manageKeys(id) {
  const user = findUser(id);
  if (!user) return;
  const body = document.createElement("div");
  body.innerHTML = `
    <div class="key-list" id="key-list"></div>
    <label class="field"><span>添加公钥</span>
      <textarea id="new-key" placeholder="ssh-ed25519 AAAA… 或 ssh-rsa AAAA…"></textarea>
    </label>
    <p class="hint muted" style="margin:0;font-size:12px">密钥会自动下发到所有在线 Agent。</p>`;
  const listEl = body.querySelector("#key-list");

  async function refresh() {
    const data = await api(`/api/users/${id}/keys`);
    const keys = data.keys || [];
    listEl.innerHTML = keys.length
      ? keys.map((k) => `
          <div class="key-item">
            <code title="${esc(k.public_key)}">${esc(k.public_key.split(" ").slice(0, 2).join(" "))}</code>
            <span class="muted">${esc(k.comment || "")}</span>
            <button class="btn sm danger" data-key-del="${k.id}">删除</button>
          </div>`).join("")
      : `<p class="key-empty">还没有密钥</p>`;
    listEl.querySelectorAll("[data-key-del]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const ok = await confirmDialog({ title: "删除密钥", text: "删除后该密钥将无法连接任何服务器。", confirmLabel: "删除" });
        if (!ok) return;
        try {
          await api(`/api/users/${id}/keys/${btn.dataset.keyDel}`, { method: "DELETE" });
          toast("密钥已删除", "success");
          await refresh();
        } catch (err) {
          toast(err.message, "error");
        }
      });
    });
  }

  openModal({
    title: `SSH 密钥 · ${user.username}`,
    sub: "成员用这些密钥直接 ssh -p 端口 用户名@工作站",
    bodyNode: body,
    wide: true,
    actions: [
      {
        label: "添加密钥", kind: "primary", onClick: async () => {
          const value = body.querySelector("#new-key").value.trim();
          if (!value) return toast("请粘贴公钥", "error");
          try {
            await api(`/api/users/${id}/keys`, { method: "POST", body: { public_key: value } });
            body.querySelector("#new-key").value = "";
            toast("密钥已添加", "success");
            await refresh();
            await loadUsers();
          } catch (err) {
            toast(err.message, "error");
          }
        },
      },
      { label: "关闭", kind: "ghost", onClick: (close) => close() },
    ],
  });
  refresh().catch((e) => toast(e.message, "error"));
}

/* ---------------- audit ---------------- */

let auditFilterTimer = null;
let auditReqSeq = 0;

async function ensureAuditServers() {
  if (!state.servers.length) {
    try {
      const data = await api("/api/servers");
      state.servers = data.servers || [];
    } catch {
      /* 服务器列表失败不阻塞审计列表 */
    }
  }
  const select = $("audit-server");
  const current = select.value;
  const options = ['<option value="">全部服务器</option>'].concat(
    state.servers.map((s) => `<option value="${esc(s.id)}">${esc(s.name)}</option>`)
  );
  select.innerHTML = options.join("");
  if (current) select.value = current;
}

function auditFilterParams() {
  const params = new URLSearchParams();
  const serverId = $("audit-server").value;
  if (serverId) params.set("server_id", serverId);
  const user = $("audit-user").value.trim();
  if (user) params.set("user", user);
  const group = $("audit-kind").value;
  if (group && AUDIT_KIND_GROUPS[group]) params.set("kind", AUDIT_KIND_GROUPS[group]);
  const q = $("audit-q").value.trim();
  if (q) params.set("q", q);
  return params;
}

function scheduleAuditReload() {
  clearTimeout(auditFilterTimer);
  auditFilterTimer = setTimeout(() => loadAudit(true), 300);
}

async function loadAudit(reset = false) {
  if (state.audit.loading && !reset) return;
  const seq = ++auditReqSeq;
  state.audit.loading = true;
  if (reset) {
    state.audit.logs = [];
    state.audit.offset = 0;
    state.audit.hasMore = false;
  }
  const params = auditFilterParams();
  params.set("limit", "100");
  params.set("offset", String(state.audit.offset));
  const more = $("audit-more");
  more.disabled = true;
  try {
    const data = await api("/api/audit?" + params.toString());
    if (seq !== auditReqSeq) return;
    const logs = data.logs || [];
    state.audit.logs = state.audit.logs.concat(logs);
    state.audit.offset = state.audit.logs.length;
    state.audit.hasMore = Boolean(data.has_more);
    renderAudit();
  } catch (err) {
    if (seq === auditReqSeq) toast(err.message, "error");
  } finally {
    if (seq === auditReqSeq) {
      state.audit.loading = false;
      more.disabled = false;
    }
  }
}

function renderAudit() {
  const tbody = $("audit-body");
  tbody.innerHTML = state.audit.logs.map((log) => `
    <tr>
      <td class="audit-time" title="${esc(log.ts || "")}">${esc((log.ts || "").replace("T", " ").slice(0, 19)) || "—"}</td>
      <td>${esc(log.server_name || "—")}</td>
      <td>${esc(log.user || "—")}</td>
      <td><span class="kind ${esc(log.kind)}" title="${esc(log.kind)}">${esc(kindLabel(log.kind))}</span></td>
      <td class="audit-detail" title="${esc(log.detail || "")}">${esc(log.detail || "")}</td>
    </tr>`).join("");
  $("audit-empty").classList.toggle("hidden", state.audit.logs.length > 0);
  const more = $("audit-more");
  more.classList.toggle("hidden", !state.audit.hasMore);
  // Hide the wrapper too, otherwise its padding leaves an empty strip.
  more.parentElement.classList.toggle("hidden", !state.audit.hasMore);
}

function exportFilename(res, format) {
  const cd = res.headers.get("Content-Disposition") || "";
  let name = "";
  const star = /filename\*\s*=\s*UTF-8''([^;]+)/i.exec(cd);
  const plain = /filename\s*=\s*"?([^";]+)"?/i.exec(cd);
  if (star) {
    const raw = star[1].trim().replace(/^"|"$/g, "");
    try { name = decodeURIComponent(raw); } catch { name = raw; }
  } else if (plain) {
    name = plain[1].trim();
  }
  if (!name) {
    const stamp = new Date().toISOString().slice(0, 19).replace("T", "-").replace(/:/g, "");
    name = `audit-${stamp}.${format}`;
  }
  return name;
}

async function exportAudit(format) {
  const params = auditFilterParams();
  params.set("format", format);
  try {
    const res = await fetch("/api/audit/export?" + params.toString(), {
      headers: state.token ? { Authorization: "Bearer " + state.token } : {},
    });
    if (res.status === 401) {
      showLogin();
      throw new Error("登录已失效，请重新登录");
    }
    if (!res.ok) {
      if (res.status === 403) throw new Error("需要管理员权限");
      const data = await res.json().catch(() => ({}));
      throw new Error(data.error || "导出失败");
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = exportFilename(res, format);
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast("已开始导出", "success");
  } catch (err) {
    toast(err.message, "error");
  }
}

/* ---------------- terminal ---------------- */

function openTerminal(id) {
  const server = state.servers.find((s) => s.id === id);
  if (!server) return;
  if (!server.online) return toast("Agent 离线，无法打开终端", "error");
  state.term.id = id;
  $("term-name").textContent = server.name;
  $("term-meta").textContent = `端口 ${server.port} · ${server.hostname || ""}`;
  $("app").classList.add("hidden");
  $("terminal-view").classList.remove("hidden");
  closeDrawer();
  connectTerminal();
}

function connectTerminal() {
  const id = state.term.id;
  if (!id) return;
  disposeTerminal();

  const term = new Terminal({
    cursorBlink: true,
    fontSize: state.term.size,
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
    theme: { background: "#0a0d13", foreground: "#e7ecf5", cursor: "#4c8dff" },
    scrollback: 5000,
  });
  const fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open($("terminal"));
  try { fit.fit(); } catch { /* container may still be hidden */ }

  const queue = [];
  term.onData((data) => {
    const payload = JSON.stringify({ t: "input", d: b64utf8(data) });
    if (state.term.ws && state.term.ws.readyState === 1) state.term.ws.send(payload);
    else queue.push(payload);
  });
  term.onResize(() => sendResize());

  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws/terminal/${id}?token=${encodeURIComponent(state.token)}`);
  ws.binaryType = "arraybuffer";
  state.term.term = term;
  state.term.fit = fit;
  state.term.ws = ws;

  ws.onopen = () => {
    while (queue.length && ws.readyState === 1) ws.send(queue.shift());
    sendResize();
    term.focus();
  };
  ws.onmessage = (ev) => {
    if (typeof ev.data === "string") term.write(ev.data);
    else term.write(new Uint8Array(ev.data));
  };
  ws.onclose = () => {
    term.write("\r\n\x1b[33m[连接已关闭，可点击「重连」]\x1b[0m\r\n");
  };
  ws.onerror = () => term.write("\r\n\x1b[31m[连接失败]\x1b[0m\r\n");
}

function sendResize() {
  const { term, fit, ws } = state.term;
  if (!term || !fit || !ws || ws.readyState !== 1) return;
  const dims = fit.proposeDimensions();
  if (dims && dims.cols > 0 && dims.rows > 0) {
    ws.send(JSON.stringify({ t: "resize", cols: dims.cols, rows: dims.rows }));
  }
}

function disposeTerminal() {
  const { ws, term } = state.term;
  if (ws) { ws.onclose = null; ws.close(); }
  if (term) term.dispose();
  state.term.ws = null;
  state.term.term = null;
  state.term.fit = null;
}

function closeTerminal() {
  disposeTerminal();
  state.term.id = null;
  $("terminal-view").classList.add("hidden");
  $("app").classList.remove("hidden");
  loadServers().catch(() => {});
}

function resizeTerminal() {
  const { fit, term } = state.term;
  if (!fit || !term) return;
  try { fit.fit(); sendResize(); } catch { /* ignore */ }
}

function setTerminalFont(delta) {
  state.term.size = Math.min(22, Math.max(10, state.term.size + delta));
  if (state.term.term) {
    state.term.term.options.fontSize = state.term.size;
    resizeTerminal();
  }
}

/* ---------------- polling ---------------- */

function startPolling() {
  stopPolling();
  state.poll = setInterval(() => {
    if (document.hidden || state.term.id) return;
    if (state.view === "servers") loadServers().catch(() => {});
  }, 5000);
}

function stopPolling() {
  if (state.poll) clearInterval(state.poll);
  state.poll = null;
}

/* ---------------- wiring ---------------- */

function bindStatic() {
  applyTheme(localStorage.getItem(THEME_KEY) || "dark");
  bindLogin();

  $("theme-toggle").addEventListener("click", () => {
    applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
  });

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  $("add-server-btn").addEventListener("click", addServer);
  $("add-user-btn").addEventListener("click", addUser);

  $("search").addEventListener("input", (e) => {
    state.search = e.target.value;
    renderServers();
  });

  $("status-filter").addEventListener("click", (e) => {
    const chip = e.target.closest("[data-filter]");
    if (!chip) return;
    state.filter = chip.dataset.filter;
    document.querySelectorAll("#status-filter .chip").forEach((c) => c.classList.toggle("active", c === chip));
    renderServers();
  });

  $("servers-body").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-act]");
    if (!btn) return;
    const id = Number(btn.dataset.id);
    switch (btn.dataset.act) {
      case "open": openDrawer(id, "overview"); break;
      case "logs": openDrawer(id, "logs"); break;
      case "terminal": openTerminal(id); break;
    }
  });

  $("drawer-tabs").addEventListener("click", (e) => {
    const tab = e.target.closest("[data-drawer-tab]");
    if (!tab) return;
    state.drawer.tab = tab.dataset.drawerTab;
    renderDrawer();
  });
  $("drawer-close").addEventListener("click", closeDrawer);
  $("overlay").addEventListener("click", closeDrawer);

  $("drawer-body").addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-act]");
    if (!btn) return;
    const id = Number(btn.dataset.id) || state.drawer.id;
    switch (btn.dataset.act) {
      case "copy-ssh": {
        const code = $("drawer-body").querySelector(".cmd-box code");
        if (code) copyText(code.textContent);
        break;
      }
      case "terminal": openTerminal(id); break;
      case "upgrade": upgradeServer(id); break;
      case "reconnect": reconnectServer(id); break;
      case "install": rotateInstall(id); break;
      case "default-user": chooseDefaultUser(id); break;
      case "proxy": toggleProxy(id); break;
      case "toggle": toggleServer(id); break;
      case "delete": deleteServer(id); break;
      case "refresh-logs": {
        const server = state.servers.find((s) => s.id === id);
        if (server) renderDrawerLogs(server);
        break;
      }
    }
  });

  $("users-body").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-act]");
    if (!btn) return;
    const id = Number(btn.dataset.id);
    switch (btn.dataset.act) {
      case "keys": manageKeys(id); break;
      case "toggle": toggleUser(id); break;
      case "role": changeUserRole(id); break;
      case "password": resetPassword(id); break;
      case "delete": deleteUser(id); break;
    }
  });

  $("audit-server").addEventListener("change", scheduleAuditReload);
  $("audit-kind").addEventListener("change", scheduleAuditReload);
  $("audit-user").addEventListener("input", scheduleAuditReload);
  $("audit-q").addEventListener("input", scheduleAuditReload);
  $("audit-refresh").addEventListener("click", () => loadAudit(true));
  $("audit-more").addEventListener("click", () => loadAudit(false));
  $("audit-export-csv").addEventListener("click", () => exportAudit("csv"));
  $("audit-export-json").addEventListener("click", () => exportAudit("json"));

  $("term-back").addEventListener("click", closeTerminal);
  $("term-reconnect").addEventListener("click", connectTerminal);
  $("term-smaller").addEventListener("click", () => setTerminalFont(-1));
  $("term-bigger").addEventListener("click", () => setTerminalFont(1));
  window.addEventListener("resize", resizeTerminal);

  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    if (modalStack.length) {
      modalStack[modalStack.length - 1]();
    } else if (state.term.id) {
      closeTerminal();
    } else if (state.drawer.id) {
      closeDrawer();
    }
  });
}

async function init() {
  bindStatic();
  if (!state.token) {
    showLogin();
    return;
  }
  try {
    state.me = await api("/api/me");
    showApp();
  } catch {
    showLogin();
  }
}

document.addEventListener("DOMContentLoaded", init);
