import { createConsoleClient } from "./api.js";
import { createBrowserController } from "./src/features/browser/browser.js";
import { createEgressController } from "./src/features/egress/egress.js";
import { createVaultController } from "./src/features/vault/vault.js";

const client = createConsoleClient("");

const els = {
  appShell: document.getElementById("app-shell"),
  canvas: document.getElementById("ambient-particles"),
  sessionList: document.getElementById("session-list"),
  sessionCount: document.getElementById("session-count"),
  newSessionBtn: document.getElementById("new-session-btn"),
  activeTitle: document.getElementById("active-session-title"),
  streamState: document.getElementById("stream-state"),
  timeline: document.getElementById("message-timeline"),
  emptyStage: document.getElementById("empty-stage"),
  starterRow: document.getElementById("starter-row"),
  composerForm: document.getElementById("composer-form"),
  composerInput: document.getElementById("composer-input"),
  sendBtn: document.getElementById("send-btn"),
  stopBtn: document.getElementById("stop-btn"),
  chatError: document.getElementById("chat-error"),
  memoryForm: document.getElementById("memory-search-form"),
  memoryInput: document.getElementById("memory-search-input"),
  memoryList: document.getElementById("memory-list"),
  memoryHitCount: document.getElementById("memory-hit-count"),
  headerHitCount: document.getElementById("header-hit-count"),
  memoryHeading: document.getElementById("memory-results-heading"),
  gbrainDot: document.getElementById("gbrain-dot"),
  gbrainLabel: document.getElementById("gbrain-status-label"),
  statusCapsuleBtn: document.getElementById("status-capsule-btn"),
  doctorPill: document.getElementById("doctor-pill"),
  healthHttp: document.getElementById("health-http-state"),
  healthSweep: document.getElementById("health-sweep-state"),
  healthDoctor: document.getElementById("health-doctor-state"),
  refreshHealthBtn: document.getElementById("refresh-health-btn"),
  sessionsRail: document.getElementById("sessions-rail"),
  memoryRail: document.getElementById("memory-rail"),
  toggleSessionsBtn: document.getElementById("toggle-sessions-btn"),
  collapseSessionsBtn: document.getElementById("collapse-sessions-btn"),
  toggleMemoryBtn: document.getElementById("toggle-memory-btn"),
  collapseMemoryBtn: document.getElementById("collapse-memory-btn"),
  scrim: document.getElementById("drawer-scrim"),
  toast: document.getElementById("toast"),
};

const state = {
  sessions: [],
  activeSessionId: "",
  messages: [],
  streaming: false,
  abortController: null,
  toastTimer: null,
  sessionLoadSeq: 0,
  memorySearchSeq: 0,
};

function isCompactViewport() {
  return window.matchMedia("(max-width: 1080px)").matches;
}

function showToast(text) {
  els.toast.textContent = text;
  els.toast.classList.remove("hidden");
  clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => {
    els.toast.classList.add("hidden");
  }, 3200);
}

function showChatError(text) {
  if (!text) {
    els.chatError.textContent = "";
    els.chatError.classList.add("hidden");
    return;
  }
  els.chatError.textContent = text;
  els.chatError.classList.remove("hidden");
}

function closeDrawers() {
  els.sessionsRail.classList.remove("is-open");
  els.memoryRail.classList.remove("is-open");
  els.scrim.classList.add("hidden");
}

function toggleLeftPanel() {
  if (isCompactViewport()) {
    const opening = !els.sessionsRail.classList.contains("is-open");
    closeDrawers();
    if (opening) {
      els.sessionsRail.classList.add("is-open");
      els.scrim.classList.remove("hidden");
    }
    return;
  }
  els.appShell.classList.toggle("left-collapsed");
}

function toggleRightPanel(forceOpen = false) {
  if (isCompactViewport()) {
    const opening = forceOpen || !els.memoryRail.classList.contains("is-open");
    closeDrawers();
    if (opening) {
      els.memoryRail.classList.add("is-open");
      els.scrim.classList.remove("hidden");
    }
    return;
  }
  if (forceOpen) {
    els.appShell.classList.remove("right-collapsed");
  } else {
    els.appShell.classList.toggle("right-collapsed");
  }
}

/* 00 Antigravity subtle pastel floating dust particles */
function initAmbientParticles() {
  const canvas = els.canvas;
  if (!canvas || window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const colors = [
    "rgba(142, 180, 227, 0.42)",
    "rgba(229, 179, 148, 0.36)",
    "rgba(155, 206, 152, 0.36)",
    "rgba(182, 190, 200, 0.34)",
  ];
  let width = 0;
  let height = 0;
  const pointer = { x: -999, y: -999 };
  const dots = Array.from({ length: 28 }, (_, i) => ({
    x: Math.random() * window.innerWidth,
    y: Math.random() * window.innerHeight,
    vx: (Math.random() - 0.5) * 0.24,
    vy: (Math.random() - 0.5) * 0.2,
    r: 1.4 + (i % 3) * 0.9,
    color: colors[i % colors.length],
  }));

  function resize() {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  resize();
  window.addEventListener("resize", resize, { passive: true });
  window.addEventListener(
    "pointermove",
    (e) => {
      pointer.x = e.clientX;
      pointer.y = e.clientY;
    },
    { passive: true },
  );

  function frame() {
    if (!document.hidden) {
      ctx.clearRect(0, 0, width, height);
      for (const dot of dots) {
        const dx = dot.x - pointer.x;
        const dy = dot.y - pointer.y;
        const dist = Math.hypot(dx, dy);
        if (dist > 0 && dist < 120) {
          dot.x += (dx / dist) * 0.35;
          dot.y += (dy / dist) * 0.35;
        }
        dot.x += dot.vx;
        dot.y += dot.vy;
        if (dot.x < -10) dot.x = width + 10;
        if (dot.x > width + 10) dot.x = -10;
        if (dot.y < -10) dot.y = height + 10;
        if (dot.y > height + 10) dot.y = -10;

        ctx.beginPath();
        ctx.arc(dot.x, dot.y, dot.r, 0, Math.PI * 2);
        ctx.fillStyle = dot.color;
        ctx.fill();
      }
    }
    requestAnimationFrame(frame);
  }

  requestAnimationFrame(frame);
}

function renderSessions() {
  els.sessionCount.textContent = String(state.sessions.length);
  els.sessionList.innerHTML = "";
  if (state.sessions.length === 0) {
    const empty = document.createElement("div");
    empty.className = "mini-empty";
    empty.innerHTML =
      '<p class="mini-empty-title">暂无历史会话</p><p class="mini-empty-desc">直接发送消息或点击「新建对话」开始。</p>';
    els.sessionList.appendChild(empty);
    return;
  }
  for (const sess of state.sessions) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `session-item${sess.id === state.activeSessionId ? " is-active" : ""}`;
    btn.dataset.sessionId = sess.id;

    const title = document.createElement("span");
    title.className = "session-item-title";
    title.textContent = sess.title;

    const meta = document.createElement("span");
    meta.className = "session-item-meta tabular";
    meta.textContent = sess.id.slice(0, 14);

    btn.append(title, meta);
    btn.addEventListener("click", () => {
      closeDrawers();
      void selectSession(sess.id);
    });
    els.sessionList.appendChild(btn);
  }
}

function renderMessages() {
  els.timeline.innerHTML = "";
  if (state.messages.length === 0) {
    els.timeline.appendChild(els.emptyStage);
    return;
  }
  for (const msg of state.messages) {
    const row = document.createElement("article");
    row.className = `msg-row role-${msg.role}`;

    const label = document.createElement("span");
    label.className = "msg-role-label";
    label.textContent = msg.role === "user" ? "你" : "XMuse";
    row.appendChild(label);

    if (Array.isArray(msg.tools) && msg.tools.length > 0) {
      const chips = document.createElement("div");
      chips.className = "tool-chip-list";
      for (const tool of msg.tools) {
        const chip = document.createElement("span");
        chip.className = "tool-chip";
        chip.textContent = tool;
        chips.appendChild(chip);
      }
      row.appendChild(chips);
    }

    const bubble = document.createElement("div");
    bubble.className = "msg-bubble";
    bubble.textContent = msg.content || (msg.pending ? "正在检索 GBrain 并生成回复..." : "");
    row.appendChild(bubble);
    els.timeline.appendChild(row);
  }
  els.timeline.scrollTop = els.timeline.scrollHeight;
}

function renderMemoryHits(hits, headingText) {
  els.memoryHeading.textContent = headingText;
  const countStr = String(hits.length);
  els.memoryHitCount.textContent = countStr;
  if (els.headerHitCount) {
    els.headerHitCount.textContent = countStr;
  }
  els.memoryList.innerHTML = "";

  if (hits.length === 0) {
    const empty = document.createElement("div");
    empty.className = "mini-empty";
    empty.innerHTML =
      '<p class="mini-empty-title">未命中相关记忆</p><p class="mini-empty-desc">换用更具体的实体词，或继续对话沉淀知识条目。</p>';
    els.memoryList.appendChild(empty);
    return;
  }

  for (const hit of hits) {
    const card = document.createElement("article");
    card.className = "memory-card";

    const top = document.createElement("div");
    top.className = "memory-card-top";

    const slug = document.createElement("span");
    slug.className = "memory-slug";
    slug.title = hit.slug;
    slug.textContent = hit.slug || hit.title;

    const score = document.createElement("span");
    score.className = "memory-score tabular";
    score.textContent = Number(hit.score || 0).toFixed(2);

    top.append(slug, score);

    const snippet = document.createElement("p");
    snippet.className = "memory-snippet";
    snippet.textContent = hit.snippet || "";

    card.append(top, snippet);
    els.memoryList.appendChild(card);
  }
}

async function refreshMemoryHealth() {
  try {
    const health = await client.getMemoryHealth();
    const ok = Boolean(health.healthy);
    els.gbrainDot.className = `status-dot ${ok ? "is-ok" : "is-err"}`;
    els.gbrainLabel.textContent = ok ? "GBrain 在线" : "GBrain 未连接";
    els.healthHttp.textContent = ok ? "正常" : "不可达";

    const sweep = health.maintenance?.sweep;
    const doctor = health.maintenance?.doctor;
    const sweepRan = Boolean(sweep && typeof sweep === "object");
    const sweepOk = sweepRan && sweep.ok === true && Number(sweep.exit_code ?? 0) === 0;
    els.healthSweep.textContent = !sweepRan ? "待首次运行" : sweepOk ? "正常" : "失败";

    const doctorRan = Boolean(doctor && typeof doctor === "object");
    const doctorAlert = doctor?.alert?.level || doctor?.status;
    const doctorOk =
      doctorRan &&
      doctor.ok === true &&
      Number(doctor.exit_code ?? 0) === 0 &&
      (!doctorAlert || doctorAlert === "none" || doctorAlert === "ok");
    els.healthDoctor.textContent = !doctorRan
      ? "待首次运行"
      : doctorOk
        ? "无告警"
        : doctorAlert && doctorAlert !== "none" && doctorAlert !== "ok"
          ? String(doctorAlert)
          : "异常";

    const singleWriterBroken = health.single_writer?.verified === false;
    if (!ok || singleWriterBroken || (sweepRan && !sweepOk) || (doctorRan && !doctorOk)) {
      els.doctorPill.className = "health-pill is-err";
      els.doctorPill.textContent = "需检查";
    } else if (sweepOk && doctorOk) {
      els.doctorPill.className = "health-pill is-ok";
      els.doctorPill.textContent = "健康";
    } else {
      els.doctorPill.className = "health-pill";
      els.doctorPill.textContent = "待首次巡检";
    }
  } catch {
    els.gbrainDot.className = "status-dot is-err";
    els.gbrainLabel.textContent = "健康接口异常";
    els.healthHttp.textContent = "异常";
    els.doctorPill.className = "health-pill is-err";
    els.doctorPill.textContent = "离线";
  }
}

async function runMemorySearch(query, heading = "检索结果") {
  const trimmed = (query || "").trim();
  if (!trimmed) return;
  const seq = ++state.memorySearchSeq;
  try {
    const res = await client.searchMemory(trimmed, 8);
    if (seq !== state.memorySearchSeq) return;
    renderMemoryHits(res.hits || [], heading);
  } catch {
    if (seq !== state.memorySearchSeq) return;
    renderMemoryHits([], `${heading}（暂不可用）`);
  }
}

async function loadSessions() {
  try {
    state.sessions = await client.listSessions();
    renderSessions();
    if (!state.activeSessionId && state.sessions.length > 0) {
      await selectSession(state.sessions[0].id);
    }
  } catch {
    state.sessions = [];
    renderSessions();
  }
}

async function selectSession(sessionId) {
  if (state.streaming && state.abortController) {
    state.abortController.abort();
  }
  const seq = ++state.sessionLoadSeq;
  state.activeSessionId = sessionId;
  const active = state.sessions.find((s) => s.id === sessionId);
  els.activeTitle.textContent = active ? active.title : sessionId;
  renderSessions();
  showChatError("");
  try {
    const msgs = await client.getMessages(sessionId);
    if (seq !== state.sessionLoadSeq || state.activeSessionId !== sessionId) return;
    state.messages = msgs;
    renderMessages();
  } catch (err) {
    if (seq !== state.sessionLoadSeq || state.activeSessionId !== sessionId) return;
    showChatError(`加载会话消息失败：${err.message}`);
  }
}

async function ensureActiveSession(initialPrompt) {
  if (state.activeSessionId) return state.activeSessionId;
  const title = initialPrompt.slice(0, 24) || "新对话";
  const created = await client.createSession(title);
  if (!created.id) {
    throw new Error("创建会话未返回有效 session_id");
  }
  state.sessions = [created, ...state.sessions];
  state.activeSessionId = created.id;
  els.activeTitle.textContent = created.title;
  renderSessions();
  return created.id;
}

function setStreaming(active, statusLabel = "") {
  state.streaming = active;
  els.sendBtn.disabled = active;
  els.stopBtn.classList.toggle("hidden", !active);
  els.streamState.textContent = statusLabel || (active ? "生成中..." : "就绪");
}

async function handleSend(text) {
  const prompt = (text || "").trim();
  if (!prompt || state.streaming) return;
  showChatError("");
  setStreaming(true);

  const assistantMsg = {
    id: `local-assistant-${Date.now()}`,
    role: "assistant",
    content: "",
    tools: [],
    pending: true,
  };
  let finalStatusLabel = "就绪";

  try {
    const sessionId = await ensureActiveSession(prompt);
    state.messages.push(
      { id: `local-user-${Date.now()}`, role: "user", content: prompt },
      assistantMsg,
    );
    els.composerInput.value = "";
    renderMessages();

    void runMemorySearch(prompt, "本轮召回参考");

    state.abortController = new AbortController();
    await client.streamChat(
      sessionId,
      prompt,
      (evt) => {
        if (state.activeSessionId !== sessionId) return;
        if (evt.event === "assistant.delta" && evt.data?.delta) {
          assistantMsg.pending = false;
          assistantMsg.content += String(evt.data.delta);
          renderMessages();
        } else if (evt.event === "tool.started" && evt.data?.tool_name) {
          assistantMsg.tools.push(`调用 ${evt.data.tool_name}`);
          renderMessages();
        } else if (evt.event === "assistant.completed") {
          assistantMsg.pending = false;
          if (typeof evt.data?.content === "string" && evt.data.content) {
            assistantMsg.content = evt.data.content;
          }
          if (evt.data?.completed === false) {
            finalStatusLabel = "未完成";
            showChatError(`回复未完整结束：${evt.data?.error || "达到执行上限或被中断"}`);
          }
          renderMessages();
        } else if (evt.event === "run.failed") {
          finalStatusLabel = "失败";
          showChatError(`对话运行失败：${evt.data?.error || evt.data?.message || "未知错误"}`);
        } else if (evt.event === "run.cancelled") {
          finalStatusLabel = "已取消";
          showToast("本次对话已取消");
        } else if (evt.event === "error") {
          finalStatusLabel = "异常";
          showChatError(`回复中断：${evt.data?.message || "未知错误"}`);
        }
      },
      state.abortController.signal,
    );
  } catch (err) {
    if (err.name === "AbortError") {
      finalStatusLabel = "已停止";
      showToast("已停止本次生成");
    } else {
      finalStatusLabel = "异常";
      assistantMsg.pending = false;
      if (!assistantMsg.content) {
        state.messages = state.messages.filter((m) => m !== assistantMsg);
        renderMessages();
      }
      showChatError(`无法连接到 xmuse-core 对话流：${err.message}`);
    }
  } finally {
    assistantMsg.pending = false;
    state.abortController = null;
    setStreaming(false, finalStatusLabel);
    renderMessages();
  }
}

els.newSessionBtn.addEventListener("click", async () => {
  closeDrawers();
  showChatError("");
  try {
    const created = await client.createSession(`对话 ${state.sessions.length + 1}`);
    if (!created.id) {
      throw new Error("创建会话未返回有效 session_id");
    }
    state.sessionLoadSeq += 1;
    state.sessions = [created, ...state.sessions];
    state.activeSessionId = created.id;
    state.messages = [];
    els.activeTitle.textContent = created.title;
    renderSessions();
    renderMessages();
    showToast("已创建新对话");
  } catch (err) {
    showChatError(`创建会话失败：${err.message}`);
  }
});

els.composerForm.addEventListener("submit", (event) => {
  event.preventDefault();
  void handleSend(els.composerInput.value);
});

els.composerInput.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
    event.preventDefault();
    void handleSend(els.composerInput.value);
  }
});

els.stopBtn.addEventListener("click", () => {
  state.abortController?.abort();
});

els.starterRow.addEventListener("click", (event) => {
  const btn = event.target.closest(".starter-card");
  if (!btn) return;
  const prompt = btn.dataset.prompt || "";
  els.composerInput.value = prompt;
  els.composerInput.focus();
});

els.memoryForm.addEventListener("submit", (event) => {
  event.preventDefault();
  void runMemorySearch(els.memoryInput.value, "手动检索结果");
});

els.refreshHealthBtn.addEventListener("click", () => {
  void refreshMemoryHealth();
  showToast("已刷新 GBrain 健康状态");
});

els.toggleSessionsBtn.addEventListener("click", toggleLeftPanel);
els.collapseSessionsBtn.addEventListener("click", toggleLeftPanel);
els.toggleMemoryBtn.addEventListener("click", () => toggleRightPanel(false));
els.collapseMemoryBtn.addEventListener("click", () => toggleRightPanel(false));
els.statusCapsuleBtn.addEventListener("click", () => toggleRightPanel(true));
els.scrim.addEventListener("click", closeDrawers);

initAmbientParticles();
void loadSessions();
void refreshMemoryHealth();

let browserController = null;
let egressController = null;

const vaultController = createVaultController({
  client,
  onToast: showToast,
  onBeforeOpen: () => {
    if (browserController?.state.open) {
      browserController.setOpen(false);
    }
    if (egressController?.state.open) {
      egressController.setOpen(false);
    }
  },
  elements: {
    chatStage: els.timeline,
    composerForm: els.composerForm,
    vaultView: document.getElementById("vault-view"),
    toggleVaultBtn: document.getElementById("toggle-vault-btn"),
    closeVaultBtn: document.getElementById("vault-close-btn"),
    refreshVaultBtn: document.getElementById("vault-refresh-btn"),
    headerBadge: document.getElementById("vault-pending-badge"),
    cardsCount: document.getElementById("vault-cards-count"),
    grantsCount: document.getElementById("vault-grants-count"),
    errorBanner: document.getElementById("vault-error"),
    tabButtons: Array.from(document.querySelectorAll("[data-vault-tab]")),
    cardsPane: document.getElementById("vault-pane-cards"),
    grantsPane: document.getElementById("vault-pane-grants"),
    auditPane: document.getElementById("vault-pane-audit"),
    createForm: document.getElementById("vault-create-form"),
    nameInput: document.getElementById("vault-card-name"),
    kindSelect: document.getElementById("vault-card-kind"),
    originsInput: document.getElementById("vault-card-origins"),
    loginFields: document.getElementById("vault-login-fields"),
    tokenFields: document.getElementById("vault-token-fields"),
    oauthFields: document.getElementById("vault-oauth-fields"),
    gmailPresetBtn: document.getElementById("vault-gmail-preset-btn"),
    usernameInput: document.getElementById("vault-card-username"),
    passwordInput: document.getElementById("vault-card-password"),
    totpInput: document.getElementById("vault-card-totp"),
    tokenInput: document.getElementById("vault-card-token"),
    headerTemplateInput: document.getElementById("vault-card-header-tpl"),
    oauthEmailInput: document.getElementById("vault-oauth-email"),
    oauthClientIdInput: document.getElementById("vault-oauth-client-id"),
    oauthClientSecretInput: document.getElementById("vault-oauth-client-secret"),
    oauthRefreshTokenInput: document.getElementById("vault-oauth-refresh-token"),
    oauthTokenUriInput: document.getElementById("vault-oauth-token-uri"),
    submitBtn: document.getElementById("vault-submit-btn"),
    cancelEditBtn: document.getElementById("vault-cancel-edit-btn"),
    cardsList: document.getElementById("vault-cards-list"),
    grantsList: document.getElementById("vault-grants-list"),
    auditList: document.getElementById("vault-audit-list"),
    approvalModal: document.getElementById("vault-approval-modal"),
    approvalCardHost: document.getElementById("vault-approval-card"),
  },
});
vaultController.bindEvents();
vaultController.startPolling(1500);

browserController = createBrowserController({
  client,
  onToast: showToast,
  onBeforeOpen: () => {
    if (vaultController.state.open) {
      vaultController.setOpen(false);
    }
    if (egressController?.state.open) {
      egressController.setOpen(false);
    }
  },
  elements: {
    chatStage: els.timeline,
    composerForm: els.composerForm,
    browserView: document.getElementById("browser-view"),
    toggleBrowserBtn: document.getElementById("toggle-browser-btn"),
    closeBrowserBtn: document.getElementById("browser-close-view-btn"),
    refreshBtn: document.getElementById("browser-refresh-btn"),
    headerBadge: document.getElementById("browser-active-badge"),
    capacityChip: document.getElementById("browser-capacity-chip"),
    urlInput: document.getElementById("browser-open-url"),
    openCellBtn: document.getElementById("browser-open-cell-btn"),
    errorBanner: document.getElementById("browser-error"),
    cellStrip: document.getElementById("browser-cell-strip"),
    leaseLamp: document.getElementById("browser-lease-lamp"),
    leaseText: document.getElementById("browser-lease-text"),
    egressPill: document.getElementById("browser-egress-pill"),
    activeUrl: document.getElementById("browser-active-url"),
    takeoverBtn: document.getElementById("browser-takeover-btn"),
    handbackBtn: document.getElementById("browser-handback-btn"),
    closeCellBtn: document.getElementById("browser-close-cell-btn"),
    emptyStage: document.getElementById("browser-empty-stage"),
    frameWrap: document.getElementById("browser-frame-wrap"),
    liveFrame: document.getElementById("browser-live-frame"),
    watchShield: document.getElementById("browser-watch-shield"),
  },
});
browserController.bindEvents();
browserController.startPolling(2500);

egressController = createEgressController({
  client,
  onToast: showToast,
  onBeforeOpen: () => {
    if (vaultController.state.open) {
      vaultController.setOpen(false);
    }
    if (browserController?.state.open) {
      browserController.setOpen(false);
    }
  },
  elements: {
    chatStage: els.timeline,
    composerForm: els.composerForm,
    egressView: document.getElementById("egress-view"),
    toggleEgressBtn: document.getElementById("toggle-egress-btn"),
    closeEgressBtn: document.getElementById("egress-close-btn"),
    refreshBtn: document.getElementById("egress-refresh-btn"),
    headerBadge: document.getElementById("egress-active-badge"),
    capacityChip: document.getElementById("egress-capacity-chip"),
    nodeCountChip: document.getElementById("egress-node-count-chip"),
    errorBanner: document.getElementById("egress-error"),
    defaultProbeBtn: document.getElementById("egress-default-probe-btn"),
    defaultProbeBadge: document.getElementById("egress-default-probe-badge"),
    subForm: document.getElementById("egress-sub-form"),
    subInput: document.getElementById("egress-sub-yaml"),
    subApplyBtn: document.getElementById("egress-sub-apply-btn"),
    subFeedback: document.getElementById("egress-sub-feedback"),
    searchInput: document.getElementById("egress-node-search"),
    slotsGrid: document.getElementById("egress-slots-grid"),
  },
});
egressController.bindEvents();
egressController.startPolling(5000);

window.addEventListener("keydown", (event) => {
  if (event.key === "Escape") {
    if (vaultController.state.open) {
      vaultController.setOpen(false);
    } else if (browserController.state.open) {
      browserController.setOpen(false);
    } else if (egressController.state.open) {
      egressController.setOpen(false);
    }
  }
});
