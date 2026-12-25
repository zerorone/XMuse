import { createConsoleClient } from "./api.js";

const client = createConsoleClient("");

const els = {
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
  memoryHeading: document.getElementById("memory-results-heading"),
  gbrainDot: document.getElementById("gbrain-dot"),
  gbrainLabel: document.getElementById("gbrain-status-label"),
  doctorPill: document.getElementById("doctor-pill"),
  healthHttp: document.getElementById("health-http-state"),
  healthSweep: document.getElementById("health-sweep-state"),
  healthDoctor: document.getElementById("health-doctor-state"),
  refreshHealthBtn: document.getElementById("refresh-health-btn"),
  sessionsRail: document.getElementById("sessions-rail"),
  memoryRail: document.getElementById("memory-rail"),
  toggleSessionsBtn: document.getElementById("toggle-sessions-btn"),
  toggleMemoryBtn: document.getElementById("toggle-memory-btn"),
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
};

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

function openDrawer(rail) {
  closeDrawers();
  rail.classList.add("is-open");
  els.scrim.classList.remove("hidden");
}

function renderSessions() {
  els.sessionCount.textContent = String(state.sessions.length);
  els.sessionList.innerHTML = "";
  if (state.sessions.length === 0) {
    const empty = document.createElement("div");
    empty.className = "mini-empty";
    empty.innerHTML =
      '<p class="mini-empty-title">暂无会话</p><p class="mini-empty-desc">点击上方「新建会话」或直接发送消息。</p>';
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
      selectSession(sess.id);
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
    bubble.textContent = msg.content || (msg.pending ? "正在思考并检索 GBrain..." : "");
    row.appendChild(bubble);
    els.timeline.appendChild(row);
  }
  els.timeline.scrollTop = els.timeline.scrollHeight;
}

function renderMemoryHits(hits, headingText) {
  els.memoryHeading.textContent = headingText;
  els.memoryHitCount.textContent = String(hits.length);
  els.memoryList.innerHTML = "";

  if (hits.length === 0) {
    const empty = document.createElement("div");
    empty.className = "mini-empty";
    empty.innerHTML =
      '<p class="mini-empty-title">未命中相关记忆</p><p class="mini-empty-desc">尝试换用更具体的实体词，或继续对话积累知识条目。</p>';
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
    els.gbrainLabel.textContent = ok ? "GBrain 在线 (单写者)" : "GBrain 未连接";
    els.healthHttp.textContent = ok ? "正常" : "不可达";

    const sweep = health.maintenance?.sweep;
    const doctor = health.maintenance?.doctor;
    els.healthSweep.textContent = sweep ? "已记录" : "待首次运行";
    const doctorAlert = doctor?.alert?.level || doctor?.status;
    const doctorOk = ok && (!doctorAlert || doctorAlert === "none" || doctorAlert === "ok");
    els.healthDoctor.textContent = !doctor
      ? "待首次运行"
      : doctorOk
        ? "无告警"
        : String(doctorAlert);
    els.doctorPill.className = `health-pill ${doctorOk ? "is-ok" : "is-err"}`;
    els.doctorPill.textContent = doctorOk ? "健康" : "需检查";
  } catch {
    els.gbrainDot.className = "status-dot is-err";
    els.gbrainLabel.textContent = "健康接口不可达";
    els.healthHttp.textContent = "异常";
    els.doctorPill.className = "health-pill is-err";
    els.doctorPill.textContent = "离线";
  }
}

async function runMemorySearch(query, heading = "检索结果") {
  const trimmed = (query || "").trim();
  if (!trimmed) return;
  try {
    const res = await client.searchMemory(trimmed, 8);
    renderMemoryHits(res.hits || [], heading);
  } catch {
    renderMemoryHits([], `${heading}（检索暂不可用）`);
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
  state.activeSessionId = sessionId;
  const active = state.sessions.find((s) => s.id === sessionId);
  els.activeTitle.textContent = active ? active.title : sessionId;
  renderSessions();
  showChatError("");
  try {
    state.messages = await client.getMessages(sessionId);
    renderMessages();
  } catch (err) {
    showChatError(`加载会话消息失败：${err.message}`);
  }
}

async function ensureActiveSession(initialPrompt) {
  if (state.activeSessionId) return state.activeSessionId;
  const title = initialPrompt.slice(0, 24) || "新会话";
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

function setStreaming(active) {
  state.streaming = active;
  els.sendBtn.disabled = active;
  els.stopBtn.classList.toggle("hidden", !active);
  els.streamState.textContent = active ? "流式回复中..." : "就绪";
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

  try {
    const sessionId = await ensureActiveSession(prompt);
    state.messages.push(
      { id: `local-user-${Date.now()}`, role: "user", content: prompt },
      assistantMsg,
    );
    els.composerInput.value = "";
    renderMessages();

    // Parallel read-only recall lookup so the user sees matching GBrain memory immediately.
    void runMemorySearch(prompt, "本轮召回参考");

    state.abortController = new AbortController();
    await client.streamChat(
      sessionId,
      prompt,
      (evt) => {
        if (evt.event === "assistant.delta" && evt.data?.delta) {
          assistantMsg.pending = false;
          assistantMsg.content += String(evt.data.delta);
          renderMessages();
        } else if (evt.event === "tool.started" && evt.data?.tool_name) {
          assistantMsg.tools.push(`调用 ${evt.data.tool_name}`);
          renderMessages();
        } else if (evt.event === "assistant.completed" && typeof evt.data?.content === "string") {
          assistantMsg.pending = false;
          if (evt.data.content) {
            assistantMsg.content = evt.data.content;
          }
          renderMessages();
        } else if (evt.event === "error") {
          showChatError(`回复中断：${evt.data?.message || "未知错误"}`);
        }
      },
      state.abortController.signal,
    );
  } catch (err) {
    if (err.name === "AbortError") {
      showToast("已停止本次生成");
    } else {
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
    setStreaming(false);
    renderMessages();
  }
}

els.newSessionBtn.addEventListener("click", async () => {
  closeDrawers();
  showChatError("");
  try {
    const created = await client.createSession(`会话 ${state.sessions.length + 1}`);
    state.sessions = [created, ...state.sessions];
    state.activeSessionId = created.id;
    state.messages = [];
    els.activeTitle.textContent = created.title;
    renderSessions();
    renderMessages();
    showToast("已创建新会话");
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
  const btn = event.target.closest(".starter-pill");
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

els.toggleSessionsBtn.addEventListener("click", () => openDrawer(els.sessionsRail));
els.toggleMemoryBtn.addEventListener("click", () => openDrawer(els.memoryRail));
els.scrim.addEventListener("click", closeDrawers);

void loadSessions();
void refreshMemoryHealth();
