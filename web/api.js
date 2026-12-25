/**
 * XMuse Web Console API & SSE frame parser (pure ES module, zero external deps).
 */

const TERMINAL_SSE_EVENTS = new Set([
  "done",
  "run.completed",
  "run.failed",
  "run.cancelled",
  "error",
]);

/**
 * Incrementally parse Server-Sent Events frames from a text buffer.
 * Returns { events: Array<{ event: string, data: any }>, rest: string }.
 */
export function parseSseBuffer(buffer) {
  const normalized = buffer.replace(/\r\n/g, "\n");
  const blocks = normalized.split("\n\n");
  const rest = blocks.pop() ?? "";
  const events = [];

  for (const block of blocks) {
    if (!block.trim()) continue;
    let eventName = "message";
    const dataLines = [];

    for (const line of block.split("\n")) {
      if (!line || line.startsWith(":")) continue;
      if (line.startsWith("event:")) {
        eventName = line.slice(6).trim() || "message";
      } else if (line.startsWith("data:")) {
        dataLines.push(line.slice(5).trimStart());
      }
    }

    if (dataLines.length === 0) continue;
    const rawData = dataLines.join("\n");
    let parsed = rawData;
    try {
      parsed = JSON.parse(rawData);
    } catch {
      // Keep plain text payload if non-JSON.
    }
    events.push({ event: eventName, data: parsed });
  }

  return { events, rest };
}

export function normalizeSessionRecord(item, fallbackTitle = "未命名会话") {
  const src = item && typeof item.session === "object" && item.session !== null ? item.session : item;
  return {
    id: String(src?.id || src?.session_id || ""),
    title: String(src?.title || src?.name || src?.id || fallbackTitle),
    updatedAt: src?.updated_at || src?.created_at || "",
  };
}

export function normalizeSessions(payload) {
  const list = Array.isArray(payload)
    ? payload
    : Array.isArray(payload?.sessions)
      ? payload.sessions
      : Array.isArray(payload?.data)
        ? payload.data
        : [];
  return list.map((item) => normalizeSessionRecord(item)).filter((s) => s.id);
}

export function normalizeMessages(payload) {
  const list = Array.isArray(payload)
    ? payload
    : Array.isArray(payload?.messages)
      ? payload.messages
      : Array.isArray(payload?.data)
        ? payload.data
        : [];
  return list
    .filter((m) => m && (m.role === "user" || m.role === "assistant"))
    .map((m) => ({
      id: String(m.id || `${m.role}-${Math.random().toString(36).slice(2, 8)}`),
      role: m.role,
      content: typeof m.content === "string" ? m.content : JSON.stringify(m.content ?? ""),
      timestamp: m.timestamp || "",
    }));
}

export function createConsoleClient(baseUrl = "") {
  const root = baseUrl.replace(/\/$/, "");

  async function requestJson(path, options = {}) {
    const res = await fetch(`${root}${path}`, {
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    });
    const text = await res.text();
    let json = {};
    try {
      json = text ? JSON.parse(text) : {};
    } catch {
      json = { raw: text };
    }
    if (!res.ok) {
      const msg = json.message || json.detail || json.error || `HTTP ${res.status}`;
      throw new Error(typeof msg === "string" ? msg : JSON.stringify(msg));
    }
    return json;
  }

  return {
    async listSessions() {
      return normalizeSessions(await requestJson("/api/sessions"));
    },
    async createSession(title = "新对话") {
      const created = await requestJson("/api/sessions", {
        method: "POST",
        body: JSON.stringify({ title }),
      });
      return normalizeSessionRecord(created, title);
    },
    async getMessages(sessionId) {
      const data = await requestJson(`/api/sessions/${encodeURIComponent(sessionId)}/messages`);
      return normalizeMessages(data);
    },
    async streamChat(sessionId, message, onEvent, signal) {
      const res = await fetch(
        `${root}/api/sessions/${encodeURIComponent(sessionId)}/chat/stream`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "text/event-stream",
          },
          body: JSON.stringify({ message }),
          signal,
        },
      );
      if (!res.ok) {
        const text = await res.text();
        throw new Error(text || `HTTP ${res.status}`);
      }
      if (!res.body) {
        throw new Error("Stream body unavailable");
      }
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let sawTerminal = false;

      const emit = (evt) => {
        if (TERMINAL_SSE_EVENTS.has(evt.event)) {
          sawTerminal = true;
        }
        onEvent(evt);
      };

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const parsed = parseSseBuffer(buffer);
        buffer = parsed.rest;
        for (const evt of parsed.events) {
          emit(evt);
        }
      }
      if (buffer.trim()) {
        const tail = parseSseBuffer(`${buffer}\n\n`);
        for (const evt of tail.events) {
          emit(evt);
        }
      }
      if (!sawTerminal) {
        throw new Error("流式连接在收到终态事件前中断");
      }
    },
    async searchMemory(query, limit = 8) {
      const qs = new URLSearchParams({ q: query, limit: String(limit) });
      return requestJson(`/api/memory/search?${qs.toString()}`);
    },
    async getMemoryHealth() {
      const res = await fetch(`${root}/api/memory/health`);
      const data = await res.json();
      return { ok: res.ok, ...data };
    },
    async listVaultCards() {
      const data = await requestJson("/api/vault/cards");
      return Array.isArray(data.cards) ? data.cards : [];
    },
    async createVaultCard(payload) {
      const data = await requestJson("/api/vault/cards", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      return data.card;
    },
    async updateVaultCard(cardId, payload) {
      const data = await requestJson(`/api/vault/cards/${encodeURIComponent(cardId)}`, {
        method: "PATCH",
        body: JSON.stringify(payload),
      });
      return data.card;
    },
    async deleteVaultCard(cardId) {
      return requestJson(`/api/vault/cards/${encodeURIComponent(cardId)}`, {
        method: "DELETE",
      });
    },
    async listPendingApprovals() {
      const data = await requestJson("/api/vault/approvals/pending");
      return Array.isArray(data.approvals) ? data.approvals : [];
    },
    async decideApproval(approvalId, decision) {
      return requestJson(`/api/vault/approvals/${encodeURIComponent(approvalId)}/decide`, {
        method: "POST",
        body: JSON.stringify({ decision }),
      });
    },
    async listVaultGrants(includeRevoked = false) {
      const qs = includeRevoked ? "?include_revoked=1" : "";
      const data = await requestJson(`/api/vault/grants${qs}`);
      return Array.isArray(data.grants) ? data.grants : [];
    },
    async revokeVaultGrant(grantId) {
      return requestJson(`/api/vault/grants/${encodeURIComponent(grantId)}/revoke`, {
        method: "POST",
        body: JSON.stringify({}),
      });
    },
    async listVaultAudit(limit = 50) {
      const data = await requestJson(`/api/vault/audit?limit=${encodeURIComponent(String(limit))}`);
      return Array.isArray(data.audits) ? data.audits : [];
    },
    async listBrowserCells() {
      return requestJson("/api/browser/cells");
    },
    async openBrowserCell(payload = {}) {
      return requestJson("/api/browser/cells", {
        method: "POST",
        body: JSON.stringify(payload),
      });
    },
    async closeBrowserCell(cellId) {
      return requestJson(`/api/browser/cells/${encodeURIComponent(cellId)}?force=1`, {
        method: "DELETE",
      });
    },
    async takeoverBrowserCell(cellId, viewerId = "web-owner") {
      return requestJson(`/api/browser/cells/${encodeURIComponent(cellId)}/takeover`, {
        method: "POST",
        body: JSON.stringify({ viewer_id: viewerId }),
      });
    },
    async handbackBrowserCell(cellId) {
      return requestJson(`/api/browser/cells/${encodeURIComponent(cellId)}/handback`, {
        method: "POST",
        body: JSON.stringify({}),
      });
    },
    async heartbeatBrowserCell(cellId) {
      return requestJson(`/api/browser/cells/${encodeURIComponent(cellId)}/heartbeat`, {
        method: "POST",
        body: JSON.stringify({}),
      });
    },
    async disconnectBrowserCell(cellId) {
      return requestJson(`/api/browser/cells/${encodeURIComponent(cellId)}/viewer-disconnect`, {
        method: "POST",
        body: JSON.stringify({}),
      });
    },
    async getEgressHealth() {
      const res = await fetch(`${root}/api/egress/health`);
      const data = await res.json();
      return { ok: res.ok, ...data };
    },
    async getEgressStatus() {
      return requestJson("/api/egress/status");
    },
    async selectEgressSlot(slot, node, { probe = true } = {}) {
      return requestJson(`/api/egress/slots/${encodeURIComponent(String(slot))}/select`, {
        method: "POST",
        body: JSON.stringify({ node, probe: Boolean(probe) }),
      });
    },
    async probeEgressSlot(slot = 0) {
      return requestJson(`/api/egress/slots/${encodeURIComponent(String(slot))}/probe`, {
        method: "POST",
        body: JSON.stringify({}),
      });
    },
    async applyEgressSubscription(yaml) {
      return requestJson("/api/egress/subscription", {
        method: "POST",
        body: JSON.stringify({ yaml }),
      });
    },
  };
}
