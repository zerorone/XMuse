/**
 * XMuse Web Console API & SSE frame parser (pure ES module, zero external deps).
 */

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

export function normalizeSessions(payload) {
  const list = Array.isArray(payload)
    ? payload
    : Array.isArray(payload?.sessions)
      ? payload.sessions
      : Array.isArray(payload?.data)
        ? payload.data
        : [];
  return list.map((item) => ({
    id: String(item.id || item.session_id || ""),
    title: String(item.title || item.name || item.id || "未命名会话"),
    updatedAt: item.updated_at || item.created_at || "",
  })).filter((s) => s.id);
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
      const msg = json.detail || json.error || `HTTP ${res.status}`;
      throw new Error(typeof msg === "string" ? msg : JSON.stringify(msg));
    }
    return json;
  }

  return {
    async listSessions() {
      return normalizeSessions(await requestJson("/api/sessions"));
    },
    async createSession(title = "新会话") {
      const created = await requestJson("/api/sessions", {
        method: "POST",
        body: JSON.stringify({ title }),
      });
      return {
        id: String(created.id || created.session_id || ""),
        title: String(created.title || title),
        updatedAt: created.updated_at || created.created_at || new Date().toISOString(),
      };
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

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const parsed = parseSseBuffer(buffer);
        buffer = parsed.rest;
        for (const evt of parsed.events) {
          onEvent(evt);
        }
      }
      if (buffer.trim()) {
        const tail = parseSseBuffer(`${buffer}\n\n`);
        for (const evt of tail.events) {
          onEvent(evt);
        }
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
  };
}
