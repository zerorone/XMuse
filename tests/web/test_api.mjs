import assert from "node:assert/strict";
import test from "node:test";
import {
  createConsoleClient,
  normalizeMessages,
  normalizeSessionRecord,
  normalizeSessions,
  parseSseBuffer,
} from "../../web/api.js";

test("parseSseBuffer handles incremental multi-chunk Hermes SSE frames", () => {
  const chunk1 =
    'event: run.started\ndata: {"run_id":"r1"}\n\n' +
    'event: assistant.delta\ndata: {"delta":"你';
  const first = parseSseBuffer(chunk1);
  assert.equal(first.events.length, 1);
  assert.equal(first.events[0].event, "run.started");
  assert.equal(first.events[0].data.run_id, "r1");

  const chunk2 = first.rest + '好"}\n\nevent: done\ndata: {}\n\n';
  const second = parseSseBuffer(chunk2);
  assert.equal(second.events.length, 2);
  assert.equal(second.events[0].event, "assistant.delta");
  assert.equal(second.events[0].data.delta, "你好");
  assert.equal(second.events[1].event, "done");
  assert.equal(second.rest, "");
});

test("parseSseBuffer ignores comment keepalives and preserves non-JSON text", () => {
  const raw = ": keep-alive\n\nevent: notice\ndata: plain text line\n\n";
  const { events, rest } = parseSseBuffer(raw);
  assert.equal(rest, "");
  assert.equal(events.length, 1);
  assert.equal(events[0].event, "notice");
  assert.equal(events[0].data, "plain text line");
});

test("normalizeSessionRecord unwraps Hermes POST /api/sessions envelope", () => {
  const rec = normalizeSessionRecord({
    object: "hermes.session",
    session: { id: "sess-hermes-1", title: "Mac Mini 对话", updated_at: "2026-12-25T00:00:00Z" },
  });
  assert.equal(rec.id, "sess-hermes-1");
  assert.equal(rec.title, "Mac Mini 对话");
});

test("normalizeSessions and normalizeMessages filter and normalize payloads", () => {
  const sessions = normalizeSessions({
    sessions: [
      { session_id: "s-1", title: "日常记忆" },
      { id: "", title: "missing id" },
    ],
  });
  assert.equal(sessions.length, 1);
  assert.equal(sessions[0].id, "s-1");
  assert.equal(sessions[0].title, "日常记忆");

  const messages = normalizeMessages({
    messages: [
      { role: "system", content: "hidden" },
      { id: "m1", role: "user", content: "hi" },
      { id: "m2", role: "assistant", content: "hello" },
    ],
  });
  assert.equal(messages.length, 2);
  assert.deepEqual(
    messages.map((m) => [m.role, m.content]),
    [
      ["user", "hi"],
      ["assistant", "hello"],
    ],
  );
});

test("streamChat throws when SSE closes before any terminal event", async () => {
  const origFetch = globalThis.fetch;
  try {
    globalThis.fetch = async () =>
      new Response('event: assistant.delta\ndata: {"delta":"half"}\n\n', {
        status: 200,
        headers: { "Content-Type": "text/event-stream" },
      });
    const client = createConsoleClient("http://127.0.0.1:9999");
    const seen = [];
    await assert.rejects(
      () => client.streamChat("s-1", "hi", (evt) => seen.push(evt)),
      /终态事件/,
    );
    assert.equal(seen.length, 1);
  } finally {
    globalThis.fetch = origFetch;
  }
});
