import assert from "node:assert/strict";
import test from "node:test";
import { normalizeMessages, normalizeSessions, parseSseBuffer } from "../../web/api.js";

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
