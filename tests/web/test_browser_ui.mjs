import assert from "node:assert/strict";
import test from "node:test";

import { createConsoleClient } from "../../web/api.js";
import {
  CELL_SLOTS,
  MAX_CONCURRENT_WINDOWS,
  buildLiveViewSrc,
  formatCapacitySummary,
  formatLeaseStatus,
} from "../../web/src/features/browser/browser.js";

test("CELL_SLOTS and MAX_CONCURRENT_WINDOWS enforce 5-cell hard cap", () => {
  assert.equal(MAX_CONCURRENT_WINDOWS, 5);
  assert.deepEqual(CELL_SLOTS, ["cell-01", "cell-02", "cell-03", "cell-04", "cell-05"]);
  assert.equal(formatCapacitySummary(3, 5), "3/5");
});

test("formatLeaseStatus and buildLiveViewSrc reflect AGENT watch-only, HUMAN takeover, and blind-fill lock", () => {
  const agentCell = { cell_id: "cell-01", holder: "AGENT", epoch: 1, vault_filled_unsubmitted: false };
  const agentStatus = formatLeaseStatus(agentCell);
  assert.equal(agentStatus.tone, "agent");
  assert.equal(agentStatus.interactive, false);
  assert.match(agentStatus.label, /围观只读/);
  assert.equal(
    buildLiveViewSrc(agentCell),
    "/api/browser/cells/cell-01/live?interactive=false&epoch=1",
  );

  const lockedCell = { cell_id: "cell-01", holder: "AGENT", epoch: 1, vault_filled_unsubmitted: true };
  const lockedStatus = formatLeaseStatus(lockedCell);
  assert.equal(lockedStatus.tone, "locked");
  assert.equal(lockedStatus.interactive, false);
  assert.match(lockedStatus.label, /禁截图/);

  const humanCell = { cell_id: "cell-01", holder: "HUMAN", epoch: 2, vault_filled_unsubmitted: false };
  const humanStatus = formatLeaseStatus(humanCell);
  assert.equal(humanStatus.tone, "human");
  assert.equal(humanStatus.interactive, true);
  assert.match(humanStatus.label, /人工接管中/);
  assert.equal(
    buildLiveViewSrc(humanCell),
    "/api/browser/cells/cell-01/live?interactive=true&epoch=2",
  );
});

test("createConsoleClient exposes all 5-Cell browser arbiter API methods", () => {
  const client = createConsoleClient("http://127.0.0.1:8080");
  for (const method of [
    "listBrowserCells",
    "openBrowserCell",
    "closeBrowserCell",
    "takeoverBrowserCell",
    "handbackBrowserCell",
    "heartbeatBrowserCell",
    "disconnectBrowserCell",
  ]) {
    assert.equal(typeof client[method], "function", `missing ${method}`);
  }
});

test("createBrowserController keeps live iframe unloaded while closed and blocks stale poll overwrite", async () => {
  const { createBrowserController } = await import("../../web/src/features/browser/browser.js");
  const fakeClassList = () => {
    const set = new Set();
    return {
      add: (c) => set.add(c),
      remove: (c) => set.delete(c),
      toggle: (c, force) => (force === undefined ? (set.has(c) ? set.delete(c) : set.add(c)) : (force ? set.add(c) : set.delete(c))),
      contains: (c) => set.has(c),
    };
  };
  const liveFrame = { src: "about:blank" };
  let resolveSlowPoll;
  let pollCalls = 0;
  const fakeClient = {
    async listBrowserCells() {
      pollCalls += 1;
      if (pollCalls === 1) {
        return {
          max_concurrent_windows: 5,
          cells: [{ cell_id: "cell-01", holder: "AGENT", epoch: 1, url: "https://example.com" }],
        };
      }
      return new Promise((resolve) => {
        resolveSlowPoll = resolve;
      });
    },
    async takeoverBrowserCell() {
      return { cell_id: "cell-01", holder: "HUMAN", epoch: 2, url: "https://example.com" };
    },
    async disconnectBrowserCell() {
      return { ok: true };
    },
  };
  const ctrl = createBrowserController({
    client: fakeClient,
    elements: {
      liveFrame,
      browserView: { classList: fakeClassList() },
      chatStage: { classList: fakeClassList() },
      composerForm: { classList: fakeClassList() },
      toggleBrowserBtn: { classList: fakeClassList() },
      emptyStage: { classList: fakeClassList() },
      frameWrap: { classList: fakeClassList() },
      watchShield: { classList: fakeClassList() },
    },
  });

  // While panel is closed, background refresh must NOT load live iframe.
  await ctrl.refresh();
  assert.equal(liveFrame.src, "about:blank");

  // Open panel, start a slow poll, then takeover before slow poll finishes.
  ctrl.state.open = true;
  const slowPollPromise = ctrl.refresh();
  await ctrl.takeoverSelected();
  assert.equal(ctrl.state.cells[0].holder, "HUMAN");
  assert.equal(ctrl.state.cells[0].epoch, 2);

  // When stale poll resolves with AGENT/1, UI must NOT regress.
  resolveSlowPoll({
    max_concurrent_windows: 5,
    cells: [{ cell_id: "cell-01", holder: "AGENT", epoch: 1, url: "https://example.com" }],
  });
  await slowPollPromise;
  assert.equal(ctrl.state.cells[0].holder, "HUMAN");
  assert.equal(ctrl.state.cells[0].epoch, 2);

  // Closing panel unloads iframe back to about:blank.
  ctrl.setOpen(false);
  assert.equal(liveFrame.src, "about:blank");
});

test("createBrowserController assigns liveFrame.src on open and closeBrowserCell passes force=1", async () => {
  const { createBrowserController } = await import("../../web/src/features/browser/browser.js");
  const fakeClassList = () => {
    const set = new Set();
    return {
      add: (c) => set.add(c),
      remove: (c) => set.delete(c),
      toggle: (c, force) => (force === undefined ? (set.has(c) ? set.delete(c) : set.add(c)) : (force ? set.add(c) : set.delete(c))),
      contains: (c) => set.has(c),
    };
  };
  const liveFrame = { src: "about:blank" };
  let closedCellId = "";
  const fakeClient = {
    async listBrowserCells() {
      return {
        max_concurrent_windows: 5,
        cells: [{ cell_id: "cell-01", holder: "AGENT", epoch: 1, url: "https://example.com" }],
      };
    },
    async closeBrowserCell(cellId) {
      closedCellId = cellId;
      return { closed: true, cell_id: cellId };
    },
  };
  const ctrl = createBrowserController({
    client: fakeClient,
    elements: {
      liveFrame,
      browserView: { classList: fakeClassList() },
      chatStage: { classList: fakeClassList() },
      composerForm: { classList: fakeClassList() },
      toggleBrowserBtn: { classList: fakeClassList() },
      emptyStage: { classList: fakeClassList() },
      frameWrap: { classList: fakeClassList() },
      watchShield: { classList: fakeClassList() },
    },
  });

  ctrl.setOpen(true);
  await new Promise((r) => setTimeout(r, 0));
  assert.match(liveFrame.src, /\/api\/browser\/cells\/cell-01\/live/);
  assert.match(liveFrame.src, /interactive=false/);

  await ctrl.closeSelected();
  assert.equal(closedCellId, "cell-01");

  // Verify createConsoleClient.closeBrowserCell sends DELETE with ?force=1 for human console closes.
  const captured = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    captured.push({ url: String(url), method: init.method || "GET" });
    return {
      ok: true,
      status: 200,
      async json() {
        return { closed: true, cell_id: "cell-01" };
      },
      async text() {
        return JSON.stringify({ closed: true, cell_id: "cell-01" });
      },
    };
  };
  try {
    const realClient = createConsoleClient("http://127.0.0.1:8080");
    await realClient.closeBrowserCell("cell-01");
  } finally {
    globalThis.fetch = origFetch;
  }
  assert.equal(captured.length, 1);
  assert.equal(captured[0].method, "DELETE");
  assert.equal(captured[0].url, "http://127.0.0.1:8080/api/browser/cells/cell-01?force=1");
});
