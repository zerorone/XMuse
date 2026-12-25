import assert from "node:assert/strict";
import test from "node:test";

import { createConsoleClient } from "../../web/api.js";
import { formatCellEgressTag } from "../../web/src/features/browser/browser.js";
import {
  DEFAULT_EGRESS_PORT,
  MAX_EGRESS_SLOTS,
  countActiveEgressSlots,
  createEgressController,
  filterEgressNodes,
  formatProbeBadge,
  formatSlotRole,
  isForbiddenSlotNode,
} from "../../web/src/features/egress/egress.js";

function fakeClassList() {
  const set = new Set();
  return {
    add: (c) => set.add(c),
    remove: (c) => set.delete(c),
    toggle: (c, force) =>
      force === undefined
        ? set.has(c)
          ? set.delete(c)
          : set.add(c)
        : force
          ? set.add(c)
          : set.delete(c),
    contains: (c) => set.has(c),
  };
}

function makeFakeStatus(overrides = {}) {
  const nodes = overrides.nodes || ["HK-01", "JP-02", "US-03"];
  const slots = Array.from({ length: 10 }, (_, idx) => {
    const slot = idx + 1;
    const selected = overrides.selectedMap?.[slot] || "REJECT";
    return {
      slot,
      group: `egress-slot-${String(slot).padStart(2, "0")}`,
      listener: `win-slot-${String(slot).padStart(2, "0")}`,
      port: 18000 + slot,
      selected,
      available: ["REJECT", ...nodes],
      fail_closed: true,
      blocked: selected === "REJECT",
      bound_cell: slot <= 5 ? `cell-0${slot}` : null,
    };
  });
  return {
    concord_online: true,
    max_egress_slots: 10,
    default_egress: { name: "default-egress", port: 17890, mode: "DIRECT" },
    nodes,
    subscription: { node_count: nodes.length, rejected_count: 0, rejected_reasons: [] },
    slots,
  };
}

test("egress constants, node filtering, forbidden-node guard, and Browser cell tag", () => {
  assert.equal(MAX_EGRESS_SLOTS, 10);
  assert.equal(DEFAULT_EGRESS_PORT, 17890);

  assert.equal(isForbiddenSlotNode("DIRECT"), true);
  assert.equal(isForbiddenSlotNode("direct"), true);
  assert.equal(isForbiddenSlotNode("PASS"), true);
  assert.equal(isForbiddenSlotNode("REJECT"), false);
  assert.equal(isForbiddenSlotNode("HK-01"), false);

  const manyNodes = [
    "DIRECT",
    "PASS",
    "REJECT",
    "HK-01-Premium",
    "HK-02-Fast",
    "JP-01-Tokyo",
    "US-01-LA",
    "HK-01-Premium",
  ];
  assert.deepEqual(filterEgressNodes(manyNodes, ""), [
    "HK-01-Premium",
    "HK-02-Fast",
    "JP-01-Tokyo",
    "US-01-LA",
  ]);
  assert.deepEqual(filterEgressNodes(manyNodes, "hk"), ["HK-01-Premium", "HK-02-Fast"]);

  assert.equal(formatSlotRole(1), "Chrome cell-01");
  assert.equal(formatSlotRole(5), "Chrome cell-05");
  assert.equal(formatSlotRole(6), "应用 / 备用槽位");

  assert.equal(formatProbeBadge(null, "REJECT").tone, "blocked");
  assert.equal(formatProbeBadge({ ip: "198.51.100.41", rtt_ms: 42 }, "HK-01").text, "198.51.100.41 · 42ms");
  assert.equal(formatCellEgressTag({ cell_id: "cell-02", egress_slot: 2, egress_port: 18002 }), "出口 #2 (:18002)");
});

test("createEgressController blocks DIRECT, guards per-slot concurrency, and blocks stale polls", async () => {
  let selectCalls = 0;
  let resolveSlowPoll;
  let pollCalls = 0;
  const selectDeferred = {};
  const errorBanner = { textContent: "", classList: fakeClassList() };

  const fakeClient = {
    async getEgressStatus() {
      pollCalls += 1;
      if (pollCalls === 1) {
        return makeFakeStatus();
      }
      return new Promise((resolve) => {
        resolveSlowPoll = resolve;
      });
    },
    async selectEgressSlot(slot, node) {
      selectCalls += 1;
      return new Promise((resolve) => {
        selectDeferred[selectCalls] = () =>
          resolve({
            slot,
            selected: node,
            blocked: node === "REJECT",
            probe: { slot, selected: node, blocked: false, ip: "198.51.100.41", rtt_ms: 35 },
          });
      });
    },
  };

  const ctrl = createEgressController({
    client: fakeClient,
    elements: {
      errorBanner,
      egressView: { classList: fakeClassList() },
      chatStage: { classList: fakeClassList() },
      composerForm: { classList: fakeClassList() },
      toggleEgressBtn: { classList: fakeClassList() },
      headerBadge: { textContent: "" },
    },
  });

  await ctrl.refresh();
  assert.equal(ctrl.state.slots.length, 10);
  assert.equal(countActiveEgressSlots(ctrl.state.slots), 0);

  // 1. Selecting DIRECT is blocked locally without hitting the backend.
  const denied = await ctrl.selectSlot(1, "DIRECT");
  assert.equal(denied, null);
  assert.equal(selectCalls, 0);
  assert.match(errorBanner.textContent, /Fail-Closed/);

  // 2. Concurrent switch on same slot is deduplicated; stale background poll cannot regress selection.
  const slowPoll = ctrl.refresh();
  const firstSwitch = ctrl.selectSlot(1, "HK-01");
  const concurrentDup = await ctrl.selectSlot(1, "JP-02");
  assert.equal(concurrentDup, null);
  assert.equal(selectCalls, 1);

  selectDeferred[1]();
  await firstSwitch;
  assert.equal(ctrl.state.slots[0].selected, "HK-01");
  assert.equal(ctrl.state.probes[1].ip, "198.51.100.41");
  assert.equal(countActiveEgressSlots(ctrl.state.slots), 1);

  // Stale poll resolves with slot 1 still REJECT -> must NOT overwrite HK-01.
  resolveSlowPoll(makeFakeStatus());
  await slowPoll;
  assert.equal(ctrl.state.slots[0].selected, "HK-01");
});

test("createEgressController handles subscription validation feedback and panel mutual exclusivity", async () => {
  const subFeedback = { textContent: "", className: "egress-sub-feedback hidden" };
  let closedSiblingCount = 0;
  let shouldFailSub = true;

  const fakeClient = {
    async getEgressStatus() {
      return makeFakeStatus({ nodes: ["JP-02", "SG-04"] });
    },
    async applyEgressSubscription(yaml) {
      if (shouldFailSub) {
        throw new Error("concord -t failed: invalid syntax");
      }
      return {
        applied: true,
        node_count: 2,
        rejected_count: 1,
        dropped_to_reject_slots: [1],
        yaml_len: yaml.length,
      };
    },
  };

  const egressView = { classList: fakeClassList() };
  const chatStage = { classList: fakeClassList() };
  const composerForm = { classList: fakeClassList() };
  const toggleEgressBtn = { classList: fakeClassList() };

  const ctrl = createEgressController({
    client: fakeClient,
    onBeforeOpen: () => {
      closedSiblingCount += 1;
    },
    elements: {
      egressView,
      chatStage,
      composerForm,
      toggleEgressBtn,
      subFeedback,
    },
  });

  // Panel opening triggers onBeforeOpen (mutually exclusive with Vault & Browser).
  ctrl.setOpen(true);
  assert.equal(closedSiblingCount, 1);
  assert.equal(egressView.classList.contains("hidden"), false);
  assert.equal(chatStage.classList.contains("hidden"), true);
  assert.equal(composerForm.classList.contains("hidden"), true);

  // Empty subscription is rejected locally.
  assert.equal(await ctrl.applySubscription("   "), null);
  assert.match(subFeedback.className, /is-err/);

  // Backend validation error surfaces preserved-config notice.
  assert.equal(await ctrl.applySubscription("proxies: [bad"), null);
  assert.match(subFeedback.textContent, /已保留原配置/);
  assert.match(subFeedback.className, /is-err/);

  // Valid subscription updates feedback with node count, filtered count, and dropped-to-REJECT slot.
  shouldFailSub = false;
  const ok = await ctrl.applySubscription("proxies:\n  - name: JP-02\n");
  assert.equal(ok.applied, true);
  assert.match(subFeedback.textContent, /共 2 个可用节点/);
  assert.match(subFeedback.textContent, /已拦截 1 个/);
  assert.match(subFeedback.textContent, /自动回落 REJECT/);
  assert.match(subFeedback.className, /is-ok/);

  ctrl.setOpen(false);
  assert.equal(egressView.classList.contains("hidden"), true);
  assert.equal(chatStage.classList.contains("hidden"), false);
});

test("createConsoleClient exposes all Concord egress API methods and sends expected paths", async () => {
  const captured = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    captured.push({ url: String(url), method: init.method || "GET", body: init.body });
    return {
      ok: true,
      status: 200,
      async json() {
        return { ok: true };
      },
      async text() {
        return JSON.stringify({ ok: true });
      },
    };
  };
  try {
    const client = createConsoleClient("http://127.0.0.1:8080");
    await client.getEgressHealth();
    await client.getEgressStatus();
    await client.selectEgressSlot(3, "JP-02", { probe: true });
    await client.probeEgressSlot(0);
    await client.applyEgressSubscription("proxies: []\n");
  } finally {
    globalThis.fetch = origFetch;
  }

  assert.deepEqual(
    captured.map((c) => [c.method, c.url]),
    [
      ["GET", "http://127.0.0.1:8080/api/egress/health"],
      ["GET", "http://127.0.0.1:8080/api/egress/status"],
      ["POST", "http://127.0.0.1:8080/api/egress/slots/3/select"],
      ["POST", "http://127.0.0.1:8080/api/egress/slots/0/probe"],
      ["POST", "http://127.0.0.1:8080/api/egress/subscription"],
    ],
  );
  assert.deepEqual(JSON.parse(captured[2].body), { node: "JP-02", probe: true });
});
