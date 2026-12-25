/**
 * XMuse Concord 10-Slot Fail-Closed Egress Gateway UI Controller (pure ES module).
 *
 * Enforces I4 UX invariants:
 * - Default egress on 17890 (`MATCH,DIRECT`) is shown clearly and independently probeable.
 * - Exactly 10 Fail-Closed slots (`18001`..`18010`), slots 1..5 bound to Chrome `cell-01..05`
 *   and slots 6..10 reserved for apps/standby.
 * - Selecting `DIRECT` / `PASS` / reserved built-in names on any slot is strictly forbidden.
 * - Supports searching across dozens/hundreds of subscription nodes without losing current selection.
 * - Per-slot mutation locks and monotonic `mutationSeq` guard prevent concurrent races and stale polls.
 */

export const MAX_EGRESS_SLOTS = 10;
export const DEFAULT_EGRESS_PORT = 17890;
export const SLOT_PORT_BASE = 18000;

export const FORBIDDEN_EGRESS_NODES = Object.freeze([
  "DIRECT",
  "PASS",
  "COMPATIBLE",
  "GLOBAL",
  "TAILSCALE",
]);

const FORBIDDEN_SET = new Set(FORBIDDEN_EGRESS_NODES);

export function isForbiddenSlotNode(name) {
  const cleaned = String(name || "").trim().toUpperCase();
  return FORBIDDEN_SET.has(cleaned);
}

export function filterEgressNodes(nodes, query = "") {
  const list = Array.isArray(nodes) ? nodes : [];
  const q = String(query || "").trim().toLowerCase();
  const seen = new Set();
  const result = [];
  for (const item of list) {
    const name = String(item || "").trim();
    if (!name || name.toUpperCase() === "REJECT" || isForbiddenSlotNode(name)) {
      continue;
    }
    if (seen.has(name)) continue;
    seen.add(name);
    if (!q || name.toLowerCase().includes(q)) {
      result.push(name);
    }
  }
  return result;
}

export function formatSlotRole(slot) {
  const idx = Number(slot);
  if (idx >= 1 && idx <= 5) {
    return `Chrome cell-0${idx}`;
  }
  return "应用 / 备用槽位";
}

export function formatProbeBadge(probe, selected = "REJECT") {
  if (String(selected || "").toUpperCase() === "REJECT") {
    return { text: "已阻断 (REJECT)", tone: "blocked" };
  }
  if (!probe) {
    return { text: "待探测 IP", tone: "idle" };
  }
  if (probe.blocked || !probe.ip) {
    return { text: probe.error ? "探测失败 (已阻断)" : "已阻断 (REJECT)", tone: "blocked" };
  }
  const rtt = probe.rtt_ms != null ? ` · ${probe.rtt_ms}ms` : "";
  return { text: `${probe.ip}${rtt}`, tone: "ok" };
}

export function countActiveEgressSlots(slots) {
  if (!Array.isArray(slots)) return 0;
  return slots.filter((s) => s && s.selected && String(s.selected).toUpperCase() !== "REJECT").length;
}

function buildDefaultSlots() {
  return Array.from({ length: MAX_EGRESS_SLOTS }, (_, i) => {
    const slot = i + 1;
    return {
      slot,
      group: `egress-slot-${String(slot).padStart(2, "0")}`,
      listener: `win-slot-${String(slot).padStart(2, "0")}`,
      port: SLOT_PORT_BASE + slot,
      selected: "REJECT",
      available: ["REJECT"],
      fail_closed: true,
      blocked: true,
      bound_cell: slot <= 5 ? `cell-0${slot}` : null,
    };
  });
}

export function createEgressController({ client, elements, onToast, onBeforeOpen }) {
  const state = {
    open: false,
    online: false,
    slots: buildDefaultSlots(),
    nodes: [],
    searchQuery: "",
    defaultEgress: { name: "default-egress", port: DEFAULT_EGRESS_PORT, mode: "DIRECT" },
    subscription: { node_count: 0, rejected_count: 0, rejected_reasons: [], updated_at: null, digest: null },
    probes: {},
    busySlots: new Set(),
    probingSlots: new Set(),
    submittingSub: false,
    error: "",
    subFeedback: { text: "", tone: "" },
    mutationSeq: 0,
    pollInFlight: false,
    pollTimer: null,
  };

  function showError(msg) {
    state.error = msg || "";
    if (!elements.errorBanner) return;
    if (!state.error) {
      elements.errorBanner.textContent = "";
      elements.errorBanner.classList.add("hidden");
    } else {
      elements.errorBanner.textContent = state.error;
      elements.errorBanner.classList.remove("hidden");
    }
  }

  function setSubFeedback(text, tone = "") {
    state.subFeedback = { text: text || "", tone };
    if (!elements.subFeedback) return;
    if (!text) {
      elements.subFeedback.textContent = "";
      elements.subFeedback.className = "egress-sub-feedback hidden";
    } else {
      elements.subFeedback.textContent = text;
      elements.subFeedback.className = `egress-sub-feedback is-${tone || "info"}`;
    }
  }

  function updateHeaderBadge() {
    const active = countActiveEgressSlots(state.slots);
    const label = `${active}/${MAX_EGRESS_SLOTS}`;
    if (elements.headerBadge) {
      elements.headerBadge.textContent = label;
    }
    if (elements.capacityChip) {
      elements.capacityChip.textContent = `已分配出口 ${label}`;
    }
    if (elements.nodeCountChip) {
      const filtered = filterEgressNodes(state.nodes, state.searchQuery).length;
      elements.nodeCountChip.textContent = state.searchQuery
        ? `匹配 ${filtered} / ${state.nodes.length} 节点`
        : `订阅节点 ${state.nodes.length}`;
    }
  }

  function renderDefaultEgress() {
    const probe = state.probes[0];
    if (elements.defaultProbeBadge) {
      if (!probe) {
        elements.defaultProbeBadge.textContent = "直连出口 · 待探测";
        elements.defaultProbeBadge.className = "egress-ip-pill tone-idle tabular";
      } else if (probe.ip) {
        const rtt = probe.rtt_ms != null ? ` · ${probe.rtt_ms}ms` : "";
        elements.defaultProbeBadge.textContent = `直连 IP ${probe.ip}${rtt}`;
        elements.defaultProbeBadge.className = "egress-ip-pill tone-ok tabular";
      } else {
        elements.defaultProbeBadge.textContent = "直连探测失败";
        elements.defaultProbeBadge.className = "egress-ip-pill tone-blocked tabular";
      }
    }
    if (elements.defaultProbeBtn) {
      elements.defaultProbeBtn.disabled = state.probingSlots.has(0);
    }
  }

  function renderSlots() {
    if (!elements.slotsGrid) return;
    elements.slotsGrid.innerHTML = "";
    const filteredNodes = filterEgressNodes(state.nodes, state.searchQuery);

    for (const slotItem of state.slots) {
      const slotNum = Number(slotItem.slot);
      const selected = String(slotItem.selected || "REJECT");
      const isBusy = state.busySlots.has(slotNum);
      const isProbing = state.probingSlots.has(slotNum);
      const probeBadge = formatProbeBadge(state.probes[slotNum], selected);
      const isBlocked = selected.toUpperCase() === "REJECT";

      const card = document.createElement("article");
      card.className = `egress-slot-card${isBlocked ? " is-blocked" : " is-active"}`;
      card.dataset.slot = String(slotNum);

      const head = document.createElement("div");
      head.className = "egress-slot-head";

      const lamp = document.createElement("span");
      lamp.className = `lease-lamp ${isBlocked ? "lamp-idle" : "lamp-agent"}`;
      lamp.setAttribute("aria-hidden", "true");

      const title = document.createElement("span");
      title.className = "egress-slot-id mono";
      title.textContent = `slot-${String(slotNum).padStart(2, "0")}`;

      const portTag = document.createElement("span");
      portTag.className = "egress-port-tag mono tabular";
      portTag.textContent = `:${slotItem.port || SLOT_PORT_BASE + slotNum}`;

      const roleTag = document.createElement("span");
      roleTag.className = `egress-role-pill${slotNum <= 5 ? " is-chrome" : ""}`;
      roleTag.textContent = formatSlotRole(slotNum);

      head.append(lamp, title, portTag, roleTag);

      const controls = document.createElement("div");
      controls.className = "egress-slot-controls";

      const select = document.createElement("select");
      select.className = "vault-input egress-node-select";
      select.disabled = isBusy;
      select.setAttribute("aria-label", `槽位 ${slotNum} 出口节点`);

      const rejectOpt = document.createElement("option");
      rejectOpt.value = "REJECT";
      rejectOpt.textContent = "REJECT（Fail-Closed 阻断）";
      select.appendChild(rejectOpt);

      // Preserve currently selected node even if search filter does not match it.
      const optionsToShow = [...filteredNodes];
      if (!isBlocked && !optionsToShow.includes(selected)) {
        optionsToShow.unshift(selected);
      }
      for (const nodeName of optionsToShow) {
        const opt = document.createElement("option");
        opt.value = nodeName;
        opt.textContent = nodeName;
        select.appendChild(opt);
      }
      select.value = selected;
      select.addEventListener("change", () => {
        void selectSlot(slotNum, select.value);
      });

      const probeBtn = document.createElement("button");
      probeBtn.type = "button";
      probeBtn.className = "pill-btn pill-subtle vault-mini-btn";
      probeBtn.disabled = isBusy || isProbing;
      probeBtn.textContent = isProbing ? "探测中..." : "探测 IP";
      probeBtn.addEventListener("click", () => {
        void probeSlot(slotNum);
      });

      controls.append(select, probeBtn);

      const foot = document.createElement("div");
      foot.className = "egress-slot-foot";

      const ipPill = document.createElement("span");
      ipPill.className = `egress-ip-pill tone-${probeBadge.tone} tabular`;
      ipPill.textContent = probeBadge.text;

      const modeHint = document.createElement("span");
      modeHint.className = "egress-failclosed-hint";
      modeHint.textContent = isBusy ? "切换并清理旧连接..." : "零 DIRECT · Fail-Closed";

      foot.append(ipPill, modeHint);
      card.append(head, controls, foot);
      elements.slotsGrid.appendChild(card);
    }
  }

  function render() {
    updateHeaderBadge();
    renderDefaultEgress();
    renderSlots();
    if (elements.subApplyBtn) {
      elements.subApplyBtn.disabled = state.submittingSub;
      elements.subApplyBtn.textContent = state.submittingSub ? "校验并应用中..." : "校验并应用订阅";
    }
  }

  async function refresh() {
    if (state.pollInFlight || state.busySlots.size > 0 || state.submittingSub) return;
    state.pollInFlight = true;
    const seqAtStart = state.mutationSeq;
    try {
      const data = await client.getEgressStatus();
      if (seqAtStart !== state.mutationSeq || state.busySlots.size > 0) {
        return;
      }
      state.online = Boolean(data.concord_online ?? true);
      state.nodes = Array.isArray(data.nodes)
        ? data.nodes.filter((n) => !isForbiddenSlotNode(n) && String(n).toUpperCase() !== "REJECT")
        : [];
      state.defaultEgress = data.default_egress || state.defaultEgress;
      state.subscription = data.subscription || state.subscription;
      if (Array.isArray(data.slots) && data.slots.length === MAX_EGRESS_SLOTS) {
        state.slots = data.slots;
      }
      showError("");
      render();
    } catch (err) {
      if (state.open) {
        showError(`无法连接 Concord 出口网关：${err.message}`);
      }
    } finally {
      state.pollInFlight = false;
    }
  }

  async function selectSlot(slot, node) {
    const slotNum = Number(slot);
    const nodeName = String(node || "").trim();
    if (!Number.isInteger(slotNum) || slotNum < 1 || slotNum > MAX_EGRESS_SLOTS) {
      showError(`无效槽位编号：${slot}`);
      return null;
    }
    if (isForbiddenSlotNode(nodeName)) {
      showError(`槽位 #${slotNum} 严格 Fail-Closed，禁止选择 ${nodeName}`);
      render();
      return null;
    }
    if (state.busySlots.has(slotNum)) {
      return null;
    }
    state.busySlots.add(slotNum);
    state.mutationSeq += 1;
    showError("");
    render();
    try {
      const res = await client.selectEgressSlot(slotNum, nodeName, { probe: true });
      state.mutationSeq += 1;
      const chosen = String(res?.selected || nodeName);
      state.slots = state.slots.map((s) =>
        Number(s.slot) === slotNum
          ? { ...s, selected: chosen, blocked: chosen.toUpperCase() === "REJECT" }
          : s,
      );
      if (res?.probe) {
        state.probes[slotNum] = res.probe;
      } else if (chosen.toUpperCase() === "REJECT") {
        state.probes[slotNum] = { slot: slotNum, selected: "REJECT", blocked: true, ip: null, rtt_ms: null };
      }
      const ipNote = res?.probe?.ip ? ` · 出口 IP ${res.probe.ip}` : (chosen === "REJECT" ? " · 已阻断" : "");
      onToast?.(`槽位 #${slotNum} 已切换至 ${chosen}${ipNote}`);
      return res;
    } catch (err) {
      showError(`槽位 #${slotNum} 切换失败：${err.message}`);
      return null;
    } finally {
      state.busySlots.delete(slotNum);
      render();
    }
  }

  async function probeSlot(slot = 0) {
    const slotNum = Number(slot);
    if (!Number.isInteger(slotNum) || slotNum < 0 || slotNum > MAX_EGRESS_SLOTS) {
      return null;
    }
    if (state.probingSlots.has(slotNum)) {
      return null;
    }
    state.probingSlots.add(slotNum);
    render();
    try {
      const res = await client.probeEgressSlot(slotNum);
      state.probes[slotNum] = res;
      if (slotNum === 0) {
        onToast?.(res?.ip ? `默认直连 IP：${res.ip}` : "默认直连探测失败");
      } else if (res?.blocked) {
        onToast?.(`槽位 #${slotNum} 当前处于 REJECT 阻断状态`);
      } else if (res?.ip) {
        onToast?.(`槽位 #${slotNum} 出口 IP：${res.ip}`);
      }
      return res;
    } catch (err) {
      showError(`槽位 #${slotNum} IP 探测失败：${err.message}`);
      return null;
    } finally {
      state.probingSlots.delete(slotNum);
      render();
    }
  }

  async function applySubscription(rawYaml) {
    const yaml = String(rawYaml ?? (elements.subInput ? elements.subInput.value : "")).trim();
    if (!yaml) {
      setSubFeedback("请先粘贴 Clash / Concord YAML 订阅内容。", "err");
      return null;
    }
    if (state.submittingSub) {
      return null;
    }
    state.submittingSub = true;
    state.mutationSeq += 1;
    showError("");
    setSubFeedback("正在执行 concord -t 静态预检与 Fail-Closed 校验...", "info");
    render();
    try {
      const res = await client.applyEgressSubscription(yaml);
      state.mutationSeq += 1;
      const count = Number(res?.node_count ?? 0);
      const rejected = Number(res?.rejected_count ?? 0);
      const dropped = Array.isArray(res?.dropped_to_reject_slots) ? res.dropped_to_reject_slots : [];
      let msg = `订阅已生效：共 ${count} 个可用节点`;
      if (rejected > 0) {
        msg += `（已拦截 ${rejected} 个不安全/保留项）`;
      }
      if (dropped.length > 0) {
        msg += `；槽位 ${dropped.map((n) => `#${n}`).join(", ")} 原节点已删除并自动回落 REJECT`;
      }
      setSubFeedback(msg, "ok");
      onToast?.(`订阅已更新（${count} 个可用节点）`);
      state.submittingSub = false;
      await refresh();
      return res;
    } catch (err) {
      setSubFeedback(`订阅校验失败，已保留原配置：${err.message}`, "err");
      return null;
    } finally {
      state.submittingSub = false;
      render();
    }
  }

  function setSearchQuery(query) {
    state.searchQuery = String(query || "");
    render();
  }

  function setOpen(nextOpen) {
    state.open = Boolean(nextOpen);
    if (state.open) {
      onBeforeOpen?.();
    }
    elements.egressView?.classList.toggle("hidden", !state.open);
    elements.chatStage?.classList.toggle("hidden", state.open);
    elements.composerForm?.classList.toggle("hidden", state.open);
    elements.toggleEgressBtn?.classList.toggle("is-active", state.open);
    if (state.open) {
      render();
      void refresh();
    }
  }

  function bindEvents() {
    elements.toggleEgressBtn?.addEventListener("click", () => setOpen(!state.open));
    elements.closeEgressBtn?.addEventListener("click", () => setOpen(false));
    elements.refreshBtn?.addEventListener("click", () => void refresh());
    elements.defaultProbeBtn?.addEventListener("click", () => void probeSlot(0));
    elements.searchInput?.addEventListener("input", () => setSearchQuery(elements.searchInput.value));
    elements.subForm?.addEventListener("submit", (e) => {
      e.preventDefault();
      void applySubscription();
    });
  }

  function startPolling(intervalMs = 5000) {
    stopPolling();
    void refresh();
    state.pollTimer = setInterval(() => {
      if (state.open) {
        void refresh();
      }
    }, intervalMs);
  }

  function stopPolling() {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  return {
    state,
    bindEvents,
    setOpen,
    setSearchQuery,
    refresh,
    selectSlot,
    probeSlot,
    applySubscription,
    startPolling,
    stopPolling,
  };
}
