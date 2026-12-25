/**
 * XMuse 5-Cell Steel Chrome Pool & Human-Agent Co-Control Live View Controller (pure ES module).
 *
 * Enforces I3 UX invariants:
 * - Hard 5-window switcher strip (cell-01..cell-05) with live active count (N / 5).
 * - Watch-Only (`interactive=false`) by default; pointer shield prevents accidental clicks while
 *   Agent holds the lease.
 * - One-click Takeover (`POST /takeover`) increments `epoch`, blocks Agent CDP/screenshots, and
 *   switches live iframe to `interactive=true`.
 * - One-click Handback (`POST /handback`) increments `epoch` and returns to Watch-Only.
 * - Surfaces `vault_filled_unsubmitted` screenshot-lock indicator and 429 capacity errors clearly.
 */

export const MAX_CONCURRENT_WINDOWS = 5;
export const CELL_SLOTS = Object.freeze([
  "cell-01",
  "cell-02",
  "cell-03",
  "cell-04",
  "cell-05",
]);

export function formatLeaseStatus(cell) {
  if (!cell) {
    return { label: "空闲槽位", tone: "idle", interactive: false };
  }
  if (cell.holder === "HUMAN") {
    return {
      label: `人工接管中 · epoch #${cell.epoch}`,
      tone: "human",
      interactive: true,
    };
  }
  if (cell.vault_filled_unsubmitted) {
    return {
      label: `盲填待提交 · 禁截图 · epoch #${cell.epoch}`,
      tone: "locked",
      interactive: false,
    };
  }
  return {
    label: `Agent 运行中 · 围观只读 · epoch #${cell.epoch}`,
    tone: "agent",
    interactive: false,
  };
}

export function buildLiveViewSrc(cell) {
  if (!cell || !cell.cell_id) return "about:blank";
  const interactive = cell.holder === "HUMAN" ? "true" : "false";
  const epoch = Number(cell.epoch || 1);
  return `/api/browser/cells/${encodeURIComponent(cell.cell_id)}/live?interactive=${interactive}&epoch=${epoch}`;
}

export function formatCapacitySummary(activeCount, maxWindows = MAX_CONCURRENT_WINDOWS) {
  const count = Math.max(0, Number(activeCount) || 0);
  const max = Math.max(1, Number(maxWindows) || MAX_CONCURRENT_WINDOWS);
  return `${count}/${max}`;
}

export function formatCellEgressTag(cell) {
  if (!cell || cell.egress_slot == null) return "";
  const slot = Number(cell.egress_slot);
  if (!Number.isInteger(slot) || slot < 1) return "";
  const port = Number(cell.egress_port || 18000 + slot);
  return `出口 #${slot} (:${port})`;
}

export function createBrowserController({ client, elements, onToast, onBeforeOpen }) {
  const state = {
    open: false,
    cells: [],
    maxWindows: MAX_CONCURRENT_WINDOWS,
    selectedCellId: "",
    busy: false,
    error: "",
    pollTimer: null,
    pollInFlight: false,
    mutationSeq: 0,
    lastFrameSrc: "",
  };

  function getSelectedCell() {
    return state.cells.find((c) => c.cell_id === state.selectedCellId) || null;
  }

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

  function updateHeaderBadge() {
    if (elements.headerBadge) {
      elements.headerBadge.textContent = formatCapacitySummary(state.cells.length, state.maxWindows);
    }
    if (elements.capacityChip) {
      elements.capacityChip.textContent = `活跃窗口 ${formatCapacitySummary(state.cells.length, state.maxWindows)}`;
    }
    if (elements.openCellBtn) {
      elements.openCellBtn.disabled = state.busy;
    }
  }

  function renderSwitcherStrip() {
    if (!elements.cellStrip) return;
    elements.cellStrip.innerHTML = "";
    const byId = new Map(state.cells.map((c) => [c.cell_id, c]));

    for (const slotId of CELL_SLOTS) {
      const cell = byId.get(slotId) || null;
      const status = formatLeaseStatus(cell);
      const card = document.createElement("button");
      card.type = "button";
      card.className = `cell-thumb-card tone-${status.tone}${slotId === state.selectedCellId ? " is-selected" : ""}`;
      card.dataset.cellId = slotId;

      const topRow = document.createElement("div");
      topRow.className = "cell-thumb-head";

      const dot = document.createElement("span");
      dot.className = `lease-lamp lamp-${status.tone}`;
      dot.setAttribute("aria-hidden", "true");

      const idLabel = document.createElement("span");
      idLabel.className = "cell-thumb-id mono";
      idLabel.textContent = slotId;

      const epochTag = document.createElement("span");
      epochTag.className = "cell-thumb-epoch tabular";
      epochTag.textContent = cell ? `E${cell.epoch}` : "空闲";

      topRow.append(dot, idLabel, epochTag);

      const urlLine = document.createElement("div");
      urlLine.className = "cell-thumb-url";
      urlLine.textContent = cell ? (cell.title || cell.url || "about:blank") : "点击「新建窗口」分配";

      const stateLine = document.createElement("div");
      stateLine.className = "cell-thumb-state";
      const baseState = cell
        ? (cell.holder === "HUMAN" ? "人工接管" : (cell.vault_filled_unsubmitted ? "盲填禁截" : "围观只读"))
        : "待机";
      const egressTag = formatCellEgressTag(cell);
      stateLine.textContent = egressTag ? `${baseState} · ${egressTag}` : baseState;

      card.append(topRow, urlLine, stateLine);
      card.addEventListener("click", () => {
        if (cell) {
          state.selectedCellId = cell.cell_id;
          render();
        } else {
          void openCell(slotId);
        }
      });
      elements.cellStrip.appendChild(card);
    }
  }

  function renderStage() {
    const cell = getSelectedCell();
    const status = formatLeaseStatus(cell);

    if (elements.leaseLamp) {
      elements.leaseLamp.className = `lease-lamp lamp-${status.tone}`;
    }
    if (elements.leaseText) {
      elements.leaseText.textContent = status.label;
    }
    if (elements.activeUrl) {
      elements.activeUrl.textContent = cell ? (cell.url || "about:blank") : "未选择活跃窗口";
    }
    if (elements.egressPill) {
      const egressTag = formatCellEgressTag(cell);
      if (egressTag) {
        elements.egressPill.textContent = egressTag;
        elements.egressPill.classList.remove("hidden");
      } else {
        elements.egressPill.textContent = "";
        elements.egressPill.classList.add("hidden");
      }
    }

    if (!cell) {
      elements.emptyStage?.classList.remove("hidden");
      elements.frameWrap?.classList.add("hidden");
      elements.takeoverBtn?.classList.add("hidden");
      elements.handbackBtn?.classList.add("hidden");
      elements.closeCellBtn?.classList.add("hidden");
      if (elements.liveFrame && state.lastFrameSrc !== "about:blank") {
        elements.liveFrame.src = "about:blank";
        state.lastFrameSrc = "about:blank";
      }
      return;
    }

    elements.emptyStage?.classList.add("hidden");
    elements.frameWrap?.classList.remove("hidden");
    elements.closeCellBtn?.classList.remove("hidden");

    const isHuman = cell.holder === "HUMAN";
    elements.takeoverBtn?.classList.toggle("hidden", isHuman);
    elements.handbackBtn?.classList.toggle("hidden", !isHuman);
    if (elements.takeoverBtn) elements.takeoverBtn.disabled = state.busy;
    if (elements.handbackBtn) elements.handbackBtn.disabled = state.busy;
    if (elements.closeCellBtn) elements.closeCellBtn.disabled = state.busy;

    if (elements.watchShield) {
      elements.watchShield.classList.toggle("hidden", isHuman);
    }

    if (!state.open) {
      if (elements.liveFrame && state.lastFrameSrc !== "about:blank") {
        elements.liveFrame.src = "about:blank";
        state.lastFrameSrc = "about:blank";
      }
      return;
    }

    const nextSrc = buildLiveViewSrc(cell);
    if (elements.liveFrame && state.lastFrameSrc !== nextSrc) {
      elements.liveFrame.src = nextSrc;
      state.lastFrameSrc = nextSrc;
    }
  }

  function render() {
    updateHeaderBadge();
    renderSwitcherStrip();
    renderStage();
  }

  async function refresh() {
    if (state.pollInFlight || state.busy) return;
    state.pollInFlight = true;
    const seqAtStart = state.mutationSeq;
    try {
      const data = await client.listBrowserCells();
      if (state.busy || seqAtStart !== state.mutationSeq) {
        return;
      }
      state.cells = Array.isArray(data.cells) ? data.cells : [];
      state.maxWindows = Number(data.max_concurrent_windows || MAX_CONCURRENT_WINDOWS);
      if (state.selectedCellId && !state.cells.some((c) => c.cell_id === state.selectedCellId)) {
        state.selectedCellId = state.cells[0]?.cell_id || "";
      } else if (!state.selectedCellId && state.cells.length > 0) {
        state.selectedCellId = state.cells[0].cell_id;
      }
      // Keep human lease alive while viewer is open on a human-controlled cell.
      const selected = getSelectedCell();
      if (state.open && selected && selected.holder === "HUMAN" && client.heartbeatBrowserCell) {
        void client.heartbeatBrowserCell(selected.cell_id).catch(() => {});
      }
      render();
    } catch (err) {
      if (state.open) {
        showError(`无法连接 5-Cell 仲裁器：${err.message}`);
      }
    } finally {
      state.pollInFlight = false;
    }
  }

  async function openCell(preferredCellId = "") {
    if (state.busy) return;
    state.busy = true;
    state.mutationSeq += 1;
    showError("");
    render();
    try {
      const payload = preferredCellId ? { cell_id: preferredCellId } : {};
      const urlVal = elements.urlInput ? elements.urlInput.value.trim() : "";
      if (urlVal) payload.url = urlVal;
      const created = await client.openBrowserCell(payload);
      state.selectedCellId = created.cell_id;
      if (elements.urlInput) elements.urlInput.value = "";
      onToast?.(`已打开 ${created.cell_id}（围观只读）`);
      await refresh();
    } catch (err) {
      showError(err.message || "打开浏览器窗口失败");
    } finally {
      state.busy = false;
      render();
    }
  }

  async function takeoverSelected() {
    const cell = getSelectedCell();
    if (!cell || state.busy) return;
    state.busy = true;
    state.mutationSeq += 1;
    showError("");
    render();
    try {
      const updated = await client.takeoverBrowserCell(cell.cell_id, "web-owner");
      state.mutationSeq += 1;
      state.cells = state.cells.map((c) => (c.cell_id === updated.cell_id ? updated : c));
      onToast?.(`已接管 ${updated.cell_id}（epoch #${updated.epoch}，Agent 已硬停手）`);
      render();
    } catch (err) {
      showError(`接管失败：${err.message}`);
    } finally {
      state.busy = false;
      render();
    }
  }

  async function handbackSelected() {
    const cell = getSelectedCell();
    if (!cell || state.busy) return;
    state.busy = true;
    state.mutationSeq += 1;
    showError("");
    render();
    try {
      const updated = await client.handbackBrowserCell(cell.cell_id);
      state.mutationSeq += 1;
      state.cells = state.cells.map((c) => (c.cell_id === updated.cell_id ? updated : c));
      onToast?.(`已交还 ${updated.cell_id} 给 Agent（epoch #${updated.epoch}，切回围观只读）`);
      render();
    } catch (err) {
      showError(`交还失败：${err.message}`);
    } finally {
      state.busy = false;
      render();
    }
  }

  async function closeSelected() {
    const cell = getSelectedCell();
    if (!cell || state.busy) return;
    state.busy = true;
    state.mutationSeq += 1;
    showError("");
    render();
    try {
      await client.closeBrowserCell(cell.cell_id);
      onToast?.(`已关闭 ${cell.cell_id}`);
      state.selectedCellId = "";
      await refresh();
    } catch (err) {
      showError(`关闭失败：${err.message}`);
    } finally {
      state.busy = false;
      render();
    }
  }

  function setOpen(nextOpen) {
    const wasOpen = state.open;
    state.open = Boolean(nextOpen);
    if (state.open) {
      onBeforeOpen?.();
    } else if (wasOpen) {
      const selected = getSelectedCell();
      if (selected && selected.holder === "HUMAN" && client.disconnectBrowserCell) {
        void client.disconnectBrowserCell(selected.cell_id).catch(() => {});
      }
      if (elements.liveFrame && state.lastFrameSrc !== "about:blank") {
        elements.liveFrame.src = "about:blank";
        state.lastFrameSrc = "about:blank";
      }
    }
    elements.browserView?.classList.toggle("hidden", !state.open);
    elements.chatStage?.classList.toggle("hidden", state.open);
    elements.composerForm?.classList.toggle("hidden", state.open);
    elements.toggleBrowserBtn?.classList.toggle("is-active", state.open);
    if (state.open) {
      void refresh();
    }
  }

  function bindEvents() {
    elements.toggleBrowserBtn?.addEventListener("click", () => setOpen(!state.open));
    elements.closeBrowserBtn?.addEventListener("click", () => setOpen(false));
    elements.refreshBtn?.addEventListener("click", () => void refresh());
    elements.openCellBtn?.addEventListener("click", () => void openCell());
    elements.takeoverBtn?.addEventListener("click", () => void takeoverSelected());
    elements.handbackBtn?.addEventListener("click", () => void handbackSelected());
    elements.closeCellBtn?.addEventListener("click", () => void closeSelected());
  }

  function startPolling(intervalMs = 2500) {
    stopPolling();
    void refresh();
    state.pollTimer = setInterval(() => {
      void refresh();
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
    refresh,
    openCell,
    takeoverSelected,
    handbackSelected,
    closeSelected,
    startPolling,
    stopPolling,
  };
}
