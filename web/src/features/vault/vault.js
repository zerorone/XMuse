/**
 * XMuse Credential Card Vault & Out-of-band 3-State Approval UI controller (pure ES module).
 *
 * Strictly displays metadata only (never plaintext passwords/tokens) and enforces exact 3-state
 * approval actions:
 *   - 授权（本次） (once)
 *   - 一次点击永久授权 (permanent)
 *   - 拒绝 (deny)
 */

export const APPROVAL_DECISION_BUTTONS = Object.freeze([
  Object.freeze({ decision: "once", label: "授权（本次）", variant: "once" }),
  Object.freeze({ decision: "permanent", label: "一次点击永久授权", variant: "permanent" }),
  Object.freeze({ decision: "deny", label: "拒绝", variant: "deny" }),
]);

export const GMAIL_OAUTH_PRESET = Object.freeze({
  name: "Gmail OAuth",
  origin: "https://oauth2.googleapis.com/token",
  token_uri: "https://oauth2.googleapis.com/token",
});

const CARD_KIND_LABELS = Object.freeze({
  login: "账号密码",
  api_token: "API Token",
  oauth: "OAuth 凭据",
});

const AUDIT_DECISION_LABELS = Object.freeze({
  once: "本次授权",
  permanent: "永久授权",
  auto_permanent: "永久自动放行",
  deny: "手动拒绝",
  timeout: "超时拒绝",
  cron_denied: "Cron 拦截",
});

export function formatCardKindLabel(kind) {
  return CARD_KIND_LABELS[kind] || String(kind || "未知");
}

export function formatAuditDecisionLabel(decision) {
  return AUDIT_DECISION_LABELS[decision] || String(decision || "未知");
}

export function formatRemainingSeconds(seconds) {
  const n = Math.max(0, Math.ceil(Number(seconds) || 0));
  return `${n}s`;
}

export function parseOriginLines(rawText) {
  return String(rawText || "")
    .split(/[\n,]+/)
    .map((line) => line.trim())
    .filter(Boolean);
}

function serializeOAuthTokenKey(input, { allowEmpty = false } = {}) {
  const oauth = input?.oauth || {};
  const client_id = String(oauth.client_id ?? input?.oauth_client_id ?? "").trim();
  const client_secret = String(oauth.client_secret ?? input?.oauth_client_secret ?? "").trim();
  const refresh_token = String(oauth.refresh_token ?? input?.oauth_refresh_token ?? "").trim();
  const email_address = String(oauth.email_address ?? input?.oauth_email ?? "").trim();
  const token_uri = String(oauth.token_uri ?? input?.oauth_token_uri ?? "").trim();
  const rawTokenKey = String(input?.token_key || "").trim();

  const hasStructuredAny = Boolean(client_id || client_secret || refresh_token || email_address);
  if (!hasStructuredAny) {
    if (rawTokenKey) {
      return rawTokenKey;
    }
    if (allowEmpty) {
      return "";
    }
    throw new Error("OAuth 卡片必须填写 Client ID、Client Secret 与 Refresh Token");
  }

  if (!client_id || !client_secret || !refresh_token) {
    throw new Error(
      allowEmpty
        ? "更新 OAuth 密钥时需同时填写 Client ID、Client Secret 与 Refresh Token（全部留空则保持原密文不变）"
        : "OAuth 卡片必须填写 Client ID、Client Secret 与 Refresh Token",
    );
  }

  const payload = {
    client_id,
    client_secret,
    refresh_token,
    token_uri: token_uri || GMAIL_OAUTH_PRESET.token_uri,
  };
  if (email_address) {
    payload.email_address = email_address;
  }
  return JSON.stringify(payload);
}

export function buildCardCreatePayload(input) {
  const name = String(input?.name || "").trim();
  const kind = String(input?.kind || "login").trim();
  const origin_patterns = Array.isArray(input?.origin_patterns)
    ? input.origin_patterns.map((s) => String(s).trim()).filter(Boolean)
    : parseOriginLines(input?.originsText || "");

  if (!name) {
    throw new Error("请填写凭据卡片名称");
  }
  if (origin_patterns.length === 0) {
    throw new Error("请至少填写一个精确 Origin 或 API 基地址（禁止通配符 *）");
  }
  for (const pat of origin_patterns) {
    if (pat.includes("*")) {
      throw new Error(`禁止使用通配符 *：${pat}`);
    }
  }

  const payload = { name, kind, origin_patterns };
  if (kind === "login") {
    const username = String(input?.username || "").trim();
    const password = String(input?.password || "");
    const totp_secret = String(input?.totp_secret || "").trim();
    if (!password.trim()) {
      throw new Error("账号密码卡片必须填写密码");
    }
    if (username) payload.username = username;
    payload.password = password;
    if (totp_secret) payload.totp_secret = totp_secret;
  } else if (kind === "oauth") {
    payload.token_key = serializeOAuthTokenKey(input, { allowEmpty: false });
  } else {
    const token_key = String(input?.token_key || "");
    const header_template = String(input?.header_template || "").trim();
    if (!token_key.trim()) {
      throw new Error("Token / OAuth 卡片必须填写密钥或访问令牌");
    }
    payload.token_key = token_key;
    if (header_template) payload.header_template = header_template;
  }
  return payload;
}

export function buildCardUpdatePayload(input) {
  const name = String(input?.name || "").trim();
  const kind = String(input?.kind || "login").trim();
  const origin_patterns = Array.isArray(input?.origin_patterns)
    ? input.origin_patterns.map((s) => String(s).trim()).filter(Boolean)
    : parseOriginLines(input?.originsText || "");

  if (!name) {
    throw new Error("请填写凭据卡片名称");
  }
  if (origin_patterns.length === 0) {
    throw new Error("请至少填写一个精确 Origin 或 API 基地址（禁止通配符 *）");
  }
  for (const pat of origin_patterns) {
    if (pat.includes("*")) {
      throw new Error(`禁止使用通配符 *：${pat}`);
    }
  }

  const payload = { name, origin_patterns };
  if (kind === "login") {
    const username = String(input?.username || "").trim();
    const password = String(input?.password || "");
    const totp_secret = String(input?.totp_secret || "").trim();
    if (username) payload.username = username;
    if (password.trim()) payload.password = password;
    if (totp_secret) payload.totp_secret = totp_secret;
  } else if (kind === "oauth") {
    const oauthJson = serializeOAuthTokenKey(input, { allowEmpty: true });
    if (oauthJson) payload.token_key = oauthJson;
  } else {
    const token_key = String(input?.token_key || "");
    const header_template = String(input?.header_template || "").trim();
    if (token_key.trim()) payload.token_key = token_key;
    if (header_template) payload.header_template = header_template;
  }
  return payload;
}

export function createVaultController({ client, elements, onToast, onBeforeOpen }) {
  const state = {
    open: false,
    activeTab: "cards",
    cards: [],
    grants: [],
    audits: [],
    pendingApprovals: [],
    decidingIds: new Set(),
    resolvedApprovalIds: new Set(),
    editingCardId: null,
    submittingCard: false,
    decisionEpoch: 0,
    pollInFlight: false,
    pollError: "",
    pollTimer: null,
    pollIntervalMs: 1500,
    pollingActive: false,
  };

  function setError(msg) {
    if (!elements.errorBanner) return;
    if (!msg) {
      elements.errorBanner.textContent = "";
      elements.errorBanner.classList.add("hidden");
      return;
    }
    elements.errorBanner.textContent = msg;
    elements.errorBanner.classList.remove("hidden");
  }

  function updatePendingBadge() {
    const count = state.pendingApprovals.length;
    if (elements.headerBadge) {
      elements.headerBadge.textContent = String(count);
      elements.headerBadge.classList.toggle("is-alert", count > 0);
    }
  }

  function syncFormKindFields() {
    const kind = elements.kindSelect?.value || "login";
    const isLogin = kind === "login";
    const isOAuth = kind === "oauth";
    const isToken = !isLogin && !isOAuth;
    elements.loginFields?.classList.toggle("hidden", !isLogin);
    elements.tokenFields?.classList.toggle("hidden", !isToken);
    elements.oauthFields?.classList.toggle("hidden", !isOAuth);
  }

  function applyGmailPreset() {
    if (elements.kindSelect && !elements.kindSelect.disabled) {
      elements.kindSelect.value = "oauth";
    }
    if (elements.nameInput && !String(elements.nameInput.value || "").trim()) {
      elements.nameInput.value = GMAIL_OAUTH_PRESET.name;
    }
    if (elements.originsInput) {
      elements.originsInput.value = GMAIL_OAUTH_PRESET.origin;
    }
    if (elements.oauthTokenUriInput) {
      elements.oauthTokenUriInput.value = GMAIL_OAUTH_PRESET.token_uri;
    }
    syncFormKindFields();
    onToast?.("已填入 Gmail OAuth 预设，请补充邮箱与 OAuth 密钥");
  }

  function setTab(tab) {
    state.activeTab = tab;
    for (const btn of elements.tabButtons || []) {
      const active = btn.dataset.vaultTab === tab;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    }
    elements.cardsPane?.classList.toggle("hidden", tab !== "cards");
    elements.grantsPane?.classList.toggle("hidden", tab !== "grants");
    elements.auditPane?.classList.toggle("hidden", tab !== "audit");
  }

  function setOpen(nextOpen) {
    state.open = Boolean(nextOpen);
    if (state.open) {
      onBeforeOpen?.();
    }
    elements.chatStage?.classList.toggle("hidden", state.open);
    elements.composerForm?.classList.toggle("hidden", state.open);
    elements.vaultView?.classList.toggle("hidden", !state.open);
    elements.toggleVaultBtn?.classList.toggle("is-active", state.open);
    if (state.open) {
      void refreshAll();
    }
  }

  function renderCards() {
    const container = elements.cardsList;
    if (!container) return;
    container.innerHTML = "";
    if (elements.cardsCount) {
      elements.cardsCount.textContent = String(state.cards.length);
    }
    if (state.cards.length === 0) {
      const empty = document.createElement("div");
      empty.className = "mini-empty";
      const t = document.createElement("p");
      t.className = "mini-empty-title";
      t.textContent = "暂无已保存的凭据卡片";
      const d = document.createElement("p");
      d.className = "mini-empty-desc";
      d.textContent = "在上方新增卡片后，明文仅以 AES-256-GCM 加密存储，读取时强制三态审批。";
      empty.append(t, d);
      container.appendChild(empty);
      return;
    }

    for (const card of state.cards) {
      const row = document.createElement("article");
      row.className = "vault-item-card";

      const head = document.createElement("div");
      head.className = "vault-item-head";

      const titleWrap = document.createElement("div");
      titleWrap.className = "vault-item-title-wrap";

      const title = document.createElement("h4");
      title.className = "vault-item-title";
      title.textContent = card.name;

      const kindChip = document.createElement("span");
      kindChip.className = `vault-kind-chip kind-${card.kind}`;
      kindChip.textContent = formatCardKindLabel(card.kind);

      titleWrap.append(title, kindChip);

      const actionWrap = document.createElement("div");
      actionWrap.className = "vault-item-actions";

      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "pill-btn pill-subtle vault-mini-btn";
      editBtn.textContent = "编辑";
      editBtn.addEventListener("click", () => {
        startEditCard(card);
      });

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "pill-btn pill-subtle vault-mini-btn";
      delBtn.textContent = "删除";
      delBtn.addEventListener("click", () => {
        void handleDeleteCard(card.card_id, card.name);
      });

      actionWrap.append(editBtn, delBtn);
      head.append(titleWrap, actionWrap);

      const originsList = document.createElement("div");
      originsList.className = "vault-origin-list";
      for (const pat of card.origin_patterns || []) {
        const chip = document.createElement("code");
        chip.className = "vault-origin-chip";
        chip.textContent = pat;
        originsList.appendChild(chip);
      }

      const metaLine = document.createElement("div");
      metaLine.className = "vault-item-meta";
      const flags = [];
      if (card.has_username) flags.push("已存账号");
      if (card.has_password) flags.push("已加密密码");
      if (card.has_token) flags.push("已加密 Token");
      if (card.has_totp) flags.push("支持 TOTP");
      if (card.header_template) flags.push(`注入头: ${card.header_template}`);
      flags.push(`ID: ${card.card_id}`);
      metaLine.textContent = flags.join(" · ");

      row.append(head, originsList, metaLine);
      container.appendChild(row);
    }
  }

  function renderGrants() {
    const container = elements.grantsList;
    if (!container) return;
    container.innerHTML = "";
    if (elements.grantsCount) {
      elements.grantsCount.textContent = String(state.grants.length);
    }
    if (state.grants.length === 0) {
      const empty = document.createElement("div");
      empty.className = "mini-empty";
      const t = document.createElement("p");
      t.className = "mini-empty-title";
      t.textContent = "暂无活跃永久授权";
      const d = document.createElement("p");
      d.className = "mini-empty-desc";
      d.textContent = "在审批弹窗中选择「一次点击永久授权」后，将在此集中管理并支持一键撤销。";
      empty.append(t, d);
      container.appendChild(empty);
      return;
    }

    const nameById = new Map(state.cards.map((c) => [c.card_id, c.name]));
    for (const grant of state.grants) {
      const row = document.createElement("article");
      row.className = "vault-item-card";

      const head = document.createElement("div");
      head.className = "vault-item-head";

      const titleWrap = document.createElement("div");
      titleWrap.className = "vault-item-title-wrap";
      const title = document.createElement("h4");
      title.className = "vault-item-title";
      title.textContent = nameById.get(grant.card_id) || grant.card_id;
      const badge = document.createElement("span");
      badge.className = "vault-kind-chip kind-permanent";
      badge.textContent = grant.action;
      titleWrap.append(title, badge);

      const revokeBtn = document.createElement("button");
      revokeBtn.type = "button";
      revokeBtn.className = "pill-btn pill-danger vault-mini-btn";
      revokeBtn.textContent = "撤销授权";
      revokeBtn.addEventListener("click", () => {
        void handleRevokeGrant(grant.grant_id);
      });

      head.append(titleWrap, revokeBtn);

      const originEl = document.createElement("code");
      originEl.className = "vault-origin-chip";
      originEl.textContent = grant.origin;

      const meta = document.createElement("div");
      meta.className = "vault-item-meta tabular";
      meta.textContent = `授权 ID: ${grant.grant_id} · 创建于 ${grant.created_at}`;

      row.append(head, originEl, meta);
      container.appendChild(row);
    }
  }

  function renderAudit() {
    const container = elements.auditList;
    if (!container) return;
    container.innerHTML = "";
    if (state.audits.length === 0) {
      const empty = document.createElement("div");
      empty.className = "mini-empty";
      const t = document.createElement("p");
      t.className = "mini-empty-title";
      t.textContent = "暂无审计记录";
      const d = document.createElement("p");
      d.className = "mini-empty-desc";
      d.textContent = "所有凭据访问决策（不含任何明文）都将记录在此。";
      empty.append(t, d);
      container.appendChild(empty);
      return;
    }

    for (const item of state.audits) {
      const row = document.createElement("article");
      row.className = "vault-audit-row";

      const left = document.createElement("div");
      left.className = "vault-audit-main";

      const badge = document.createElement("span");
      const isDenied = item.decision === "deny" || item.decision === "timeout" || item.decision === "cron_denied";
      badge.className = `vault-decision-pill ${isDenied ? "is-deny" : "is-allow"}`;
      badge.textContent = formatAuditDecisionLabel(item.decision);

      const origin = document.createElement("code");
      origin.className = "vault-origin-chip";
      origin.textContent = item.origin;

      const action = document.createElement("span");
      action.className = "vault-audit-action";
      action.textContent = `${item.action} · ${item.outcome}`;

      left.append(badge, origin, action);

      const right = document.createElement("span");
      right.className = "vault-audit-time tabular";
      right.textContent = `${item.latency_ms}ms · ${String(item.created_at || "").slice(0, 19).replace("T", " ")}`;

      row.append(left, right);
      container.appendChild(row);
    }
  }

  function renderApprovalModal() {
    const modal = elements.approvalModal;
    const host = elements.approvalCardHost;
    if (!modal || !host) return;
    updatePendingBadge();

    if (state.pendingApprovals.length === 0) {
      modal.classList.add("hidden");
      host.innerHTML = "";
      delete host.dataset.renderedApprovalId;
      delete host.dataset.renderedBusy;
      return;
    }

    const current = state.pendingApprovals[0];
    const busy = state.decidingIds.has(current.approval_id);

    // Avoid tearing down buttons on 1.5s countdown polls so hover/click/focus stay rock-solid.
    if (
      host.dataset.renderedApprovalId === current.approval_id &&
      host.dataset.renderedBusy === String(busy)
    ) {
      const timerEl = host.querySelector(".approval-timer");
      if (timerEl) {
        timerEl.textContent = `剩余 ${formatRemainingSeconds(current.remaining_seconds)}`;
      }
      const queueEl = host.querySelector("[data-approval-queue-count]");
      if (queueEl) {
        queueEl.textContent = `${state.pendingApprovals.length} 项`;
      }
      modal.classList.remove("hidden");
      return;
    }

    host.dataset.renderedApprovalId = current.approval_id;
    host.dataset.renderedBusy = String(busy);
    host.innerHTML = "";

    const header = document.createElement("div");
    header.className = "approval-head";

    const kicker = document.createElement("span");
    kicker.className = "approval-kicker";
    kicker.textContent = "带外安全审批 · 零明文注入";

    const timer = document.createElement("span");
    timer.className = "approval-timer tabular";
    timer.textContent = `剩余 ${formatRemainingSeconds(current.remaining_seconds)}`;

    header.append(kicker, timer);

    const title = document.createElement("h3");
    title.className = "approval-title";
    title.textContent = `允许访问凭据「${current.card_name}」吗？`;

    const details = document.createElement("dl");
    details.className = "approval-meta-grid";
    const rows = [
      ["凭据类型", formatCardKindLabel(current.card_kind), false],
      ["精确目标 Origin", current.origin, false],
      ["请求动作", current.action, false],
      ["队列待审", `${state.pendingApprovals.length} 项`, true],
    ];
    for (const [k, v, isQueue] of rows) {
      const box = document.createElement("div");
      box.className = "approval-meta-cell";
      const dt = document.createElement("dt");
      dt.textContent = k;
      const dd = document.createElement("dd");
      dd.className = k.includes("Origin") ? "mono" : "tabular";
      if (isQueue) {
        dd.setAttribute("data-approval-queue-count", "1");
      }
      dd.textContent = v;
      box.append(dt, dd);
      details.appendChild(box);
    }

    const notice = document.createElement("p");
    notice.className = "approval-notice";
    notice.textContent = "明文密钥仅在隔离代理内瞬时注入，永不进入大模型上下文或日志；超时默认拒绝。";

    const actions = document.createElement("div");
    actions.className = "approval-actions";
    for (const btnSpec of APPROVAL_DECISION_BUTTONS) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `pill-btn approval-btn approval-btn-${btnSpec.variant}`;
      btn.dataset.decision = btnSpec.decision;
      btn.disabled = busy;
      btn.textContent = btnSpec.label;
      btn.addEventListener("click", () => {
        void handleDecision(current.approval_id, btnSpec.decision);
      });
      actions.appendChild(btn);
    }

    host.append(header, title, details, notice, actions);
    modal.classList.remove("hidden");
  }

  async function handleDecision(approvalId, decision) {
    if (state.decidingIds.has(approvalId)) return;
    state.decidingIds.add(approvalId);
    renderApprovalModal();
    try {
      await client.decideApproval(approvalId, decision);
      state.resolvedApprovalIds.add(approvalId);
      state.decisionEpoch += 1;
      state.pendingApprovals = state.pendingApprovals.filter((a) => a.approval_id !== approvalId);
      const label = APPROVAL_DECISION_BUTTONS.find((b) => b.decision === decision)?.label || decision;
      onToast?.(`审批已提交：${label}`);
      if (state.open) {
        void refreshAll();
      }
    } catch (err) {
      onToast?.(`审批提交失败：${err.message}`);
    } finally {
      state.decidingIds.delete(approvalId);
      renderApprovalModal();
    }
  }

  function startEditCard(card) {
    state.editingCardId = card.card_id;
    setError("");
    if (elements.nameInput) elements.nameInput.value = card.name || "";
    if (elements.kindSelect) {
      elements.kindSelect.value = card.kind || "login";
      elements.kindSelect.disabled = true;
    }
    if (elements.originsInput) {
      elements.originsInput.value = (card.origin_patterns || []).join("\n");
    }
    if (elements.usernameInput) elements.usernameInput.value = "";
    if (elements.passwordInput) {
      elements.passwordInput.value = "";
      elements.passwordInput.placeholder = "留空保持原密文不变";
    }
    if (elements.totpInput) {
      elements.totpInput.value = "";
      elements.totpInput.placeholder = "留空保持原 TOTP 不变";
    }
    if (elements.tokenInput) {
      elements.tokenInput.value = "";
      elements.tokenInput.placeholder = "留空保持原 Token 不变";
    }
    if (elements.headerTemplateInput) {
      elements.headerTemplateInput.value = card.header_template || "Authorization: Bearer {token}";
    }
    if (elements.oauthEmailInput) {
      elements.oauthEmailInput.value = "";
      elements.oauthEmailInput.placeholder = "留空保持原配置不变";
    }
    if (elements.oauthClientIdInput) {
      elements.oauthClientIdInput.value = "";
      elements.oauthClientIdInput.placeholder = "留空保持原密文不变";
    }
    if (elements.oauthClientSecretInput) {
      elements.oauthClientSecretInput.value = "";
      elements.oauthClientSecretInput.placeholder = "留空保持原密文不变";
    }
    if (elements.oauthRefreshTokenInput) {
      elements.oauthRefreshTokenInput.value = "";
      elements.oauthRefreshTokenInput.placeholder = "留空保持原密文不变";
    }
    if (elements.oauthTokenUriInput) {
      elements.oauthTokenUriInput.value = GMAIL_OAUTH_PRESET.token_uri;
    }
    if (elements.submitBtn) elements.submitBtn.textContent = "保存修改";
    elements.cancelEditBtn?.classList.remove("hidden");
    syncFormKindFields();
  }

  function cancelEditCard() {
    state.editingCardId = null;
    elements.createForm?.reset();
    if (elements.kindSelect) elements.kindSelect.disabled = false;
    if (elements.passwordInput) elements.passwordInput.placeholder = "输入密码";
    if (elements.totpInput) elements.totpInput.placeholder = "可选，用于 2FA 盲填";
    if (elements.tokenInput) elements.tokenInput.placeholder = "输入 Token 或密钥";
    if (elements.oauthEmailInput) elements.oauthEmailInput.placeholder = "you@gmail.com";
    if (elements.oauthClientIdInput) elements.oauthClientIdInput.placeholder = "123456.apps.googleusercontent.com";
    if (elements.oauthClientSecretInput) elements.oauthClientSecretInput.placeholder = "输入 OAuth Client Secret";
    if (elements.oauthRefreshTokenInput) elements.oauthRefreshTokenInput.placeholder = "输入 OAuth Refresh Token";
    if (elements.oauthTokenUriInput) elements.oauthTokenUriInput.value = GMAIL_OAUTH_PRESET.token_uri;
    if (elements.submitBtn) elements.submitBtn.textContent = "加密保存卡片";
    elements.cancelEditBtn?.classList.add("hidden");
    syncFormKindFields();
  }

  async function handleCreateCard(event) {
    event.preventDefault();
    if (state.submittingCard) return;
    setError("");
    state.submittingCard = true;
    if (elements.submitBtn) elements.submitBtn.disabled = true;
    try {
      const formInput = {
        name: elements.nameInput?.value,
        kind: elements.kindSelect?.value,
        originsText: elements.originsInput?.value,
        username: elements.usernameInput?.value,
        password: elements.passwordInput?.value,
        totp_secret: elements.totpInput?.value,
        token_key: elements.tokenInput?.value,
        header_template: elements.headerTemplateInput?.value,
        oauth: {
          email_address: elements.oauthEmailInput?.value,
          client_id: elements.oauthClientIdInput?.value,
          client_secret: elements.oauthClientSecretInput?.value,
          refresh_token: elements.oauthRefreshTokenInput?.value,
          token_uri: elements.oauthTokenUriInput?.value,
        },
      };
      if (state.editingCardId) {
        const cardId = state.editingCardId;
        const payload = buildCardUpdatePayload(formInput);
        await client.updateVaultCard(cardId, payload);
        cancelEditCard();
        onToast?.(`凭据卡片「${payload.name}」已更新`);
      } else {
        const payload = buildCardCreatePayload(formInput);
        await client.createVaultCard(payload);
        elements.createForm?.reset();
        syncFormKindFields();
        onToast?.(`凭据卡片「${payload.name}」已加密入库`);
      }
      await refreshAll();
    } catch (err) {
      setError(err.message);
    } finally {
      state.submittingCard = false;
      if (elements.submitBtn) elements.submitBtn.disabled = false;
    }
  }

  async function handleDeleteCard(cardId, name) {
    setError("");
    try {
      await client.deleteVaultCard(cardId);
      if (state.editingCardId === cardId) {
        cancelEditCard();
      }
      onToast?.(`已删除凭据卡片「${name}」`);
      await refreshAll();
    } catch (err) {
      setError(`删除失败：${err.message}`);
    }
  }

  async function handleRevokeGrant(grantId) {
    setError("");
    try {
      await client.revokeVaultGrant(grantId);
      onToast?.("已立即撤销永久授权，下次访问将重新拦截审批");
      await refreshAll();
    } catch (err) {
      setError(`撤销失败：${err.message}`);
    }
  }

  async function refreshAll() {
    try {
      const [cards, grants, audits] = await Promise.all([
        client.listVaultCards(),
        client.listVaultGrants(false),
        client.listVaultAudit(50),
      ]);
      state.cards = cards;
      state.grants = grants;
      state.audits = audits;
      renderCards();
      renderGrants();
      renderAudit();
      setError("");
    } catch (err) {
      setError(`无法加载凭据保险箱数据：${err.message}`);
    }
  }

  async function pollPendingApprovals() {
    if (state.pollInFlight) return;
    state.pollInFlight = true;
    const epoch = state.decisionEpoch;
    try {
      const approvals = await client.listPendingApprovals();
      if (state.pollError) {
        state.pollError = "";
        setError("");
      }
      if (epoch !== state.decisionEpoch) return;
      state.pendingApprovals = approvals.filter((a) => !state.resolvedApprovalIds.has(a.approval_id));
      renderApprovalModal();
    } catch (err) {
      const msg = `审批轮询暂时不可用：${err?.message || "连接失败"}`;
      state.pollError = msg;
      if (state.open || state.pendingApprovals.length > 0) {
        setError(msg);
      }
    } finally {
      state.pollInFlight = false;
    }
  }

  function _scheduleNextPoll() {
    if (!state.pollingActive) return;
    state.pollTimer = setTimeout(async () => {
      if (!state.pollingActive) return;
      if (typeof document === "undefined" || !document.hidden) {
        await pollPendingApprovals();
      }
      _scheduleNextPoll();
    }, state.pollIntervalMs);
  }

  function startPolling(intervalMs = 1500) {
    if (state.pollingActive) return;
    state.pollingActive = true;
    state.pollIntervalMs = Math.max(200, Number(intervalMs) || 1500);
    void pollPendingApprovals().finally(() => {
      _scheduleNextPoll();
    });
  }

  function stopPolling() {
    state.pollingActive = false;
    if (state.pollTimer) {
      clearTimeout(state.pollTimer);
      state.pollTimer = null;
    }
  }

  function bindEvents() {
    elements.toggleVaultBtn?.addEventListener("click", () => setOpen(!state.open));
    elements.closeVaultBtn?.addEventListener("click", () => setOpen(false));
    elements.refreshVaultBtn?.addEventListener("click", () => void refreshAll());
    elements.kindSelect?.addEventListener("change", syncFormKindFields);
    elements.gmailPresetBtn?.addEventListener("click", applyGmailPreset);
    elements.createForm?.addEventListener("submit", (e) => void handleCreateCard(e));
    elements.cancelEditBtn?.addEventListener("click", () => cancelEditCard());
    for (const btn of elements.tabButtons || []) {
      btn.addEventListener("click", () => setTab(btn.dataset.vaultTab || "cards"));
    }
    syncFormKindFields();
    setTab("cards");
  }

  return {
    state,
    bindEvents,
    setOpen,
    setTab,
    applyGmailPreset,
    startEditCard,
    cancelEditCard,
    refreshAll,
    pollPendingApprovals,
    handleDecision,
    startPolling,
    stopPolling,
  };
}
