import test from "node:test";
import assert from "node:assert/strict";

import {
  APPROVAL_DECISION_BUTTONS,
  GMAIL_OAUTH_PRESET,
  buildCardCreatePayload,
  buildCardUpdatePayload,
  createVaultController,
  formatAuditDecisionLabel,
  formatCardKindLabel,
  formatRemainingSeconds,
  parseOriginLines,
} from "../../web/src/features/vault/vault.js";
import { createConsoleClient } from "../../web/api.js";

test("APPROVAL_DECISION_BUTTONS defines exact 3-state Chinese labels", () => {
  assert.deepEqual(
    APPROVAL_DECISION_BUTTONS.map((b) => [b.decision, b.label]),
    [
      ["once", "授权（本次）"],
      ["permanent", "一次点击永久授权"],
      ["deny", "拒绝"],
    ],
  );
});

test("buildCardCreatePayload enforces strict origins (no wildcards) and card kind fields", () => {
  assert.throws(
    () =>
      buildCardCreatePayload({
        name: "Bad Wildcard",
        kind: "api_token",
        originsText: "https://*.example.com",
        token_key: ["xmuse", "tok", "0".repeat(12)].join("-"),
      }),
    /通配符/,
  );

  const loginPayload = buildCardCreatePayload({
    name: "Portal",
    kind: "login",
    originsText: "https://app.example.com\nhttps://admin.example.com",
    username: "alice@example.com",
    password: ["xmuse", "pwd", "0".repeat(12)].join("-"),
  });
  assert.equal(loginPayload.kind, "login");
  assert.deepEqual(loginPayload.origin_patterns, [
    "https://app.example.com",
    "https://admin.example.com",
  ]);
  assert.equal(loginPayload.username, "alice@example.com");

  const tokenPayload = buildCardCreatePayload({
    name: "GitHub API",
    kind: "api_token",
    originsText: "https://api.github.com/user",
    token_key: ["xmuse", "gh", "0".repeat(12)].join("-"),
    header_template: "Authorization: Bearer {token}",
  });
  assert.equal(tokenPayload.kind, "api_token");
  assert.equal(tokenPayload.header_template, "Authorization: Bearer {token}");
});

test("format helpers and parseOriginLines produce stable labels", () => {
  assert.equal(formatCardKindLabel("login"), "账号密码");
  assert.equal(formatCardKindLabel("api_token"), "API Token");
  assert.equal(formatCardKindLabel("oauth"), "OAuth 凭据");
  assert.equal(formatAuditDecisionLabel("auto_permanent"), "永久自动放行");
  assert.equal(formatAuditDecisionLabel("cron_denied"), "Cron 拦截");
  assert.equal(formatRemainingSeconds(119.2), "120s");
  assert.equal(formatRemainingSeconds(-3), "0s");
  assert.deepEqual(parseOriginLines("https://a.test, https://b.test\n\nhttps://c.test "), [
    "https://a.test",
    "https://b.test",
    "https://c.test",
  ]);
});

test("createConsoleClient exposes all Vault admin API methods", () => {
  const client = createConsoleClient("");
  for (const fn of [
    "listVaultCards",
    "createVaultCard",
    "updateVaultCard",
    "deleteVaultCard",
    "listPendingApprovals",
    "decideApproval",
    "listVaultGrants",
    "revokeVaultGrant",
    "listVaultAudit",
  ]) {
    assert.equal(typeof client[fn], "function", `missing client.${fn}`);
  }
});

test("buildCardUpdatePayload allows keeping existing secrets blank and rejects wildcards", () => {
  const upd = buildCardUpdatePayload({
    name: "Renamed Card",
    kind: "api_token",
    originsText: "https://api.github.com/user",
    token_key: "",
    header_template: "X-API-Key: {token}",
  });
  assert.deepEqual(upd, {
    name: "Renamed Card",
    origin_patterns: ["https://api.github.com/user"],
    header_template: "X-API-Key: {token}",
  });
  assert.throws(
    () =>
      buildCardUpdatePayload({
        name: "Bad",
        kind: "api_token",
        originsText: "https://*.example.com",
      }),
    /通配符/,
  );
});

test("createVaultController prevents stale poll resurrection and surfaces poll failures", async () => {
  let resolvePoll;
  const pollPromise = new Promise((res) => {
    resolvePoll = res;
  });
  const pendingItem = {
    approval_id: "apr_race_1",
    card_id: "card_1",
    card_name: "GitHub",
    card_kind: "api_token",
    origin: "https://api.github.com",
    action: "http_request",
    remaining_seconds: 100,
  };
  let pollCount = 0;
  const client = {
    async listPendingApprovals() {
      pollCount += 1;
      if (pollCount === 1) return pollPromise;
      throw new Error("proxy offline");
    },
    async decideApproval() {
      return { state: "APPROVED_ONCE" };
    },
    async listVaultCards() {
      return [];
    },
    async listVaultGrants() {
      return [];
    },
    async listVaultAudit() {
      return [];
    },
  };
  const classSet = new Set(["hidden"]);
  const errorBanner = {
    textContent: "",
    classList: {
      add: (c) => classSet.add(c),
      remove: (c) => classSet.delete(c),
      toggle: (c, f) => (f ? classSet.add(c) : classSet.delete(c)),
    },
  };
  const ctrl = createVaultController({
    client,
    elements: { errorBanner },
    onToast: () => {},
  });
  ctrl.state.pendingApprovals = [pendingItem];
  ctrl.state.open = true;

  // Start an in-flight poll, then decide before the poll resolves.
  const inflight = ctrl.pollPendingApprovals();
  await ctrl.handleDecision("apr_race_1", "once");
  resolvePoll([pendingItem]);
  await inflight;

  // Decided approval must NOT be resurrected by stale poll.
  assert.equal(ctrl.state.pendingApprovals.length, 0);

  // Subsequent failed poll surfaces error banner instead of failing silently.
  await ctrl.pollPendingApprovals();
  assert.match(errorBanner.textContent, /proxy offline/);
  assert.equal(classSet.has("hidden"), false);

  // Overlapping slow poll is skipped instead of starving the in-flight request, and recovery clears error.
  let resolveSlow;
  const slowPromise = new Promise((res) => {
    resolveSlow = res;
  });
  client.listPendingApprovals = () => slowPromise;
  const firstSlow = ctrl.pollPendingApprovals();
  const overlapping = ctrl.pollPendingApprovals(); // must no-op while in-flight
  await overlapping;
  resolveSlow([
    {
      approval_id: "apr_slow_2",
      card_id: "card_1",
      card_name: "GitHub",
      card_kind: "api_token",
      origin: "https://api.github.com",
      action: "http_request",
      remaining_seconds: 90,
    },
  ]);
  await firstSlow;
  assert.equal(ctrl.state.pendingApprovals.length, 1);
  assert.equal(ctrl.state.pendingApprovals[0].approval_id, "apr_slow_2");
  assert.equal(errorBanner.textContent, "");
  assert.equal(classSet.has("hidden"), true);
});

test("OAuth card payload serializes structured JSON, preserves blank edit, and Gmail preset fills defaults", () => {
  const secretVal = ["xmuse", "clsec", "0".repeat(12)].join("-");
  const refreshVal = ["xmuse", "reftok", "0".repeat(12)].join("-");

  const created = buildCardCreatePayload({
    name: "Gmail OAuth",
    kind: "oauth",
    originsText: GMAIL_OAUTH_PRESET.origin,
    oauth: {
      email_address: "owner@gmail.com",
      client_id: "12345.apps.googleusercontent.com",
      client_secret: secretVal,
      refresh_token: refreshVal,
      token_uri: "",
    },
  });
  assert.equal(created.kind, "oauth");
  assert.deepEqual(created.origin_patterns, [GMAIL_OAUTH_PRESET.origin]);
  const parsed = JSON.parse(created.token_key);
  assert.deepEqual(parsed, {
    client_id: "12345.apps.googleusercontent.com",
    client_secret: secretVal,
    refresh_token: refreshVal,
    token_uri: GMAIL_OAUTH_PRESET.token_uri,
    email_address: "owner@gmail.com",
  });

  // Incomplete structured OAuth fields must fail closed.
  assert.throws(
    () =>
      buildCardCreatePayload({
        name: "Incomplete OAuth",
        kind: "oauth",
        originsText: GMAIL_OAUTH_PRESET.origin,
        oauth: { client_id: "only-id" },
      }),
    /Client ID/,
  );

  // Edit with all OAuth secret fields blank preserves existing ciphertext (omits token_key).
  const blankEdit = buildCardUpdatePayload({
    name: "Gmail OAuth Renamed",
    kind: "oauth",
    originsText: GMAIL_OAUTH_PRESET.origin,
    oauth: {
      email_address: "",
      client_id: "",
      client_secret: "",
      refresh_token: "",
      token_uri: GMAIL_OAUTH_PRESET.token_uri,
    },
  });
  assert.deepEqual(blankEdit, {
    name: "Gmail OAuth Renamed",
    origin_patterns: [GMAIL_OAUTH_PRESET.origin],
  });
  assert.equal("token_key" in blankEdit, false);

  // Partial OAuth secret fields on edit must be rejected.
  assert.throws(
    () =>
      buildCardUpdatePayload({
        name: "Gmail OAuth Partial",
        kind: "oauth",
        originsText: GMAIL_OAUTH_PRESET.origin,
        oauth: {
          client_id: "12345.apps.googleusercontent.com",
          client_secret: "",
          refresh_token: "",
        },
      }),
    /同时填写/,
  );

  // Gmail preset button fills origin, name suggestion, token_uri, and shows oauth section.
  const makeClassList = (initial = []) => {
    const s = new Set(initial);
    return {
      set: s,
      add: (c) => s.add(c),
      remove: (c) => s.delete(c),
      toggle: (c, f) => (f ? s.add(c) : s.delete(c)),
    };
  };
  const loginFields = { classList: makeClassList() };
  const tokenFields = { classList: makeClassList(["hidden"]) };
  const oauthFields = { classList: makeClassList(["hidden"]) };
  const nameInput = { value: "" };
  const kindSelect = { value: "login", disabled: false };
  const originsInput = { value: "" };
  const oauthTokenUriInput = { value: "" };
  let toastMsg = "";
  const ctrl = createVaultController({
    client: {},
    elements: {
      loginFields,
      tokenFields,
      oauthFields,
      nameInput,
      kindSelect,
      originsInput,
      oauthTokenUriInput,
    },
    onToast: (m) => {
      toastMsg = m;
    },
  });

  ctrl.applyGmailPreset();
  assert.equal(kindSelect.value, "oauth");
  assert.equal(nameInput.value, "Gmail OAuth");
  assert.equal(originsInput.value, "https://oauth2.googleapis.com/token");
  assert.equal(oauthTokenUriInput.value, "https://oauth2.googleapis.com/token");
  assert.equal(loginFields.classList.set.has("hidden"), true);
  assert.equal(tokenFields.classList.set.has("hidden"), true);
  assert.equal(oauthFields.classList.set.has("hidden"), false);
  assert.match(toastMsg, /Gmail OAuth/);
});
