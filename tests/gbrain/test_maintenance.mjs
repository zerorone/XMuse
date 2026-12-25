import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  ensureScopedToken,
  extractMintedToken,
  runBootstrapMigrations,
} from "../../docker/gbrain/bootstrap.mjs";
import {
  checkMaintenanceHealth,
  parseStructuredOutput,
  runMaintenanceCycle,
  writeAtomicJson,
} from "../../docker/gbrain/maintenance.mjs";

test("runBootstrapMigrations passes --yes --non-interactive and fails fast on non-zero exit", () => {
  const seen = [];
  runBootstrapMigrations((args) => {
    seen.push(args);
    return { status: 0, stdout: "ok", stderr: "" };
  });
  assert.deepEqual(seen, [["apply-migrations", "--yes", "--non-interactive"]]);

  assert.throws(
    () =>
      runBootstrapMigrations(() => ({
        status: 3,
        stdout: "",
        stderr: "confirmation_required",
      })),
    /exit 3/,
  );
});

test("extractMintedToken parses indented token from gbrain auth create stdout", () => {
  const sample = [
    'Token created for "xmuse-memory-gbrain" (takes_holders=["world"], scopes=["read","write"]):',
    "",
    "  gb_live_abc1234567890xyz",
    "",
    "Save this token — it will not be shown again.",
  ].join("\n");
  assert.equal(extractMintedToken(sample), "gb_live_abc1234567890xyz");
});

test("ensureScopedToken revokes and recreates when DB already has token name", () => {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "xmuse-gb-tok-"));
  try {
    const tokenPath = path.join(tmpDir, "writer.token");
    const calls = [];
    let attempt = 0;
    const runner = (args) => {
      calls.push(args);
      if (args[0] === "auth" && args[1] === "create") {
        attempt += 1;
        if (attempt === 1) {
          return { status: 1, stdout: "", stderr: 'A token named "xmuse-memory-gbrain" already exists.' };
        }
        return {
          status: 0,
          stdout: 'Token created for "xmuse-memory-gbrain":\n\n  gb_recreated_0123456789abcdef\n',
          stderr: "",
        };
      }
      return { status: 0, stdout: "revoked\n", stderr: "" };
    };

    const first = ensureScopedToken({
      runner,
      tokenPath,
      tokenName: "xmuse-memory-gbrain",
      scopes: "read,write",
    });
    assert.equal(first.status, "minted");
    assert.equal(readFileSync(tokenPath, "utf-8").trim(), "gb_recreated_0123456789abcdef");
    assert.deepEqual(
      calls.map((c) => c.slice(0, 2)),
      [
        ["auth", "create"],
        ["auth", "revoke"],
        ["auth", "create"],
      ],
    );

    const second = ensureScopedToken({
      runner: () => {
        throw new Error("should not run when token file already exists");
      },
      tokenPath,
      tokenName: "xmuse-memory-gbrain",
      scopes: "read,write",
    });
    assert.equal(second.status, "existing");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("runMaintenanceCycle and checkMaintenanceHealth validate ok, alert, and staleness", () => {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "xmuse-gb-maint-"));
  const fixedNow = "2026-12-25T09:30:00.000Z";
  const fixedNowMs = Date.parse(fixedNow);
  try {
    const seen = [];
    const runner = (args) => {
      seen.push(args);
      if (args[0] === "doctor") {
        return {
          status: 0,
          stdout: JSON.stringify({ status: "ok", alert: { level: "none" }, checks: 12 }),
          stderr: "",
        };
      }
      if (args[0] === "sweep") {
        return {
          status: 0,
          stdout: JSON.stringify({ processed: 5, links_reconciled: 2 }),
          stderr: "",
        };
      }
      return { status: 1, stdout: "", stderr: "unexpected" };
    };

    const result = runMaintenanceCycle({ statusDir: tmpDir, runner, now: () => fixedNow });
    assert.equal(result.doctor.ok, true);
    assert.equal(result.sweep.ok, true);
    assert.deepEqual(seen, [
      ["doctor", "--alert", "--json"],
      ["sweep", "--once", "--json"],
    ]);

    assert.equal(checkMaintenanceHealth({ statusDir: tmpDir, nowMs: fixedNowMs + 60_000 }).ok, true);

    // Stale sweep report must fail healthcheck.
    assert.equal(
      checkMaintenanceHealth({ statusDir: tmpDir, sweepIntervalS: 60, nowMs: fixedNowMs + 900_000 }).ok,
      false,
    );

    // Failed sweep must fail healthcheck even if file is non-empty.
    writeAtomicJson(path.join(tmpDir, "maintenance-sweep-latest.json"), {
      ok: false,
      exit_code: 1,
      updated_at: fixedNow,
    });
    assert.equal(checkMaintenanceHealth({ statusDir: tmpDir, nowMs: fixedNowMs + 1000 }).ok, false);

    // Active doctor alert must fail healthcheck.
    writeAtomicJson(path.join(tmpDir, "maintenance-sweep-latest.json"), {
      ok: true,
      exit_code: 0,
      updated_at: fixedNow,
    });
    writeAtomicJson(path.join(tmpDir, "maintenance-doctor-latest.json"), {
      ok: true,
      exit_code: 0,
      alert: { level: "warning" },
      updated_at: fixedNow,
    });
    assert.equal(checkMaintenanceHealth({ statusDir: tmpDir, nowMs: fixedNowMs + 1000 }).ok, false);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("parseStructuredOutput degrades cleanly when command emits non-JSON error", () => {
  const parsed = parseStructuredOutput("", "connection refused", 1, "2026-12-25T09:30:00.000Z");
  assert.equal(parsed.ok, false);
  assert.equal(parsed.status, "error");
  assert.equal(parsed.exit_code, 1);
  assert.equal(parsed.error, "connection refused");
});
