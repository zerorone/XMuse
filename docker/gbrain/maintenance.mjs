#!/usr/bin/env bun
/**
 * XMuse GBrain scheduled maintenance daemon:
 * - Every 6h (21600s): `gbrain sweep --once --json` -> maintenance-sweep-latest.json
 * - Every 24h (86400s): `gbrain doctor --alert --json` -> maintenance-doctor-latest.json
 * - `--healthcheck`: verifies both reports exist, succeeded (`ok === true`, `exit_code === 0`),
 *   carry no doctor alert, and are fresh within their schedule windows.
 */

import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const DEFAULT_SWEEP_INTERVAL_S = 6 * 60 * 60;
export const DEFAULT_DOCTOR_INTERVAL_S = 24 * 60 * 60;

export function parseStructuredOutput(stdout, stderr, exitCode, nowIso) {
  const raw = String(stdout || "").trim();
  let parsed = null;
  if (raw) {
    try {
      parsed = JSON.parse(raw);
    } catch {
      const lastLine = raw.split(/\r?\n/).reverse().find((line) => line.trim().startsWith("{"));
      if (lastLine) {
        try {
          parsed = JSON.parse(lastLine);
        } catch {
          parsed = null;
        }
      }
    }
  }
  if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
    return {
      ...parsed,
      exit_code: exitCode,
      ok: exitCode === 0,
      updated_at: nowIso,
    };
  }
  return {
    ok: exitCode === 0,
    status: exitCode === 0 ? "ok" : "error",
    exit_code: exitCode,
    updated_at: nowIso,
    output: raw.slice(0, 2000),
    error: String(stderr || "").trim().slice(0, 1000),
  };
}

export function writeAtomicJson(targetPath, payload) {
  mkdirSync(path.dirname(targetPath), { recursive: true });
  const tmpPath = `${targetPath}.tmp.${process.pid}.${Date.now()}`;
  writeFileSync(tmpPath, `${JSON.stringify(payload, null, 2)}\n`, "utf-8");
  renameSync(tmpPath, targetPath);
}

export function runMaintenanceTask({
  taskName,
  cliArgs,
  outputPath,
  runner,
  now = () => new Date().toISOString(),
}) {
  const res = runner(cliArgs);
  const exitCode = typeof res.status === "number" ? res.status : 1;
  const record = parseStructuredOutput(res.stdout, res.stderr, exitCode, now());
  record.task = taskName;
  writeAtomicJson(outputPath, record);
  return record;
}

export function runMaintenanceCycle({ statusDir, runner, now = () => new Date().toISOString() }) {
  const doctor = runMaintenanceTask({
    taskName: "doctor",
    cliArgs: ["doctor", "--alert", "--json"],
    outputPath: path.join(statusDir, "maintenance-doctor-latest.json"),
    runner,
    now,
  });
  const sweep = runMaintenanceTask({
    taskName: "sweep",
    cliArgs: ["sweep", "--once", "--json"],
    outputPath: path.join(statusDir, "maintenance-sweep-latest.json"),
    runner,
    now,
  });
  return { doctor, sweep };
}

function validateReportFile(filePath, maxAgeMs, nowMs, { checkDoctorAlert = false } = {}) {
  if (!existsSync(filePath)) {
    return { ok: false, reason: `missing ${path.basename(filePath)}` };
  }
  let doc;
  try {
    doc = JSON.parse(readFileSync(filePath, "utf-8"));
  } catch {
    return { ok: false, reason: `invalid JSON in ${path.basename(filePath)}` };
  }
  if (!doc || typeof doc !== "object") {
    return { ok: false, reason: `empty report in ${path.basename(filePath)}` };
  }
  if (doc.ok !== true || doc.exit_code !== 0) {
    return { ok: false, reason: `${path.basename(filePath)} failed (exit_code=${doc.exit_code})` };
  }
  const updatedMs = Date.parse(String(doc.updated_at || ""));
  if (!Number.isFinite(updatedMs) || nowMs - updatedMs > maxAgeMs) {
    return { ok: false, reason: `${path.basename(filePath)} is stale` };
  }
  if (checkDoctorAlert) {
    const level = doc?.alert?.level;
    if (level && level !== "none" && level !== "ok") {
      return { ok: false, reason: `doctor alert active: ${level}` };
    }
  }
  return { ok: true };
}

export function checkMaintenanceHealth({
  statusDir,
  sweepIntervalS = DEFAULT_SWEEP_INTERVAL_S,
  doctorIntervalS = DEFAULT_DOCTOR_INTERVAL_S,
  nowMs = Date.now(),
}) {
  const sweepCheck = validateReportFile(
    path.join(statusDir, "maintenance-sweep-latest.json"),
    sweepIntervalS * 2000 + 600_000,
    nowMs,
  );
  if (!sweepCheck.ok) return sweepCheck;

  const doctorCheck = validateReportFile(
    path.join(statusDir, "maintenance-doctor-latest.json"),
    doctorIntervalS * 2000 + 600_000,
    nowMs,
    { checkDoctorAlert: true },
  );
  if (!doctorCheck.ok) return doctorCheck;

  return { ok: true };
}

function defaultRunner(cliArgs) {
  return spawnSync("bun", ["run", "src/cli.ts", ...cliArgs], {
    cwd: process.env.GBRAIN_APP_DIR || "/opt/gbrain",
    env: process.env,
    encoding: "utf-8",
  });
}

function envPositiveInt(name, fallback) {
  const raw = Number(process.env[name]);
  return Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : fallback;
}

function main() {
  const statusDir = process.env.XMUSE_GBRAIN_STATUS_DIR || "/data/gbrain-status";
  const sweepIntervalS = envPositiveInt("XMUSE_SWEEP_INTERVAL_SECONDS", DEFAULT_SWEEP_INTERVAL_S);
  const doctorIntervalS = envPositiveInt("XMUSE_DOCTOR_INTERVAL_SECONDS", DEFAULT_DOCTOR_INTERVAL_S);

  if (process.argv.includes("--healthcheck")) {
    const verdict = checkMaintenanceHealth({ statusDir, sweepIntervalS, doctorIntervalS });
    if (!verdict.ok) {
      process.stderr.write(`[xmuse-gbrain-maintenance] unhealthy: ${verdict.reason}\n`);
      process.exit(1);
    }
    process.exit(0);
  }

  const once = process.argv.includes("--once");
  const initial = runMaintenanceCycle({ statusDir, runner: defaultRunner });
  console.log(
    JSON.stringify({
      event: "maintenance.cycle",
      doctor_ok: initial.doctor.ok,
      sweep_ok: initial.sweep.ok,
      updated_at: initial.sweep.updated_at,
    }),
  );
  if (once) {
    process.exit(initial.doctor.ok && initial.sweep.ok ? 0 : 1);
  }

  const sweepTimer = setInterval(() => {
    const rec = runMaintenanceTask({
      taskName: "sweep",
      cliArgs: ["sweep", "--once", "--json"],
      outputPath: path.join(statusDir, "maintenance-sweep-latest.json"),
      runner: defaultRunner,
    });
    console.log(JSON.stringify({ event: "maintenance.sweep", ok: rec.ok, updated_at: rec.updated_at }));
  }, sweepIntervalS * 1000);

  const doctorTimer = setInterval(() => {
    const rec = runMaintenanceTask({
      taskName: "doctor",
      cliArgs: ["doctor", "--alert", "--json"],
      outputPath: path.join(statusDir, "maintenance-doctor-latest.json"),
      runner: defaultRunner,
    });
    console.log(JSON.stringify({ event: "maintenance.doctor", ok: rec.ok, updated_at: rec.updated_at }));
  }, doctorIntervalS * 1000);

  const stop = () => {
    clearInterval(sweepTimer);
    clearInterval(doctorTimer);
    process.exit(0);
  };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
}

const isEntrypoint =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isEntrypoint) {
  main();
}
