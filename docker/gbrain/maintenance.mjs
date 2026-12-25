#!/usr/bin/env bun
/**
 * XMuse GBrain scheduled maintenance daemon:
 * - Every 6h (21600s): `gbrain sweep --once --json` -> maintenance-sweep-latest.json
 * - Every 24h (86400s): `gbrain doctor --alert --json` -> maintenance-doctor-latest.json
 */

import { spawnSync } from "node:child_process";
import { mkdirSync, renameSync, writeFileSync } from "node:fs";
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

export function runMaintenanceCycle({ dataDir, runner, now = () => new Date().toISOString() }) {
  const doctor = runMaintenanceTask({
    taskName: "doctor",
    cliArgs: ["doctor", "--alert", "--json"],
    outputPath: path.join(dataDir, "maintenance-doctor-latest.json"),
    runner,
    now,
  });
  const sweep = runMaintenanceTask({
    taskName: "sweep",
    cliArgs: ["sweep", "--once", "--json"],
    outputPath: path.join(dataDir, "maintenance-sweep-latest.json"),
    runner,
    now,
  });
  return { doctor, sweep };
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
  const dataDir = process.env.GBRAIN_HOME || "/data/gbrain";
  const sweepIntervalMs = envPositiveInt("XMUSE_SWEEP_INTERVAL_SECONDS", DEFAULT_SWEEP_INTERVAL_S) * 1000;
  const doctorIntervalMs = envPositiveInt("XMUSE_DOCTOR_INTERVAL_SECONDS", DEFAULT_DOCTOR_INTERVAL_S) * 1000;
  const once = process.argv.includes("--once");

  const initial = runMaintenanceCycle({ dataDir, runner: defaultRunner });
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
      outputPath: path.join(dataDir, "maintenance-sweep-latest.json"),
      runner: defaultRunner,
    });
    console.log(JSON.stringify({ event: "maintenance.sweep", ok: rec.ok, updated_at: rec.updated_at }));
  }, sweepIntervalMs);

  const doctorTimer = setInterval(() => {
    const rec = runMaintenanceTask({
      taskName: "doctor",
      cliArgs: ["doctor", "--alert", "--json"],
      outputPath: path.join(dataDir, "maintenance-doctor-latest.json"),
      runner: defaultRunner,
    });
    console.log(JSON.stringify({ event: "maintenance.doctor", ok: rec.ok, updated_at: rec.updated_at }));
  }, doctorIntervalMs);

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
