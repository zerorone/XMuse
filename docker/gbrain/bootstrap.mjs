#!/usr/bin/env bun
/**
 * XMuse GBrain container bootstrapper:
 * 1. Applies PostgreSQL migrations idempotently (`gbrain apply-migrations --yes --non-interactive`)
 *    and fails fast if migrations do not succeed.
 * 2. Ensures scoped Bearer tokens exist in physically separated directories:
 *    - writer.token (`read,write`) mounted ONLY into `xmuse-core`
 *    - reader.token (`read`) mounted ONLY into `xmuse-web`
 * 3. Launches `gbrain serve --http --bind 0.0.0.0 --port 3131` and forwards signals.
 */

import { spawn, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export function extractMintedToken(stdout) {
  const text = String(stdout || "");
  for (const line of text.split(/\r?\n/)) {
    const match = line.match(/^\s{2}([A-Za-z0-9._-]{16,})\s*$/);
    if (match) {
      return match[1];
    }
  }
  return "";
}

export function writeFileAtomic(targetPath, content, mode = 0o644) {
  mkdirSync(path.dirname(targetPath), { recursive: true });
  const tmpPath = `${targetPath}.tmp.${process.pid}.${Date.now()}`;
  writeFileSync(tmpPath, content, { encoding: "utf-8", mode });
  chmodSync(tmpPath, mode);
  renameSync(tmpPath, targetPath);
}

export function runBootstrapMigrations(runner) {
  const mig = runner(["apply-migrations", "--yes", "--non-interactive"]);
  if (mig.status !== 0) {
    const detail = (mig.stderr || mig.stdout || "").trim();
    throw new Error(`GBrain apply-migrations failed (exit ${mig.status}): ${detail}`);
  }
  return mig;
}

export function ensureScopedToken({
  runner,
  tokenPath,
  tokenName,
  scopes,
}) {
  if (existsSync(tokenPath) && readFileSync(tokenPath, "utf-8").trim()) {
    return { status: "existing", path: tokenPath };
  }

  let res = runner(["auth", "create", tokenName, "--scopes", scopes]);
  const combined = `${res.stdout || ""}\n${res.stderr || ""}`;
  if (res.status !== 0 && combined.includes("already exists")) {
    runner(["auth", "revoke", tokenName]);
    res = runner(["auth", "create", tokenName, "--scopes", scopes]);
  }
  if (res.status !== 0) {
    throw new Error(
      `Failed to mint GBrain token '${tokenName}': ${(res.stderr || res.stdout || "").trim()}`,
    );
  }

  const token = extractMintedToken(res.stdout);
  if (!token) {
    throw new Error(`Unable to parse minted GBrain token from output for '${tokenName}'`);
  }
  writeFileAtomic(tokenPath, `${token}\n`, 0o644);
  return { status: "minted", path: tokenPath };
}

function runGbrainCliSync(cliArgs) {
  return spawnSync("bun", ["run", "src/cli.ts", ...cliArgs], {
    cwd: process.env.GBRAIN_APP_DIR || "/opt/gbrain",
    env: process.env,
    encoding: "utf-8",
  });
}

function main() {
  const gbrainHome = process.env.GBRAIN_HOME || "/data/gbrain";
  const writerTokenPath =
    process.env.XMUSE_WRITER_TOKEN_PATH || path.join(gbrainHome, "tokens", "writer.token");
  const readerTokenPath =
    process.env.XMUSE_READER_TOKEN_PATH || path.join(gbrainHome, "tokens", "reader.token");

  try {
    runBootstrapMigrations(runGbrainCliSync);
    ensureScopedToken({
      runner: runGbrainCliSync,
      tokenPath: writerTokenPath,
      tokenName: "xmuse-memory-gbrain",
      scopes: "read,write",
    });
    ensureScopedToken({
      runner: runGbrainCliSync,
      tokenPath: readerTokenPath,
      tokenName: "xmuse-web-readonly",
      scopes: "read",
    });
  } catch (err) {
    process.stderr.write(`[xmuse-gbrain] bootstrap failed: ${err.message}\n`);
    process.exit(1);
  }

  const port = process.env.GBRAIN_HTTP_PORT || "3131";
  const bind = process.env.GBRAIN_HTTP_BIND || "0.0.0.0";
  const child = spawn(
    "bun",
    ["run", "src/cli.ts", "serve", "--http", "--bind", bind, "--port", port],
    {
      cwd: process.env.GBRAIN_APP_DIR || "/opt/gbrain",
      env: process.env,
      stdio: "inherit",
    },
  );

  for (const sig of ["SIGINT", "SIGTERM"]) {
    process.on(sig, () => {
      if (!child.killed) {
        child.kill(sig);
      }
    });
  }

  child.on("exit", (code, signal) => {
    if (signal) {
      process.kill(process.pid, signal);
      return;
    }
    process.exit(code ?? 0);
  });
}

const isEntrypoint =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isEntrypoint) {
  main();
}
