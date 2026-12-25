# XMuse

Self-hosted open-source AI agent platform (MIT) designed for Apple Silicon Mac Mini (`linux/arm64`) via Docker Compose, built as a single composition repository with zero vendored upstream source code.

## Core Architecture (G1-G5)

- **G1 — Agent Microkernel & Knowledge Graph**: Managed MIT forks `zerorone/hermes-agent` (forked from `NousResearch/hermes-agent`) + `zerorone/gbrain` (forked from `garrytan/gbrain`) backed by `PostgreSQL 18 + pgvector 1.0.0` as the single long-term memory writer. Primary UI is the local Web Console, with optional mobile QQ chat via Hermes's official built-in `qqbot` plugin.
- **G2 — Live-Visual Chrome Pool & Human Takeover**: `steel-dev/steel-browser` (`linux/arm64`, Apache-2.0) 5-Cell isolated container pool (`MAX_CONCURRENT_WINDOWS = 5`) driven by `Patchright` and mediated by `xmuse-arbiter` monotonic `epoch` fencing leases.
- **G3 — Zero-Knowledge 3-State Credential Vault**: PostgreSQL AES-256-GCM credential cards enforcing out-of-band 3-state approval (`授权（本次）` / `一次点击永久授权` / `拒绝`), blind login injection, and double redaction so plaintext never enters LLM context.
- **G4 — Unified Fail-Closed Network Egress**: `concord-net/concord` (GPL-3.0-or-later, isolated sidecar container from official prebuilt releases + `SHA256SUMS`), defaulting port `17890` to `MATCH,DIRECT` while dedicating `MAX_EGRESS_SLOTS = 10` Fail-Closed slots (`18001`–`18010`, `REJECT` first, zero `DIRECT`).
- **G5 — Single Composition Repository & Free Dual-Arch CI**: All upstream pins live in `deploy/upstream.lock.json` and are verified on GitHub Actions free native runners (`ubuntu-latest` + `ubuntu-24.04-arm`) with 40-char Action SHAs, `gitleaks`, and proxy subscription URI leak guards.

## Repository Layout

- `deploy/upstream.lock.json`: Single source of truth for all upstream commit SHAs, container image digests, and release `SHA256SUMS`.
- `deploy/docker-compose.yml`: Mac Mini Docker Compose stack (`xmuse-postgres` on `internal: true`, `xmuse-gbrain`, `xmuse-core`, plus reserved `xmuse-browser-net` with `internal: true`).
- `deploy/.env.example`: Local runtime environment template. All persistent state and secrets live strictly outside git under `~/.xmuse/`.
- `docker/hermes-core/Dockerfile`: Pinned `zerorone/hermes-agent` managed-fork runtime image (`python:3.14-slim`).
- `docker/gbrain/Dockerfile`: Pinned `zerorone/gbrain` managed-fork HTTP daemon image (`oven/bun:1.4.4-slim`).
- `scripts/verify_upstream_lock.py`: Zero-dependency verifier for lockfile schema, GPL-3.0/vendor isolation, proxy URI leak guard, Compose network/volume invariants, Dockerfile pin parity, and CI Action SHA pinning.
- `docs/mac-mini-deploy.md`: Apple Silicon Mac Mini deployment guide (OrbStack / Colima+VZ / Lima rootless Docker preflight, writable data directory, VM disk/memory sizing, port conflicts, registry reachability, and LAN SSH forwarding).
- `docs/qq-setup.md`: Optional mobile QQ chat setup guide via Hermes's official built-in `qqbot` plugin.

## Local Verification & Quickstart

```bash
# 1. Verify upstream lockfile, isolation guards, Compose invariants, and CI SHA pins
python3 scripts/verify_upstream_lock.py

# 2. Run verifier unit tests (positive and negative cases)
pytest -q tests/

# 3. Validate Docker Compose schema
docker compose -f deploy/docker-compose.yml config -q

# 4. Prepare local runtime environment (never commit deploy/.env)
cp deploy/.env.example deploy/.env
mkdir -p ~/.xmuse/postgres ~/.xmuse/gbrain ~/.xmuse/hermes
```
