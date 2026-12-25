# Apple Silicon Mac Mini 部署指南

本文档面向在局域网 Apple Silicon Mac Mini 上以原生 `linux/arm64` Docker Compose 部署 XMuse 的场景，覆盖 OrbStack、Colima+VZ 以及 **Lima (`vz` + rootless Docker)** 三类常见容器运行时，并列出部署前必须核对的宿主机与虚拟机前置条件。

## 1. 支持的容器运行时

- **Lima (`vz` + rootless Docker)**（**推荐用于 24/7 无桌面自动登录的 Headless Mac Mini 服务器**：纯 CLI 架构，可通过系统级 `/Library/LaunchDaemons/` 在断电重启后免登录自动拉起全部容器；部署前需重点核对下方第 2 节中的只读家目录挂载与虚拟磁盘剩余空间）
- **Colima + VZ**（基于 Lima 的轻量 CLI 封装，同样支持 `LaunchDaemon` 无头自启，需确认磁盘配额与挂载权限）
- **OrbStack**（推荐用于有桌面登录的个人 Mac 开发机：开箱即用、默认支持宿主机家目录可写挂载且 virtiofs 文件性能最佳；但官方不支持无桌面登录的 `LaunchDaemon` 自启）

## 2. 部署前实机预检清单

在目标 Mac Mini 上执行 `docker compose up -d` 之前，请逐项确认以下 5 项条件：

### 2.1 Lima 家目录只读挂载（`XMUSE_DATA_DIR` 可写性）

XMuse 将全部运行态数据与密钥外置到 `${XMUSE_DATA_DIR:-~/.xmuse}`（PostgreSQL 数据目录、GBrain 索引、Hermes 状态、Vault 主密钥及内部 Token），严禁提交进 Git 仓库。

在使用 **Lima** 时，默认模板通常仅以 **只读 (`ro`)** 方式挂载宿主机 `~`：

```bash
# 在目标 Mac Mini 检查 Lima 挂载权限
limactl shell docker -- mount | grep -E 'virtiofs|9p|sshfs'
```

如果输出显示家目录为 `(ro,...)`，容器启动后会因无法写入 `~/.xmuse` 而失败。二选一解决：

1. **推荐（持久化到 macOS 宿主机目录）**：编辑 `~/.lima/<instance>/lima.yaml`，为 `~/.xmuse` 单独增加可写挂载（不要把整个 `~` 设为可写），然后重启 Lima 实例：
   ```yaml
   mounts:
     - location: "~"
     - location: "~/.xmuse"
       writable: true
   ```
   宿主机预先创建目录并收紧密钥目录权限：
   ```bash
   mkdir -p ~/.xmuse/postgres ~/.xmuse/gbrain ~/.xmuse/hermes ~/.xmuse/vault-key
   chmod 700 ~/.xmuse/vault-key
   ```
2. **临时/免重启 Lima 方案**：将 `deploy/.env` 中的 `XMUSE_DATA_DIR` 指向 Lima VM 内部的可写路径（例如 `/home/<guest-user>/xmuse-data`），并在 VM 内创建对应子目录（`vault-key` 权限 `0700`）。注意该路径位于 Lima 虚拟磁盘内，请做好定期备份并确保虚拟磁盘有足够余量。

### 2.2 虚拟机磁盘与内存余量

- **磁盘空间**：Lima / Colima 使用固定上限的虚拟磁盘，宿主机 macOS SSD 剩余空间大不代表 VM 内部空间充足。请检查 VM 根分区余量：
  ```bash
  limactl shell docker -- df -h /
  ```
  建议保留至少 **15–20 GiB** 可用空间后再拉取镜像（`pgvector/pgvector:1.0.0-pg18`、`xmuse-core`、`xmuse-gbrain`、`steel-browser`、`xmuse-concord`）。若使用率接近 90%，先清理无用旧容器/镜像与构建缓存（或扩容虚拟磁盘）；同时建议在 Docker daemon 配置（rootless Docker 为 `~/.config/docker/daemon.json`）开启 `json-file` 日志轮转（例如 `max-size: "50m"`、`max-file: "3"`），避免一次性备份或常驻容器日志撑爆 VM 磁盘。
- **PostgreSQL 18 数据目录挂载规范**：XMuse 锁定官方 `pgvector/pgvector:1.0.0-pg18`（Debian 13 Trixie）。PostgreSQL 18+ 官方镜像将默认 `PGDATA` 改为版本化路径 `/var/lib/postgresql/18/docker` 并将 `VOLUME` 定义在 `/var/lib/postgresql`；`deploy/docker-compose.yml` 已对应挂载 `${XMUSE_DATA_DIR:-~/.xmuse}/postgres:/var/lib/postgresql`，请勿手工改回 PG 17 及以前的 `/var/lib/postgresql/data`（会导致 PG 18 启动失败）。
- **内存预算**：16 GB Mac Mini 若与其它常驻容器共享 10 GiB 左右 VM 内存：
  - 检查 VM 当前可用内存：`limactl shell docker -- free -h`
  - Phase 1–2（PostgreSQL + GBrain + Hermes + Token Proxy + Web）日常内存占用较低，可平稳共存；
  - 启用 Phase 3 浏览器池（`MAX_CONCURRENT_WINDOWS = 5`）时，请结合既有容器占用控制同时活跃的 Chrome Cell 数量或适当调高 VM 内存配额。

### 2.3 宿主机端口冲突检查

- `xmuse-web` 默认绑定 `127.0.0.1:${XMUSE_WEB_PORT:-8080}:8080`。如果目标 Mac Mini 上 `8080` 已被其他服务占用，必须在 `deploy/.env` 中覆盖为一个空闲端口（例如 `XMUSE_WEB_PORT=18090`）：
  ```bash
  lsof -nP -iTCP:8080 -sTCP:LISTEN
  ```
- Concord 出口槽位默认规划端口为 `17890`（直连默认口）与 `18001`–`18010`（10 路 Fail-Closed 槽位），均仅暴露在容器内网或按需绑定本机回环；部署前确认与宿主机现有监听端口无冲突。

### 2.4 镜像仓库与 Git 连通性

XMuse 依赖两类远端镜像源：

- **GHCR (`ghcr.io`)**：`ghcr.io/zerorone/xmuse-core`、`ghcr.io/zerorone/xmuse-gbrain`、`ghcr.io/steel-dev/steel-browser`
- **Docker Hub (`registry-1.docker.io`)**：`pgvector/pgvector:1.0.0-pg18@sha256:<pinned-digest>`（见 `deploy/upstream.lock.json`）

在目标机（或 Lima VM 内）执行预检：

```bash
curl -sS -o /dev/null -w "ghcr=%{http_code}\n" --max-time 8 https://ghcr.io/v2/
curl -sS -o /dev/null -w "dockerhub=%{http_code}\n" --max-time 8 https://registry-1.docker.io/v2/
```

如果 `ghcr.io` 返回 `401`（正常鉴权挑战）而 `registry-1.docker.io` 超时，且本机尚未缓存与 `deploy/upstream.lock.json` 一致的 `pgvector/pgvector:1.0.0-pg18` Digest，可通过以下任一方式解决：

1. 为 Docker daemon（rootless Docker 位于 `~/.config/docker/daemon.json` 或 systemd user drop-in）配置可用的代理或镜像源；
2. 在可访问 Docker Hub 的开发机拉取锁定 Digest 镜像（`--platform linux/arm64`）后，通过 `docker save` / `ssh` / `docker load` 导入目标机。

### 2.5 局域网访问 Web 控制台

为防止未授权局域网直连，`deploy/docker-compose.yml` 强制将 `xmuse-web` 绑定在 `127.0.0.1:${XMUSE_WEB_PORT}`。从局域网另一台电脑访问时，推荐两种安全方式：

1. **SSH 本地端口转发（零额外配置）**：
   ```bash
   ssh -N -L 18090:127.0.0.1:18090 <user>@<mac-mini-host>
   ```
   然后在开发机浏览器打开 `http://127.0.0.1:18090`。
2. **复用 Mac Mini 既有 HTTPS 反向代理**（如 Caddy）：将局域网 TLS 入口反代至 `127.0.0.1:${XMUSE_WEB_PORT}`，并保持访问控制策略。

## 3. 标准部署步骤

```bash
# 1. 拉取仓库（开发阶段跟踪 dev 分支）
git clone -b dev https://github.com/zerorone/XMuse.git
cd XMuse

# 2. 生成本地环境配置（严禁提交 deploy/.env）
cp deploy/.env.example deploy/.env
# 编辑 deploy/.env：设置强随机 POSTGRES_PASSWORD、LLM API Key、空闲 XMUSE_WEB_PORT 及可写 XMUSE_DATA_DIR

# 3. 校验 Compose 配置与上游锁文件
python3 scripts/verify_upstream_lock.py
docker compose -f deploy/docker-compose.yml config -q

# 4. 启动服务栈并检查健康状态
docker compose -f deploy/docker-compose.yml pull
docker compose -f deploy/docker-compose.yml up -d
docker compose -f deploy/docker-compose.yml ps
```
