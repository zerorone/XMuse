# Apple Silicon Mac Mini 快速部署与运维手册

本手册在 Mac Mini 上用 Docker Compose 拉取原生 `linux/arm64` 预构建镜像，启动 8 个常驻服务，再按需启用 1–5 个 Steel Chrome 窗口。插件及其运行依赖在构建或安装时拉取最新稳定版（`latest`），核心底座仍使用锁定的 SHA 和 Digest。首次部署按第 1–5 节操作，升级与备份见第 6 节。可选 QQ Bot 见 [QQ 配置指南](qq-setup.md)，Telegram Bot 见 [Telegram 配置指南](telegram-setup.md)，QQ Bot 遇到 Fake-IP 拦截时见第 7 节。

除特别标注外，所有命令均在 **macOS 宿主机** 的 Bash 或 Zsh 中执行。示例使用名为 `docker` 的 Lima 实例，数据目录为宿主机 `~/.xmuse`。使用其他实例名或存储路径时，请同步替换挂载、配置和备份路径。

## 1. 支持的容器运行时

- **Lima（`vz` + rootless Docker）** 适合长期运行的无头 Mac Mini。可用系统级 `/Library/LaunchDaemons/` 在重启后拉起实例。下文重点说明家目录挂载、虚拟磁盘和宿主机网络。
- **Colima + VZ** 适合偏好 CLI 的用户。检查实例的磁盘配额与共享目录写权限。
- **OrbStack** 适合有桌面登录的个人 Mac。默认共享宿主机家目录，使用时确认 Docker CLI 指向该运行时。

准备 Git、Python 3、Docker CLI 和支持 `--all-resources` 的 Docker Compose 插件。已有可用 Docker 上下文时直接检查连接。Lima 默认 Docker 模板的宿主机套接字为 `~/.lima/docker/sock/docker.sock`，如需指定它，可在当前终端运行 `export DOCKER_HOST="unix://$HOME/.lima/docker/sock/docker.sock"`。

```bash
docker info --format '{{.OSType}}/{{.Architecture}}'
docker compose version
```

确认服务端是 Linux ARM64（架构名也可显示为 `aarch64`）。

## 2. 部署前实机预检清单

### 2.1 数据目录与 Lima 可写挂载

先在 macOS 一次建齐 Compose 使用的 19 个持久化子目录，包含 5 个独立浏览器 Profile。`vault-key` 目录权限设为 `0700`，首次启动时 Token Proxy 会在其中生成权限为 `0600` 的 `vault-master.key`。

```bash
mkdir -p ~/.xmuse/{postgres,gbrain,gbrain-writer-token,gbrain-reader-token,gbrain-status} \
  ~/.xmuse/{hermes,api-auth,vault-key,vault-caller-token,vault-admin-token} \
  ~/.xmuse/{arbiter,arbiter-token,concord,concord-secret} \
  ~/.xmuse/browser-profiles/cell-{01,02,03,04,05}
chmod 700 ~/.xmuse/vault-key
printf 'XMUSE_DATA_DIR=%s/.xmuse\n' "$HOME"
```

**把最后一行输出的绝对路径写进 `deploy/.env`**，例如 `XMUSE_DATA_DIR=/Users/<user>/.xmuse`，将 `<user>` 换成实际用户名。进入 `limactl shell docker` 后，`~` 指向 Linux guest 家目录。即使从 guest 执行 Compose，也必须使用挂载后的 macOS 绝对路径，才能读写同一份数据库、主密钥和浏览器 Profile。

Lima 默认模板通常将 macOS 家目录以只读方式挂载。用宿主机终端检查挂载和目标目录的写权限。

```bash
limactl shell docker -- mount | grep -E 'virtiofs|9p|sshfs'
limactl shell docker -- test -w "$HOME/.xmuse"
```

如果家目录是 `ro` 且 `~/.xmuse` 没有可写挂载，先安排停机窗口，执行 `limactl stop docker`，在 `~/.lima/docker/lima.yaml` 的现有 `mounts` 列表中合并以下配置。保留其他挂载，只给 `~/.xmuse` 开写权限。

```yaml
mounts:
  - location: "~"
    writable: false
  - location: "~/.xmuse"
    writable: true
```

```bash
limactl start docker
limactl shell docker -- test -w "$HOME/.xmuse"
```

`test -w` 返回 `0` 表示 guest 可写。若临时把数据放在虚拟机内，可在 guest 的可写目录下建齐同样的子目录，`XMUSE_DATA_DIR` 填对应的 guest 绝对路径。此时数据占用 VM 磁盘，备份也须从 VM 内取出。

### 2.2 虚拟机磁盘与内存余量

macOS SSD 与虚拟机根分区的可用空间各有上限。Lima 用户可直接检查 VM 内部余量。

```bash
limactl shell docker -- df -h /
limactl shell docker -- free -h
docker system df
```

- **磁盘**。拉取镜像前建议 VM 至少留有 15–20 GiB 可用空间。使用率接近 90% 时先核对占用或扩容。rootless Docker 的日志轮转可在 guest 的 `~/.config/docker/daemon.json` 配置，使用 `json-file` 驱动，`log-opts` 下设 `max-size` 为 `"50m"`、`max-file` 为 `"3"`。
- **PostgreSQL 18**。锁定镜像 `pgvector/pgvector:1.0.0-pg18` 使用版本化 `PGDATA=/var/lib/postgresql/18/docker`。Compose 将宿主机 `postgres` 子目录挂到 `/var/lib/postgresql`，请保留这一层级，避免沿用 PG 17 的 `/var/lib/postgresql/data` 挂载。
- **内存**。16 GB Mac Mini 若与其他服务共享约 10 GiB 的 VM 内存，建议先启动两个 Chrome Cell，再用 `docker stats --no-stream` 查看占用，按需增加到最多 5 个窗口。

### 2.3 宿主机端口冲突检查

`xmuse-web` 默认只绑定 `127.0.0.1:8080`。以下命令有监听记录时，在 `deploy/.env` 选用空闲端口，例如 `XMUSE_WEB_PORT=18090`。

```bash
lsof -nP -iTCP:8080 -sTCP:LISTEN
lsof -nP -iTCP:18090 -sTCP:LISTEN
```

无监听时 `lsof` 无输出并返回 `1`。Concord 的 `17890`、`18001`–`18010` 和控制口 `9090` 仅供容器内网使用，宿主机只需为 Web 留出端口。

### 2.4 镜像仓库与 Git 连通性

宿主机需要访问 GitHub。Docker daemon 需要访问 GHCR 上的 `ghcr.io/zerorone/xmuse-core`、`xmuse-gbrain`、`xmuse-concord` 和 `ghcr.io/steel-dev/steel-browser`，以及 Docker Hub 上的 `pgvector/pgvector`。使用 Lima 时，从 VM 检查两个镜像仓库。

```bash
git ls-remote https://github.com/zerorone/XMuse.git refs/heads/dev
limactl shell docker -- curl -sS -o /dev/null -w 'ghcr=%{http_code}\n' --max-time 8 https://ghcr.io/v2/
limactl shell docker -- curl -sS -o /dev/null -w 'dockerhub=%{http_code}\n' --max-time 8 https://registry-1.docker.io/v2/
```

`401` 表示仓库已响应鉴权挑战。若 Docker Hub 超时，可为 rootless Docker daemon 配置可用的代理或镜像源，也可在可联网的机器上按锁定 Digest 拉取 `linux/arm64` 镜像，经 `docker save`、SSH 和 `docker load` 导入目标机。导入后须确认 Docker 能按 Compose 中的完整 Digest 找到镜像，再按第 3 节的缓存方案启动。[上游版本锁](../deploy/upstream.lock.json)

### 2.5 局域网访问 Web 控制台

在 Mac Mini 本机使用 `http://127.0.0.1:8080` 或实际配置的端口。若从另一台机器访问，可在那台机器上建立 SSH 本地转发。以下示例将本机 `18090` 转发至 Mac Mini 的 `18090`，请替换 SSH 用户与主机名。远端使用默认 Web 端口时，将转发目标改为 `127.0.0.1:8080`。

```bash
ssh -N -L 18090:127.0.0.1:18090 user@mac-mini.local
```

保持 SSH 连接，在客户端打开 `http://127.0.0.1:18090`。也可复用已有访问控制的 HTTPS 反向代理（如 Caddy），将流量转至 Web 回环端口，支持 WebSocket 升级以传输浏览器实时画面。

## 3. 首次部署

### 3.1 配置本地环境

在 macOS 上克隆 `dev`，以下所有 Compose 命令均在仓库根目录执行。已有仓库时直接进入根目录，保留现有 `deploy/.env`。

```bash
git clone -b dev https://github.com/zerorone/XMuse.git
cd XMuse
test -f deploy/.env || cp deploy/.env.example deploy/.env
chmod 600 deploy/.env
vi deploy/.env
```

**严禁提交 `deploy/.env`、真实凭据或订阅。** 对照下表编辑模板。当前终端里同名的已导出环境变量会优先于 `deploy/.env` 生效。

| 变量 | 首次启动前的设置 |
| --- | --- |
| `XMUSE_DATA_DIR` | 使用第 2.1 节打印的 macOS 绝对路径。 |
| `XMUSE_WEB_PORT` | 使用第 2.3 节确认空闲的端口，默认 `8080`。 |
| `POSTGRES_PASSWORD` | 首次建库前替换占位值。可用 `openssl rand -hex 32` 在本地生成，十六进制字符适合直接嵌入数据库连接串。 |
| `OPENAI_API_KEY` | 填写实际使用的 OpenAI 或兼容服务密钥。使用 Anthropic 时配置 `ANTHROPIC_API_KEY`。 |
| `OPENAI_BASE_URL` | 使用中继时填写完整 API 基地址，由 Core、GBrain 和维护服务共用。 |
| `API_SERVER_KEY`、内部令牌及 `CONCORD_RPC_SECRET` | 首次部署可留空，服务会生成并持久化。 |

### 3.2 使用 Mac Mini 上的 OpenAI 兼容中继（可选）

本次实测的 Lima `vz` 网络中，容器通过 `192.168.5.2` 访问 macOS 宿主机。将下例中的 `<port>` 替换为中继监听端口，填入 `deploy/.env`，同时填写对应的 `OPENAI_API_KEY`。

```dotenv
OPENAI_BASE_URL=http://192.168.5.2:<port>/v1
```

请确认中继允许来自 Lima 的连接。容器内的 `127.0.0.1` 指向容器自身，`host.docker.internal` 在这套 Lima 配置下无法解析到宿主机。使用自定义 Lima 网络时，按实际宿主机网关地址替换 `192.168.5.2`。

### 3.3 拉取镜像并启动 8 个常驻服务

```bash
python3 scripts/verify_upstream_lock.py
docker compose -f deploy/docker-compose.yml config -q
docker compose -f deploy/docker-compose.yml pull && docker compose -f deploy/docker-compose.yml up -d
docker compose -f deploy/docker-compose.yml ps
```

首次启动会建库、初始化 GBrain、生成服务令牌与 Vault 主密钥，并在 `~/.xmuse/hermes/config.yaml` 写入初始配置。等待 `xmuse-web` 就绪后再执行健康检查。

仅当 Docker Hub 不可达且已缓存锁定的 PostgreSQL 镜像时，可用下列命令替代上面的 `pull` 和 `up`。第一条命令应能输出镜像 ID。其余服务复用三个 GHCR 镜像。

```bash
docker image inspect --format '{{.Id}}' "$(docker compose -f deploy/docker-compose.yml config --images xmuse-postgres)" &&
  docker compose -f deploy/docker-compose.yml pull xmuse-core xmuse-gbrain xmuse-concord &&
  docker compose -f deploy/docker-compose.yml up -d --no-build --pull never
```

## 4. 首次启动后的五项快速验收

从已发布的 Web 端口得到实际访问地址。下面的命令同时适用于 `8080` 和自定义端口，无需把 `deploy/.env` 加载进终端。

```bash
xmuse_base="http://$(docker compose -f deploy/docker-compose.yml port xmuse-web 8080)"
curl -fsS -w '\nHTTP %{http_code}\n' "$xmuse_base/health"
curl -fsS -w '\nHTTP %{http_code}\n' "$xmuse_base/api/memory/health"
curl -fsS -w '\nHTTP %{http_code}\n' "$xmuse_base/api/vault/health"
curl -fsS -w '\nHTTP %{http_code}\n' "$xmuse_base/api/browser/health"
curl -fsS -w '\nHTTP %{http_code}\n' "$xmuse_base/api/egress/health"
```

五次请求均应返回 HTTP `200`。按顺序检查响应内容。

| 检查对象 | 预期结果 |
| --- | --- |
| Web | `service` 为 `xmuse-web`，`status` 为 `ok`。 |
| GBrain | `healthy` 为 `true`，`maintenance` 可查看 `sweep` 与 `doctor` 的最近报告。 |
| 凭据保险箱 | `status` 为 `ok`，`cards_count` 是当前卡片数。 |
| Arbiter | `max_concurrent_windows` 为 `5`。尚未打开窗口时 `active_count` 为 `0`。 |
| Concord | `concord_online` 为 `true`，`max_egress_slots` 为 `10`，`default_egress_port` 为 `17890`。 |

在浏览器打开 `xmuse_base` 对应的地址，新建对话并发送一条消息，确认模型回复。通过「记忆召回」检查 GBrain 检索。浏览器健康接口检查的是仲裁服务，下一节用于实际验证窗口、画面和出口。

## 5. 按需启用浏览器池与网络出口

### 5.1 选择启动的窗口数

16 GB 机型可先启动 `cell-01`、`cell-02` 对应的两个容器。

```bash
docker compose -f deploy/docker-compose.yml --profile browser pull xmuse-chrome-01 xmuse-chrome-02
docker compose -f deploy/docker-compose.yml --profile browser up -d xmuse-chrome-01 xmuse-chrome-02
docker compose -f deploy/docker-compose.yml --profile browser ps
```

需要全部 5 个窗口时，启用整个 `browser` profile。

```bash
docker compose -f deploy/docker-compose.yml --profile browser pull
docker compose -f deploy/docker-compose.yml --profile browser up -d
```

### 5.2 为每个窗口选节点

1. 打开 Web 控制台的「网络出口」，粘贴外部 Clash/FlClash 订阅的 YAML **内容**，其中应包含 `proxies` 列表。点击「校验并应用订阅」，确认可用节点数。订阅保存在 `~/.xmuse/concord`。
2. 为 `slot-01`、`slot-02` 分别选择节点，点击各自的「探测 IP」。`cell-01` 至 `cell-05` 默认对应槽位 1–5（`18001`–`18005`），6–10 可供应用使用或备用。切换节点会定向清理旧连接，无需重载网关。
3. 打开「实时浏览器」，点击对应的空闲槽位或「新建窗口」，加载网页，确认 CDP Screencast 实时画面。默认是围观只读，点击「一键接管」后可操作页面，点击「交还 Agent」恢复只读。接管与交还都会递增 `epoch`。盲填凭据尚未提交时，画面显示遮罩并禁止截图。

`17890` 默认走 `MATCH,DIRECT`。`18001`–`18010` 均为 Fail-Closed 槽位，初始选择和节点被移除后的回退值均为 `REJECT`。Chrome 仅连接 `internal: true` 的内部网络，槽位拒绝连接时无法直连公网。

## 6. 日常升级与备份

### 6.1 升级 `dev`

在仓库根目录更新配置与三个 GHCR 预构建镜像。建议升级前先按第 6.2 节备份。

```bash
git pull && docker compose -f deploy/docker-compose.yml pull && docker compose -f deploy/docker-compose.yml up -d
docker compose -f deploy/docker-compose.yml ps
```

若启用了 Chrome，按第 5.1 节用原来的窗口数重新拉取并启动，再复查第 4 节的五项接口。修改 `deploy/.env` 后也用 `docker compose -f deploy/docker-compose.yml up -d` 让 Compose 应用环境变量变更。

### 6.2 停机备份

以下命令适用于数据保存在宿主机 `~/.xmuse` 的部署。先停止全部服务，让 PostgreSQL 与浏览器 Profile 落盘，再将数据目录和 `deploy/.env` 打包到仓库外。备份含 Vault 主密钥、令牌与订阅，须保存在受保护的位置。恢复加密卡片需要数据库和对应的 `vault-key/vault-master.key`。

```bash
(
  set -e
  umask 077
  mkdir -p "$HOME/xmuse-backups"
  xmuse_archive="$HOME/xmuse-backups/xmuse-$(date +%Y%m%d-%H%M%S).tar.gz"
  xmuse_running="$(docker compose -f deploy/docker-compose.yml --profile browser ps --services --status running)"
  if [ -n "$xmuse_running" ]; then
    trap 'printf "%s\n" "$xmuse_running" | xargs docker compose -f deploy/docker-compose.yml --profile browser start' EXIT
    docker compose -f deploy/docker-compose.yml --profile browser stop -t 60
  fi
  tar -czf "$xmuse_archive" -C "$PWD" deploy/.env -C "$HOME" .xmuse
  tar -tzf "$xmuse_archive" >/dev/null
  printf '%s\n' "$xmuse_archive"
)
```

归档完成后会打印文件名。子 Shell 退出时会尝试重新启动备份前运行中的服务和 Chrome 容器，即使打包失败也会执行。随后复查服务健康状态。

## 7. 常见问题与排错

### 7.1 FlClash/Clash TUN Fake-IP 导致 QQ Bot 出站失败

Mac Mini 宿主机启用 FlClash/Clash 的 TUN Fake-IP 模式时，DNS 可能为 `bots.qq.com` 返回 `198.18.0.0/15` 内的合成地址。若 `xmuse-core` 日志出现 `SSRFConnectionBlocked: bots.qq.com -> 198.18.x.x`，先确认该网段确由本机代理使用，再在 `~/.xmuse/hermes/config.yaml` 中配置 `security.fake_ip_ranges`。已有 `security` 段时将字段合并到同一段。

```yaml
security:
  fake_ip_ranges: ["198.18.0.0/15"]
```

Hermes 会在进程内缓存这项设置。重启 Core 后用手机 QQ 发一条消息验证连接。该配置仅声明代理使用的 Fake-IP 段，保留云元数据和真实内网地址的 SSRF 防护。[QQ 配置与首次配对](qq-setup.md)

```bash
docker compose -f deploy/docker-compose.yml restart xmuse-core
```

### 7.2 定位启动与访问故障

```bash
docker compose -f deploy/docker-compose.yml --profile browser ps -a
docker compose -f deploy/docker-compose.yml logs --tail=80 xmuse-web xmuse-core
docker compose -f deploy/docker-compose.yml logs --tail=80 xmuse-postgres xmuse-gbrain xmuse-gbrain-maintenance
docker compose -f deploy/docker-compose.yml logs --tail=80 xmuse-token-proxy xmuse-arbiter xmuse-concord
docker compose -f deploy/docker-compose.yml --profile browser logs --tail=80 xmuse-chrome-01
```

| 现象 | 核对项 |
| --- | --- |
| 日志出现 `Permission denied` 或 `Read-only file system` | 检查第 2.1 节的绝对路径和可写挂载。用 `ls -ld ~/.xmuse/vault-key` 和 `ls -l ~/.xmuse/vault-key/vault-master.key` 检查目录 `0700` 与文件 `0600` 权限。 |
| Web 打不开 | 用 `docker compose -f deploy/docker-compose.yml port xmuse-web 8080` 查看实际绑定，核对端口冲突与 SSH 转发目标。 |
| Web 可访问但对话失败 | 核对模型密钥、中继的 `/v1` 地址和监听端口。确认 `xmuse-core` 读取了更新后的环境变量。 |
| 无法新建窗口或没有实时画面 | 确认相应 Chrome 容器处于 `healthy`，并检查反向代理能否转发 WebSocket。 |
| 窗口可见但无法访问外网 | 在「网络出口」检查对应槽位的节点和「探测 IP」结果。节点被删除时需重新选择。 |
