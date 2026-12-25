# XMuse

XMuse 是面向个人自托管的开源 AI 代理发行版。你可以在本地 Web 控制台与 Hermes 对话、检索长期记忆、审批凭据使用，也可以实时观看和接管代理操作的 Chrome 窗口。项目面向 1–5 人使用的单机环境，MVP 的 7 个分片（Ticket 01–07）已完成 Apple Silicon Mac Mini 实机验收。

[Mac Mini 快速部署与运维](docs/mac-mini-deploy.md) · [手机 QQ 对话与推送](docs/qq-setup.md) · [Telegram Bot 接入](docs/telegram-setup.md)

## 五大核心能力（G1–G5）

| 使用目标 | 工程实现 | 如何验证 |
| --- | --- | --- |
| G1 对话与长期记忆 | 自管 MIT Fork `zerorone/hermes-agent` 与 `zerorone/gbrain`，由 GBrain 单写者将长期记忆存入 PostgreSQL 18 + pgvector 1.0.0。主入口是 Web，可选 Hermes 官方 `qqbot` 手机 QQ 对话、`telegram` Telegram Bot 和 Gmail XOAUTH2 邮箱；另内置 `xmuse-web-research` 原生多源研究插件（保留默认 `web_search` 不变，支持 RRF 融合与可插拔决策模型）。插件及插件运行依赖安装时拉取最新稳定版（`latest`）。 | 在「记忆召回」检索已写入的内容。 |
| G2 观看和接管浏览器 | Steel Chrome 5-Cell 独立容器池，Patchright 驱动。`xmuse-arbiter` 用单调递增的 `epoch` 仲裁控制权，自托管 CDP Screencast 实时画面。 | 从围观只读切到「一键接管」，操作后「交还 Agent」。 |
| G3 控制凭据使用 | Muse 式凭据卡片保险库用 AES-256-GCM 加密账号密码、API Token 和 OAuth 凭据，所有类型均受带外三态审批约束。 | 在「凭据保险箱」审批请求、查看审计记录或撤销永久授权。 |
| G4 为窗口选出口 | Concord 独立 GPL-3.0 sidecar 提供默认直连和 10 个 Fail-Closed 出口槽位。Chrome 只能经内部网络访问网关。 | 在「网络出口」为槽位选节点并探测 IP，切回 `REJECT` 后访问应被阻断。 |
| G5 拉取预构建镜像 | 单主仓组合发布，零上游源码拷入。GitHub Actions 在公开仓库的免费原生 runner 上为 `linux/amd64` 和 `linux/arm64` 执行 CI，推送 `dev` 后发布 GHCR 多架构镜像。 | 用 `docker compose` 拉取本机架构的镜像，检查服务健康状态。 |

## 5 分钟快速启动

准备 Git、Docker 和 Docker Compose 插件。以下命令在宿主机的 Bash 或 Zsh 中运行。Lima 用户先按部署手册配置 `~/.xmuse` 可写挂载。XMuse 从 GHCR 拉取预构建镜像，PostgreSQL 从 Docker Hub 拉取，整个流程无需本机编译。

### 1. 克隆仓库，建齐持久化目录

```bash
git clone -b dev https://github.com/zerorone/XMuse.git
cd XMuse
mkdir -p ~/.xmuse/{postgres,gbrain,gbrain-writer-token,gbrain-reader-token,gbrain-status} \
  ~/.xmuse/{hermes,api-auth,vault-key,vault-caller-token,vault-admin-token} \
  ~/.xmuse/{arbiter,arbiter-token,concord,concord-secret} \
  ~/.xmuse/browser-profiles/cell-{01,02,03,04,05}
chmod 700 ~/.xmuse/vault-key
test -f deploy/.env || cp deploy/.env.example deploy/.env
chmod 600 deploy/.env
```

### 2. 编辑 `deploy/.env`

**严禁提交 `deploy/.env`、凭据或订阅内容。** 在首次启动前填好以下配置，内部服务令牌可留空，由服务自动生成。

| 变量 | 填写方式 |
| --- | --- |
| `XMUSE_DATA_DIR` | 填上一步创建的宿主机绝对路径，例如 `/Users/<user>/.xmuse`。换成实际用户名。 |
| `XMUSE_WEB_PORT` | 默认 `8080`，端口已占用时可改为 `18090`。 |
| `POSTGRES_PASSWORD` | 替换模板占位值。可用 `openssl rand -hex 32` 生成适合数据库连接串的随机密码。 |
| `OPENAI_API_KEY` | 填入模型服务的密钥。Hermes 也支持通过 `ANTHROPIC_API_KEY` 配置 Anthropic。 |
| `OPENAI_BASE_URL` | 使用 OpenAI 兼容中继时填入容器可达的 API 基地址，通常以 `/v1` 结尾。`xmuse-core` 和 GBrain 共用这项设置。 |

### 3. 拉取并启动服务

```bash
docker compose -f deploy/docker-compose.yml config -q
docker compose -f deploy/docker-compose.yml pull && docker compose -f deploy/docker-compose.yml up -d
docker compose -f deploy/docker-compose.yml ps
```

默认启动 8 个常驻服务。需要实时浏览器时，下面的命令先启用两个 Chrome Cell。要启用全部 5 个，分别去掉两条命令末尾的服务名。

```bash
docker compose -f deploy/docker-compose.yml --profile browser pull xmuse-chrome-01 xmuse-chrome-02
docker compose -f deploy/docker-compose.yml --profile browser up -d xmuse-chrome-01 xmuse-chrome-02
```

### 4. 打开 Web 控制台

访问 `http://127.0.0.1:${XMUSE_WEB_PORT:-8080}`，默认地址为 `http://127.0.0.1:8080`。如果改过端口，使用 `deploy/.env` 中的实际值。

| 面板 | 初次使用 |
| --- | --- |
| 对话 | 新建对话，发送消息，确认模型返回回复。 |
| 记忆召回 | 检查 GBrain 健康状态，按关键词检索长期记忆。 |
| 凭据保险箱 | 为指定 Origin 创建卡片并处理授权请求。使用 Gmail 时可选择「填入 Gmail OAuth 预设」。 |
| 网络出口 | 粘贴含 `proxies` 列表的 Clash/FlClash YAML，点击「校验并应用订阅」，为所需的 Concord 槽位选择节点并「探测 IP」。 |
| 实时浏览器 | 点击「新建窗口」查看 5-Cell 实时画面。访问外网前先为对应槽位选好节点，`cell-01` 至 `cell-05` 默认依次使用槽位 1–5。 |

## 服务拓扑

Compose 仅将 `xmuse-web` 的 `8080` 映射到宿主机回环地址。下表的服务间端口均在容器网络内使用。

| Compose 服务 | 职责与连接 |
| --- | --- |
| `xmuse-postgres` | PostgreSQL 18 + pgvector 1.0.0，向 GBrain 与凭据保险库提供数据库（`5432`）。 |
| `xmuse-gbrain` | 运行 `gbrain serve --http`（`3131`），为 Core 签发读写令牌，为 Web 签发只读令牌。 |
| `xmuse-gbrain-maintenance` | 复用 GBrain 镜像，默认每 6 小时运行 `sweep`，每 24 小时运行 `doctor`，将状态写入 `gbrain-status` 供 Web 读取。 |
| `xmuse-concord` | 提供默认出口、10 个专用出口和内网 JSON-RPC 控制接口（`9090`）。 |
| `xmuse-token-proxy` | 独占 Vault 主密钥挂载，处理卡片、审批、凭据注入和 OAuth 令牌刷新（`8650`）。 |
| `xmuse-arbiter` | 管理窗口租约、CDP 实时画面与输入转发（`8660`），连接各 Steel Chrome 容器。 |
| `xmuse-core` | 运行 Hermes Gateway（API `8642`），通过插件调用 GBrain、Token Proxy、Arbiter、Concord 与 `xmuse-web-research` 多源检索，承接可选 QQ、Telegram 与邮箱会话。插件运行依赖安装最新稳定版。 |
| `xmuse-web` | 提供控制台，同源代理对话、记忆检索、审批、浏览器画面和出口管理请求。 |
| `xmuse-chrome-01` 至 `xmuse-chrome-05` | 按需启用 `--profile browser`。每个 Cell 独占一个 Chrome 实例、一个持久化 Profile 和对应的出口槽位。 |

## 六条架构红线（I1–I6）

1. **I1 记忆单写者**。关闭 Hermes 内置可变记忆。长期记忆仅由 `xmuse-memory-gbrain` 的 `MemoryProvider` 经 GBrain HTTP 服务写入，Web 只读，禁止裸 MCP 写入。
2. **I2 凭据零明文外泄**。全卡片读取受 `授权（本次）` / `一次点击永久授权` / `拒绝` 三态审批控制。永久授权可撤销，未获授权的无人值守任务默认拒绝。`transform_tool_result` 二次脱敏，凭据明文永不进入 LLM 上下文、工具返回或日志。
3. **I3 人机共控**。`MAX_CONCURRENT_WINDOWS = 5`。画面经 Arbiter 转发，默认围观只读（`interactive=false`）。人工接管时 `epoch` 递增，立即阻断 Agent 的 CDP 操作和截图。凭据盲填未提交期间禁止原始截图，实时帧加遮罩。
4. **I4 出口隔离**。`17890` 默认 `MATCH,DIRECT`。`MAX_EGRESS_SLOTS = 10`，`18001`–`18010` 的选择组首项为 `REJECT`、零 `DIRECT`，回退规则为 `otherwise: REJECT`。订阅不能覆盖 `inbounds` 或 `system`。通过内网 JSON-RPC 零重载切换节点，并定向清理该槽位的旧连接。
5. **I5 Chrome 物理禁直出**。5 个 Cell 只接入 `xmuse-internal`（`internal: true`），无默认公网网关。未选节点时对应槽位拒绝连接。
6. **I6 核心底座锁定与开源合规**。核心底座 `hermes_agent`、`gbrain`、`steel_browser`、`concord`、`postgres_pgvector` 按 Commit SHA、镜像 Digest 或发布包 SHA256 锁定。插件及其运行依赖不锁具体版本，构建和安装时拉取最新稳定版（`latest`）。CI 将 GitHub Actions 固定到 40 位 SHA，运行 `gitleaks` 与代理订阅 URI 扫描。

## 仓库目录

| 路径 | 内容 |
| --- | --- |
| [deploy/](deploy/) | Compose 服务定义、`.env.example` 和上游版本锁。 |
| [config/hermes/](config/hermes/) | 首次启动时生成 Hermes 配置的模板。 |
| [plugins/](plugins/) | GBrain 记忆、Vault 卡片、浏览器、Concord 出口与多源网页研究（`xmuse-web-research`）插件。 |
| [services/](services/) | Token Proxy 与浏览器 Arbiter 服务。 |
| [web/](web/) | Web 控制台前端与同源代理。 |
| [docker/](docker/) | Core、GBrain 与 Concord sidecar 镜像定义及启动脚本。 |
| [migrations/](migrations/) | PostgreSQL 凭据保险库表结构迁移。 |
| [scripts/](scripts/) 和 [tests/](tests/) | 上游锁与隔离规则校验、Python 和 Node.js 测试。 |
| [docs/](docs/) | Mac Mini 部署运维、QQ 与 Telegram 接入和项目协作指南。 |

## 本地校验

在仓库根目录使用 Python 3、uv、Node.js 和 Docker Compose 运行。校验脚本会调用 `docker compose config` 解析挂载与网络。

```bash
python3 scripts/verify_upstream_lock.py
uv run --with pytest --with cryptography --with ruamel.yaml pytest -q tests/
node --test tests/web/test_api.mjs tests/web/test_vault_ui.mjs tests/web/test_browser_ui.mjs tests/web/test_egress_ui.mjs tests/gbrain/test_maintenance.mjs
docker compose -f deploy/docker-compose.yml config -q
```

## 开源许可

XMuse 主仓采用 MIT 许可。Hermes 与 GBrain 的自管 MIT Fork 在独立仓库维护，Steel Browser 和 Patchright 采用 Apache-2.0 许可。[主仓 LICENSE](LICENSE) · [上游版本锁](deploy/upstream.lock.json)

`xmuse-concord` 是独立的 GPL-3.0 sidecar 镜像（上游许可为 `GPL-3.0-or-later`）。镜像使用官方预编译包，对照 `SHA256SUMS` 与锁文件校验，保留上游许可和第三方声明。XMuse 仅通过容器网络与它通信，主仓零 Concord 源码合入。[许可及对应源码说明](docker/concord-sidecar/LICENSE-GPL3.txt)
