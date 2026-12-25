# 手机 QQ 对话与消息推送配置指南（可选）

XMuse 优先以本地 Web 控制台为主入口；如果希望在手机 QQ 上直接与 XMuse 对话或接收 Cron 定时任务主动推送，可按本指南启用 Hermes 官方内置目录插件 `qqbot`（`NousResearch/hermes-official-plugins/qqbot`）。

Hermes 官方与社区目录插件及其运行依赖在安装时使用最新稳定版（`latest`），不固定具体版本号。下方 `hermes plugins install` 命令按 Hermes 当前目录内容安装插件。

## 架构说明

- **零自研协议代码**：完全复用 Hermes 官方 `qqbot` 插件（腾讯官方 QQ Bot API v2）。
- **Mac Mini 免公网 IP**：插件通过**出向 WebSocket** 连接腾讯官方网关，内网家庭宽带即可使用，无需内网穿透或公网域名。
- **默认静默空闲**：未配置 `QQ_APP_ID` / `QQ_CLIENT_SECRET` 时，`xmuse-core` 保持静默，不影响 Web 控制台与长期记忆。
- **记忆与会话统一**：手机 QQ 中的对话经同一 `xmuse-memory-gbrain` 单写者插件写入 PostgreSQL（`pgvector`），与 Web 控制台共享知识图谱与记忆检索。

## 快速启用（3 步）

### 1. 在 QQ 开放平台创建机器人

1. 登录 [QQ 开放平台 (q.qq.com)](https://q.qq.com) 创建机器人应用，记录 **App ID** 与 **App Secret**。
2. 在事件订阅中按需开启私聊消息（C2C）或群聊 @消息权限；沙箱测试机器人仅接收沙箱频道事件，需在平台发布后用于正式群聊/私聊。

> 也可在容器启动后通过交互命令扫码建机器人：`docker compose -f deploy/docker-compose.yml exec xmuse-core hermes gateway setup`（选择 `QQ Bot`）。注意扫码向导会将凭据持久化写入 `~/.xmuse/hermes/.env`（容器内 `/opt/data/.env`）。

### 2. 在 `deploy/.env` 填入凭据（严禁提交到 Git）

复制 `deploy/.env.example` 为 `deploy/.env` 后，填写以下变量：

```bash
QQ_APP_ID=你的-app-id
QQ_CLIENT_SECRET=你的-app-secret

# 可选：私聊用户 OpenID 白名单（逗号分隔）。留空时默认启用配对审批（dm_policy: pairing）
QQ_ALLOWED_USERS=
# 可选：群聊 OpenID 白名单（逗号分隔，默认 group_policy: allowlist）
QQ_GROUP_ALLOWED_USERS=
# 保持 false，避免无意放开陌生人访问
QQ_ALLOW_ALL_USERS=false

# 可选：Cron 定时任务与主动提醒的默认 QQ 目标 OpenID（配合 `--deliver qqbot` 使用）
QQBOT_HOME_CHANNEL=
QQBOT_HOME_CHANNEL_NAME=Home
```

### 3. 启动或重启服务栈

```bash
docker compose -f deploy/docker-compose.yml up -d
```

`xmuse-core` 启动 `hermes gateway run` 后，Hermes 原生启动恢复机制（`gateway.run_startup.recover_left_core_at_gateway_start`）会检测到 `QQ_APP_ID` 与 `QQ_CLIENT_SECRET`，自动从官方目录安装并启用 `qqbot` 插件（Hermes 核心环境已预装 `aiohttp`、`httpx` 与 `qrcode`，无需重建虚拟环境）。如需手动重装可执行：

```bash
docker compose -f deploy/docker-compose.yml exec xmuse-core hermes plugins install qqbot --enable --yes-deps
```

## 首次私聊配对与主动推送验证

1. **配对审批（默认安全策略）**：未设置 `QQ_ALLOWED_USERS` 时，`config/hermes/config.yaml.tmpl` 默认采用 `dm_policy: pairing`。首次在手机 QQ 给机器人发消息后会收到配对码，可在 Mac Mini 查看并批准：
   ```bash
   docker compose -f deploy/docker-compose.yml exec xmuse-core hermes pairing list
   docker compose -f deploy/docker-compose.yml exec xmuse-core hermes pairing approve qqbot <配对码或请求ID>
   ```
   批准后即可正常对话。
2. **Cron 主动发消息**：将自己的 QQ OpenID 填入 `QQBOT_HOME_CHANNEL` 并重启 `xmuse-core`，创建定时任务时显式指定 `--deliver qqbot`（无来源 Cron 默认投递到 `local`，指定 `--deliver qqbot` 后将自动投递至 `QQBOT_HOME_CHANNEL`）。
3. **验证记忆互通**：在手机 QQ 对话后，打开本地 Web 控制台（默认 `http://127.0.0.1:8080`）的记忆检索框，可查到同一条沉淀到 GBrain / PostgreSQL 的对话记忆。

## 常见问题与可选替代

- **FlClash/Clash TUN Fake-IP 触发 SSRF 拦截**。Mac Mini 实测开启该模式后，日志可能出现 `SSRFConnectionBlocked: bots.qq.com -> 198.18.x.x`。确认本机代理使用 `198.18.0.0/15` 后，在 `~/.xmuse/hermes/config.yaml` 配置 `security.fake_ip_ranges`（已有 `security` 段时合并字段），再执行 `docker compose -f deploy/docker-compose.yml restart xmuse-core`。此设置仅声明该 Fake-IP 段，保留云元数据和真实内网地址的 SSRF 防护。

  ```yaml
  security:
    fake_ip_ranges: ["198.18.0.0/15"]
  ```

- **彻底关闭 QQ 功能**：
  1. 清空 `deploy/.env` 中的 `QQ_APP_ID` 与 `QQ_CLIENT_SECRET`；
  2. 如果此前使用过 `hermes gateway setup` 扫码配置，还需删除宿主机 `~/.xmuse/hermes/.env`（容器内 `/opt/data/.env`）中的 `QQ_APP_ID` / `QQ_CLIENT_SECRET`（Hermes 优先读取持久化 profile `.env`）；
  3. 重启 `xmuse-core`（或执行 `docker compose -f deploy/docker-compose.yml exec xmuse-core hermes plugins disable qqbot`）。
- **为何模板中未写 `platforms.qqbot.enabled: false`**：锁定版 Hermes 的 `gateway/config_env.py` 明确规定，YAML 中显式写了 `enabled: false` 会阻止环境变量自动启用；省略 `enabled` 键即可实现「无凭据时静默、填凭据即自动启用」。
- **日志安全说明**：`QQ_CLIENT_SECRET` 不会输出到容器启动日志；上游 `qqbot` 适配器仅使用非机密的 `QQ_APP_ID` 作为运行日志前缀标签以区分实例。
- **个人号非官方 Bot 说明**：XMuse 默认只接入腾讯官方 QQ Bot API v2。如后续确有 OneBot v11 协议的个人号自用需求，可按需自行安装 Hermes 插件目录中的社区插件 `onebot-platform`（`hermes plugins install onebot-platform`），XMuse 仓库不维护自研 QQ 协议代码。
