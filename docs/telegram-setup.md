# 可选 Telegram Bot 接入指南

XMuse 通过 Hermes 官方内置的 `plugins/platforms/telegram` 处理 Telegram 消息。Core 镜像构建时从 PyPI 安装最新版 `python-telegram-bot`，并运行 Hermes Adapter 冒烟检查。未设置 Bot Token 时平台保持空闲。长轮询由 `xmuse-core` 主动连接 Telegram，Mac Mini 不需要公网 IP 或入站端口。

## 在 Telegram 创建机器人

1. 在 Telegram 中打开官方账号 [@BotFather](https://t.me/BotFather)，发送 `/newbot`，按提示填写显示名称和以 `bot` 结尾的用户名。
2. 安全保存 BotFather 发放的 Token。它与密码等价，请勿粘贴到 Git、问题截图或公开聊天记录中。

## 配置环境变量并启动

在 XMuse 仓库的 `deploy/.env` 中填写 Telegram 设置。若文件尚未创建，先从模板复制。**禁止提交 `deploy/.env` 和真实 Bot Token。**

```bash
test -f deploy/.env || cp deploy/.env.example deploy/.env
vi deploy/.env
```

在文件中配置。其余白名单和目标项暂时可留空。插件与插件运行依赖在安装或构建时拉取最新稳定版（`latest`），不会固定具体版本号。

| 变量 | 用途 |
| --- | --- |
| `TELEGRAM_BOT_TOKEN` | 必填凭据。设为从 @BotFather 获得的真实值后启用 Telegram 长轮询。 |
| `TELEGRAM_ALLOWED_USERS` | 可选，逗号分隔的数字 User ID 白名单。配置白名单后这些私聊用户无需配对。保持为空时，私聊使用配对审批。 |
| `TELEGRAM_ALLOW_ALL_USERS` | 默认为 `false`，只在有明确开放访问需要时设置为 `true`。 |
| `TELEGRAM_GROUP_ALLOWED_CHATS` | 可选，逗号分隔的群组 Chat ID 白名单。群聊默认使用 `allowlist` 策略。 |
| `TELEGRAM_HOME_CHANNEL` | 个人对话的数字 Chat ID，用于计划任务发送消息。通过 `--deliver telegram` 调度时作为默认目标。 |
| `TELEGRAM_HOME_CHANNEL_NAME` | 展示名称，默认为 `Home`。 |
| `TELEGRAM_PROXY` | 可选的 Telegram 专属 HTTP 代理。可指向 Concord 的保留槽位，如下所示。为空时，Hermes 沿用其运行环境的通用代理设置；如果环境未设置代理，则直接连接 Telegram。 |

### 经 Concord 槽位转发

如果已在 Web 控制台的「网络出口」为槽位 6 选择了节点，可使用下方唯一的示例值。`xmuse-core` 在 Compose 的 `xmuse-egress` 网络上可通过服务名访问该槽位。

```dotenv
TELEGRAM_PROXY=http://xmuse-concord:18006
```

`18006` 属于 `MAX_EGRESS_SLOTS = 10` 范围内的专用出口。请先为 `slot-06` 选好节点并在 Web 控制台探测 IP。槽位没有可用节点时会拒绝连接。

**不要将 `ss://`、`vmess://` 等订阅节点 URI 直接填入 `TELEGRAM_PROXY`**。此项读取标准 HTTP 代理地址。使用 Concord 时将订阅导入 Web「网络出口」面板，由网关管理节点与切换。

## 首次私聊配对

保存 `deploy/.env` 后启动或更新 Core，使 Hermes 读取 Bot Token：

```bash
docker compose -f deploy/docker-compose.yml up -d xmuse-core
```

保留 `TELEGRAM_ALLOWED_USERS` 为空时，未授权用户第一次私聊会收到配对码。回到 Mac Mini 的终端运行：

```bash
docker compose -f deploy/docker-compose.yml exec xmuse-core hermes pairing list
docker compose -f deploy/docker-compose.yml exec xmuse-core hermes pairing approve telegram <配对码>
```

在手机 Telegram 再发一条消息，应收到助手回复。未列入 `TELEGRAM_GROUP_ALLOWED_CHATS` 的群组对话仍按默认白名单策略处理。

若使用 `TELEGRAM_ALLOWED_USERS`，请在本机获得可信来源的数字 User ID，并填写逗号分隔名单。设置白名单表示信任所列账户，无需逐个执行 pairing。`TELEGRAM_ALLOW_ALL_USERS=true` 会取消私聊发送者限制，请勿作为默认配置。

## 验证 Cron 主动推送

1. 在 `deploy/.env` 设置 `TELEGRAM_HOME_CHANNEL` 为自己的数字 Chat ID，并按需要设置 `TELEGRAM_HOME_CHANNEL_NAME`。
2. 重启 `xmuse-core` 使新的环境变量生效。
3. 创建计划任务时明确指定 `--deliver telegram`，然后确认消息送达已登记的 home channel。

```bash
docker compose -f deploy/docker-compose.yml up -d xmuse-core
```

不要通过机器人回显 Chat ID 以外的授权信息；`TELEGRAM_BOT_TOKEN` 只保存在本机环境配置中。对话会复用 XMuse Hermes 与 GBrain 的统一会话和长期记忆。

## 安全关闭与排错

要停用 Telegram 并保留 QQ、Web 和其他服务，清空 `deploy/.env` 以及宿主机 `~/.xmuse/hermes/.env` 中的 `TELEGRAM_BOT_TOKEN`（若该文件存在），然后更新 Core。Hermes 只在非空凭据出现时自动启用 Telegram，持久化 profile 的值也必须一并清空。

```bash
# 在本机编辑 deploy/.env 并清空 TELEGRAM_BOT_TOKEN 后执行
docker compose -f deploy/docker-compose.yml up -d xmuse-core
```

检查 Core 启动和 Telegram 连接日志：

```bash
docker compose -f deploy/docker-compose.yml logs --tail=80 xmuse-core
```

连接超时时先检查 Mac Mini 到 Telegram Bot API 的出站网络，及 `slot-06` 是否已选节点。若启用 `TELEGRAM_PROXY`，确认 `deploy/.env` 中的地址可被 `xmuse-core` 访问。分享日志前先删除 Bot Token 和代理认证信息。
