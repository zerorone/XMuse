# XMuse — 项目工程规则与运行包络

## 项目定位与变更铁律

- **定位**：单主仓组合式开源 AI 代理发行版（`zerorone/XMuse`, MIT）。基于 Hermes Agent 微内核底座 + GBrain (`PostgreSQL 18 + pgvector 1.0.0`) + Steel Browser (`linux/arm64` 5-Cell 容器池) + Muse 式三态安全凭据卡片库 + Concord（FlClash Rust 内核）统一网络总出口。
- **变更前置纪律**：每次新增功能、调整架构或修改容量边界前，必须先明确用户目标，并将口语需求映射为标准专业术语同步更新至架构宪章与规格书，绝不私自裁剪核心目标（G1–G5）。
- **零上游源码吞并 + 核心底座锁 SHA**：本仓严禁拷入任何上游第三方源码（尤其是 GPL-3.0 的 Concord 源码）。MIT 核心底座（`hermes_agent`、`gbrain`）统一维护于自管独立 GitHub Fork（`zerorone/hermes-agent`、`zerorone/gbrain`，`xmuse-dev` 分支，可直接做原生改造并随时同步官方上游，避免叠胶水）。插件依赖不锁版本号，一律拉取最新稳定版（`latest`）：Hermes 官方/社区目录插件（如 `qqbot`）及 `xmuse-core` 在 `/opt/xmuse/pydeps` 为插件预装的运行依赖（`python-telegram-bot`、`patchright`、`psycopg[binary]` 和未来新增的插件依赖）均不得写死 `==x.y.z` 或版本区间。核心底座 `hermes_agent`、`gbrain`、`steel_browser`、`concord`、`postgres_pgvector` 仍按 `deploy/upstream.lock.json` 锁定 Commit SHA、镜像 Digest 或发布包 SHA256，GitHub Actions 仍固定 40 位 SHA 并由 CI 校验。

## Operating Envelope

- **规模与并发档位**：`T0/T1 个人自托管单机`（1–5 人，主力运行节点为 Apple Silicon Mac Mini 16–32 GB 内存，原生 `linux/arm64` Docker Compose via Lima `vz` + rootless Docker、OrbStack 或 Colima+VZ）。
- **用户体验面**：`个人自用 + 交互式 Web 控制台（主力）+ 可选手机 QQ / Telegram 对话`（复用 Hermes 官方内置 `qqbot` 与 `telegram` 平台插件，不接钉钉）。控制台需清晰展示实时浏览器画面、人机接管状态、三态凭据审批卡片与 10 槽位出口 IP，禁止静默失败或误触发操作。
- **硬容量边界**：
  - `MAX_CONCURRENT_WINDOWS = 5`（活跃 Chrome Cell 容器硬上限 5 个；静态保存的 Profile 数量不限）；
  - `MAX_EGRESS_SLOTS = 10`（Concord 专属出口槽位硬上限 10 个，端口 `18001`–`18010`；外部订阅可含数十/上百节点；默认端口 `17890` 走 `MATCH,DIRECT`）。
- **允许失败与显式不防项**：
  - 允许单机重启动期间短时中断（不建设多机高可用、Kubernetes 集群或分布式消息队列）；
  - 允许未预授权的无人值守 Cron 任务在命中凭据读取时直接 Fail-Closed 拒绝并告警；
  - 不自研 C++ 浏览器内核，不内置付费验证码打码平台，不在仓库内保存任何明文凭据或代理订阅链接（运行态数据强制外置 `~/.xmuse/`）。

## 核心架构铁律（I1–I6）

1. **I1 记忆单写者**：关闭 Hermes 内置可变记忆，长期记忆与图谱检索唯一经 `MemoryProvider` 插件路由至 `gbrain serve --http` + PostgreSQL (`pgvector`)，禁裸 MCP 写入。
2. **I2 凭据零明文与全卡片三态门控**：账号密码与 Token/Key 全类型卡片每次读取均强制带外三态审批（`授权（本次）` / `一次点击永久授权` / `拒绝`）；明文永不进 LLM 上下文、工具返回与日志，并由 `transform_tool_result` 执行 Vault 二次脱敏。
3. **I3 人机共控单调栅栏锁与 5 窗硬上限**：所有实时画面经 `xmuse-arbiter` 反代，默认 `interactive=false`（Watch-Only）；人工接管立即递增 `epoch` 并硬阻塞 Agent CDP 动作与截图；盲填密码未提交前禁原始截图；并发活跃 Cell 硬上限 5 个。
4. **I4 默认直连 + 10 槽位 Fail-Closed**：`17890` 默认 `MATCH,DIRECT`；`18001`–`18010` 绑定 `special_proxy`，首项必为 `REJECT`、零 `DIRECT`、`compose` 禁用订阅覆盖 `inbounds/system` 且 `otherwise: REJECT`；换节点走内网 JSON-RPC 零重载并定向清旧连接。
5. **I5 Chrome Cell 物理禁直出**：`xmuse-chrome-01..05` 仅接入 `internal: true` 内部网络，无默认公网网关，物理杜绝绕过 Concord 泄漏真实 IP。
6. **I6 开源合规与构建可复现**：Concord 以官方预编译包 + `SHA256SUMS` 打包为独立 GPL-3.0 sidecar 镜像；CI 全锁 40 位 Action SHA 并启用 `gitleaks` 与代理订阅 URI 扫描门禁。

## Agent skills

- **Issue tracker**: [docs/agents/issue-tracker.md](docs/agents/issue-tracker.md)
- **Active spec**: `.scratch/xmuse-mvp/spec.md`
- **Tickets directory**: `.scratch/xmuse-mvp/issues/`
