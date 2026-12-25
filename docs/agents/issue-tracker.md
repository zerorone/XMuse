# Issue tracker: Local Markdown

本项目只使用本地 Markdown ticket。各客户端读取同一份配置及其指向的票；所有路径相对项目根目录。已有本地路径与编号约定优先。

## 存放与恢复

- 一个功能目录：`.scratch/<feature-slug>/`（当前主规格目录：`.scratch/xmuse-mvp/`）。
- 一票一文件：`.scratch/<feature-slug>/issues/<NN>-<slug>.md`，编号从 `01` 开始；新建前查已有票，复用目标与范围匹配的项。
- 仅在需要独立规格时建立 `.scratch/<feature-slug>/spec.md`，ticket 引用它。
- 发布 ticket 就是创建或更新本地文件；读取 ticket 就是读取相应文件。未给路径时先按当前目标查本地票，无需用户先提供编号。
- 恢复任务先读对应票的目标、当前状态、最新发现、证据和下一步，再读其引用的规格或决策。

## 每张票记录什么

目标与范围、预期 `write_set`、交付行为、验收条件、`Blocked by:` 依赖（必要时区分 `start_after` / `integrate_after` / `release_after`）、`Status:` 当前状态、执行计划、关键发现、验证证据及下一步。按实际需要填写，不生成空章节。

- `ready-for-agent`：已明确、待执行；`in-progress`：执行中；`blocked`：有未解除阻塞；`deferred`：已获准延期；`done`：验收通过；`wontfix`：已决定不做。
- 关键发现区分事实与假设；验证记录命令、退出状态、样本数量及证据路径。
- 阻塞或延期写明未通过项、下一步、解除或重开条件；依赖票只有在 `done` 后才算完成。
- 同一票更新当前状态；需要保留的历史结论或讨论追加到 `## Comments`。写后读回，交接或交付时提供票的路径。

ticket 是唯一任务状态源。会话内计划仅辅助执行；规格和 ADR 持有长期内容，票引用它们。不会另建 `TASKS.md`、发现台账或进度台账。
