# 与 xudao 团队接续工作

[English](../../../team/README.md) | 简体中文

在 DeepSeek Harness（DSH）的新会话中打开本仓库，用自然语言说明需求。

- “恢复 xudao 团队和看板。汇报成员报到情况，然后停下。”
- “继续 XUD-007，请 QA 验证这次改动。其他提案先不动。”

## 跨会话保留哪些信息

团队的共享记录只维护一份英文版，随 Git 保存。DSH 不会自动导入这些 TOML 文件。
恢复团队、开始开发或接续工作时，根代理（`lead`）先读本指南和以下三份记录。

- [roster.toml](../../../team/roster.toml) 定义角色、职责、启动指令和模型偏好。
- [board.toml](../../../team/board.toml) 记录稳定的任务编号、负责人、状态、依赖、写入范围和验收条件。
- [handoff.md](../../../team/handoff.md) 保存路线图、决策、验证证据和下一步。

如需在会话中共享看板，可在模型与推理等级菜单中开启**使用智能体团队**（Use Agent Teams）。
如果没有 Team 工具，按[第 11 条规则](../../../../AGENTS.md#non-negotiable-rules)使用仓库看板和普通子代理。

## 恢复团队

普通问答和状态查询直接回答，不派工。只有 `lead` 负责恢复团队，子代理不得递归启动团队。

1. 每次启动或接续时，先调用可用的 `list_agents` 和 `team_task_list`。
   用 `git worktree list`、`git status` 和 `git log` 核实旧工作树和 `in_progress` 任务的实际情况，
   保留未合并的成果和本地修改。
2. 创建子代理前，用 `list_subagent_models` 核实 `provider`、`model` 和 `reasoning_effort`。
   默认采用 `[defaults]`，角色可以整体覆盖这三项。若无法确认该组合可用，省略全部三个参数，
   使用宿主默认设置并说明回退情况。根代理模型由用户选择。
3. 用户明确要求恢复团队时，核对 `pm`、`architect`、`dev` 和 `qa`。忙碌中的成员继续原任务，避免重复派工。
   即使只读报到，也先为每位报到成员分配新的独立工作树和分支。用 `send_message` 联系空闲成员，
   用 `subagent` 补齐缺少的成员。提供角色的 `brief`，按 `startup` 做简短报到。
   报到后只清理本次为报到新建且干净的临时工作树和对应分支。

## 恢复看板或接续任务

- 用户要求恢复看板或接续工作时，只映射相关的未完成任务，先处理依赖项，跳过 `done`。
  为每个新需求分配未用过的固定编号 `XUD-xxx`。按 `[XUD-007]` 这样的会话任务标题前缀查重并复用。
  缺少的任务用 `team_task_create` 创建，把 `acceptance` 写入任务描述，填入分配的 `write_scopes`。
  将 `depends_on` 中未完成的依赖换成本会话的任务编号，填入 `blocked_by`。
- `proposed` 的标题写成 `[XUD-007] Proposed …`。会话中显示 `pending` 不代表已获准开工。
  只要求恢复时，汇报后停止，不认领开发任务。只有用户明确要求时，提案才能转为 `ready`。
  依赖完成后，只派发请求范围内的工作。`blocked` 任务等阻碍解除后再继续。
- 每次派工都分配新的独立工作树、专用分支和互不重叠的写入范围。
  直接联系负责人，单独更新看板不会启动工作。有 Team 工具时，负责人依次调用 `team_task_list`、
  `team_task_get`，再用 `team_task_update` 在开工前 `claim`、验证后 `complete`。
  每次更新都使用最新修订号。
- `dev` 提交改动，`qa` 独立验证该提交。`lead` 审查差异和证据，验收后合并并清理对应工作树和分支。

到达里程碑或交接时，`lead` 只委派 `pm` 集中更新一次。`pm` 仅提交相关看板和交接条目的改动，并附上证据。
为 `done` 填写 `result`，为 `blocked` 填写 `blocker`，为 `in_progress` 保留分支、提交和下一步。
不记录敏感信息、会话编号，也不为维护看板本身另建看板任务。
