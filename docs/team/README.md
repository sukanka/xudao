# Resume work with the xudao team

English | [Simplified Chinese](../i18n/zh-CN/team/README.md)

Open this repository in a new DeepSeek Harness (DSH) session and ask in plain
language.

- “Restore the xudao team and board. Report who checked in, then stop.”
- “Continue XUD-007 and have QA verify the change. Leave other proposals alone.”

## What carries over

Git keeps one English copy of the team's shared records. DSH does not import
these TOML files automatically. For team restoration, new development or resumed
work, the root agent (`lead`) first reads this guide and all three records.

- [roster.toml](roster.toml) defines roles, briefs, startup instructions and model
  preferences.
- [board.toml](board.toml) tracks stable IDs, owners, status, dependencies, write
  scopes and acceptance criteria.
- [handoff.md](handoff.md) records the roadmap, decisions, evidence and next steps.

For a shared session board, enable **Use Agent Teams** in the model and reasoning
effort menu. If Team tools are unavailable, use the repository board and ordinary
subagents under [rule 11](../../AGENTS.md#non-negotiable-rules).

## Restore the team

Answer ordinary questions and status requests without dispatching work. Only
`lead` restores the team. Subagents never start another team.

1. On each start or resumption, call `list_agents` and `team_task_list` when
   available. Check old worktrees and `in_progress` items with `git worktree list`,
   `git status` and `git log`. Preserve unmerged work and local edits.
2. Before creating a subagent, verify `provider`, `model` and `reasoning_effort`
   with `list_subagent_models`. Use `[defaults]` unless the role overrides all
   three. If unconfirmed, omit all three arguments, use the host defaults and
   report the fallback. The user chooses the root model.
3. On explicit restore, check `pm`, `architect`, `dev` and `qa`. Leave busy
   members on their assignments. Before each read-only check-in, give the member
   a fresh worktree and branch. Use `send_message` for idle members and `subagent`
   for missing ones. Supply the role's `brief` and short `startup` instructions.
   Afterwards remove only clean temporary worktrees and branches created for
   these check-ins.

## Restore the board or continue a task

For duplicate task IDs, stale dependencies or conflicts between session status
and Git, first check the relevant commits, worktrees and active assignments.
Never overwrite records without verification or assign the same work twice.
Report unresolved conflicts. Pause only the affected tasks and let other work
continue.

- When asked to restore the board or resume work, map only relevant unfinished
  items, dependencies first. Skip `done`. Give each new request a permanent,
  unused `XUD-xxx` ID. Match session subjects by prefix such as `[XUD-007]`.
  Reuse matches. For missing tasks, use `team_task_create` with `acceptance` in
  the description and the assigned `write_scopes`. Map unfinished `depends_on`
  entries to current session task IDs in `blocked_by`.
- Label `proposed` subjects `[XUD-007] Proposed …`. A session status of `pending`
  grants no approval. For restoration alone, report and stop without claiming
  development tasks. Only an explicit request can promote a proposal to `ready`.
  Dispatch work within scope once dependencies are complete. Keep `blocked` items
  on hold until the blocker clears.
- Give each assignment a fresh worktree, dedicated branch and disjoint write scope.
  Contact the owner directly. Board updates alone do not start work. With Team
  tools, assignees use `team_task_list`, `team_task_get`, then `team_task_update`
  to `claim` before work and `complete` after verification, using the latest
  revision each time.
- `dev` commits the change. `qa` independently checks that commit. `lead` reviews
  the diff and evidence, merges accepted work and cleans up its worktrees and branches.

At milestones and handoffs, `lead` delegates one update to `pm` alone. `pm`
commits only relevant board and handoff changes with evidence. Record `result`
for `done`, `blocker` for `blocked`, and the branch, commit and next step for
`in_progress`. Omit secrets, session IDs and tasks about maintaining the board.
