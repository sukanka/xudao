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

## Roles and delegation

- `lead` decomposes the request, dispatches work, coordinates members and
  relays progress. It never edits files, runs tests, accepts work, merges or
  cleans up.
- `pm` and `architect` may split a delegated area into bounded level-two tasks
  and dispatch level-two members, each with a separate worktree, branch, write
  scope and board task. Level-two members never dispatch.
- `dev` and `qa` are standard level-two members. Development, diagnosis, tests
  and quality gates use DeepSeek V4.1 Flash; `pm`, `architect` and `integrator`
  use GPT-6.3 Astra.
- A single dedicated `integrator` independently reviews evidence, accepts and
  merges approved work and cleans up. Authors never accept or merge their own
  work. If verification fails, it returns the specific problems to `lead` for
  re-dispatch.

Read-only check-ins dispatch nothing, but that restriction never blocks the
normal splitting and dispatching of real assignments.

## Restore the team

Answer ordinary questions and status requests without dispatching work. Only
`lead` restores the team. Subagents never start another team.

1. On each start or resumption, call `list_agents` and `team_task_list` when
   available. Check old worktrees and `in_progress` items with `git worktree list`,
   `git status` and `git log`. Preserve unmerged work and local edits.
2. Follow the user's model choice. Otherwise prefer GPT-6.3 Astra for planning
   and acceptance, and DeepSeek V4.1 Flash for development, diagnosis, tests and
   quality gates. Try the authorized `magpie` route for Flash first, then other
   authorized providers of the same model. The user chooses the root model.
   Verify each member's actual model before assigning work. Reusing a member
   cannot switch models. Before creating a subagent, use `list_subagent_models`
   to resolve `preferred_model` and any `preferred_provider` by display name.
   Verify `provider`, `model` and `reasoning_effort` together. If a preference
   is unavailable, explain the fallback and continue with a verified combination
   such as `[defaults]`, or omit all three arguments for the host defaults.
3. On explicit restore, check `pm`, `architect`, `dev`, `qa` and `integrator`.
   Leave busy members on their assignments. Before each read-only check-in, give
   the member a fresh worktree and branch. Use `send_message` for idle members
   and `subagent` for missing ones. Supply the role's `brief` and short
   `startup` instructions. Afterwards the `integrator` removes only clean
   temporary worktrees and branches created for these check-ins.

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
- `lead` decomposes the request and dispatches independent work in parallel
  where possible; `pm` and `architect` may split and dispatch bounded level-two
  tasks. Keep changes minimal. Unless requested, avoid adding tests, docs or
  error handling and avoid refactoring.
- `dev` splits work into English Conventional Commits, one logical change each.
  Explain what changed, why and how it was checked. After a blank line, use
  only the actual model's display name, e.g. `Assisted-by: GPT-6.3 Astra`.
- `qa` independently runs the relevant existing checks and reports evidence.
  `integrator` independently reviews each diff and the results, accepts and
  merges approved changes into the main branch, and removes only the temporary
  worktrees and branches created for this work. Authors never accept or merge
  their own work; failed work returns to `lead` with the specific problems.

At milestones and handoffs, `lead` delegates one update to `pm` alone. `pm`
commits only relevant board and handoff changes with evidence. Record `result`
for `done`, `blocker` for `blocked`, and the branch, commit and next step for
`in_progress`. Omit secrets, session IDs and tasks about maintaining the board.
