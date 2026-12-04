# Architecture Decision Records

ADRs capture decisions that are expensive to reverse: datapath design, public
configuration schema, security boundaries, licensing, and dependency choices.

## Rules

- English only.
- One decision per file.
- Number sequentially: `0001-short-title.md`.
- Status: `proposed`, `accepted`, `rejected`, `superseded by NNNN`.
- Link related ADRs and the code/PRs that implement them.
- Update `AGENTS.md` only when a decision becomes a hard project rule.

## Template

```markdown
# NNNN: Title

- Status: proposed
- Date: YYYY-MM-DD
- Deciders: ...

## Context

What problem are we solving? What constraints and prior art matter?

## Decision

What will we do?

## Consequences

What becomes easier, what becomes harder, and what must be migrated?

## Alternatives

What else was considered and why was it rejected?
```
