---
type: process
status: verified
verified: 2026-12-12 (before the first commit)
consumes: [report, reference]
produces: [restore-backups]
---

# restore-undo

Put back proven or approved files, and reverse it.

## Input → Movement → Output

A report + reference → plan (hash) → every old file saved to `restore-backups/`, files rewritten; `undo` reverses one repair.

## Why this shape

A repair must never be the damage: no write through symlinked folders, boot files only when no package changed since approval.

## Steps

1. `cmd_restore` `src/integrity.py:4141`, `class Restorer` `:3688`
2. Claude items `plan_claude` `:3774`, `run_claude_op` `:3914`
3. Boot `plan_boot` `:4090`
4. `cmd_undo` `:4236`

## If you change this

- **Hits:** target files, `restore-backups/`
- **Does not hit:** [[reference]]

## Surfaces

| person | confirms plan |

## See

- Objects: [[reference]] [[report]]
