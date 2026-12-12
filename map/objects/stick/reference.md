---
type: object
cluster: stick
universe: live
status: verified
verified: 2026-12-12 (before the first commit)
entity: src/integrity.py
---

# Reference and baseline

What the person approved: `reference/` (approved items, Claude config copy, boot file copies + package versions) and `baseline/baseline.json.gz` (every system file's hash).

## Why this shape

A check compares against the last **human approval**, not against the last run. Written only by `accept`, atomically, with the previous baseline kept.

## Shape

- Approvals: `reference/approved.json` `src/integrity.py:377`
- Claude: `reference/claude/`, `reference/rules.json` `src/integrity.py:538-539`
- Boot: `reference/boot/files/`, `manifest.json`, `packages.json` `src/integrity.py:4081-4130`
- Baseline: `src/integrity.py:707` (read), `:3582-3584` (written, previous kept)

## Connected to

- **owned-by:** [[accept]]
- **joins:** [[report]], [[restore-undo]]
- **looks-like-but-is-not:** [[proof]] (computed fresh every run, never stored)

## If you change this

- **Hits:** [[check]] Baseline/Rules/Boot sections, [[restore-undo]] source files, `tests/review3_regress.py`, `tests/restore_test.sh`
- **Does not hit:** [[fingerprint]], [[config]]

## Surfaces

| `integrity.py accept` | writes |
| `check`, `restore` | read |

## See

- Source: `src/integrity.py`
