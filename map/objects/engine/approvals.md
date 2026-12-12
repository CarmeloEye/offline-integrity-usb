---
type: object
cluster: engine
universe: live
status: verified
verified: 2026-12-12 (before the first commit)
entity: src/integrity.py
---

# Approvals (Exceptions / EXC)

Things the person approved that can't be proven (third-party repos and keys, unproven files), loaded from `reference/approved.json`.

## Why this shape

An approval is pinned by hash: the same item with different content is not approved.

## Shape

- `class Exceptions` `src/integrity.py:370`, global `EXC` `:389`
- Used for third-party repos in `apt_index` `src/integrity.py:850`

## Connected to

- **owned-by:** [[accept]]
- **joins:** [[reference]], [[proof]]

## If you change this

- **Hits:** [[check]] WARN/OK decisions, `tests/review5_regress.py`, `tests/review6_regress.py`
- **Does not hit:** [[profile]] (official archives need no approval)

## Surfaces

| `accept` | writes |
| `check` | reads |

## See

- Source: `src/integrity.py`
