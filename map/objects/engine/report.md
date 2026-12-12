---
type: object
cluster: engine
universe: live
status: verified
verified: 2026-12-12 (before the first commit)
entity: src/integrity.py
---

# Report and section status

The result of a check: sections with OK / WARN / FAIL / SKIP, and an overall verdict including **INCOMPLETE**.

## Why this shape

A gap in coverage (snapshot error, skipped packages) must never read as OK, so coverage gaps go to `incomplete_reasons` and override the verdict.

## Shape

- `class Report` `src/integrity.py:307`; `add()` `:313`; `guard()` turns a crash into FAIL
- Summary for approval: `approval_summary` `src/integrity.py:3384`

## Connected to

- **owned-by:** [[check]]
- **joins:** [[reports-sessions]], [[accept]]
- **looks-like-but-is-not:** [[reference]]

## If you change this

- **Hits:** text in `src/start` that reads statuses, `tests/start_flow.sh`, every `*_regress.py` that asserts a status
- **Does not hit:** [[proof]] maps

## Surfaces

| `check` | writes |
| `start`, person | read |

## See

- Source: `src/integrity.py`
