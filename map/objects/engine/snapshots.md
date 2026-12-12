---
type: object
cluster: engine
universe: live
status: verified
verified: 2026-12-12 (before the first commit)
entity: src/integrity.py
---

# Snapshot archive client (Snapshots)

Fetches the distro's signed indexes as they were at a moment, so installed versions that were since replaced can still be proven.

## Why this shape

Verifying only against today's archive would mark every not-yet-updated package unprovable. Errors count as INCOMPLETE, never as silent skips.

## Shape

- `class Snapshots` `src/integrity.py:970`; sources built from `PROFILE["snapshot"]`
- At most `MAX_SNAPSHOTS` `src/integrity.py:918` moments per run

## Connected to

- **joins:** [[profile]], [[proof]], [[report]] (incomplete reasons)
- **looks-like-but-is-not:** `apt_index` (current archive)

## If you change this

- **Hits:** `tests/online_regress.py`, `tests/profiles_regress.py` (sources), run time
- **Does not hit:** [[reference]]

## Surfaces

| `check` | uses |

## See

- Source: `src/integrity.py`
