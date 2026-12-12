---
type: object
cluster: stick
universe: live
status: verified
verified: 2026-12-12 (before the first commit)
entity: src/start
---

# Reports and session records

`reports/<time>.json.gz` (one per check) and `sessions/<time>/` (everything the run printed, for later analysis).

## Why this shape

accept/restore act on a **stored report**, so what was shown is what gets approved. Session records are saved once, atomically, so a shutdown cannot cut them.

## Shape

- Reports: `src/integrity.py:3374` (newest report lookup)
- Sessions: `src/start:68-103` (`save_session`, trap)
- Copied off the stick by `tools/fetch-report.sh`

## Connected to

- **owned-by:** [[check]]
- **joins:** [[accept]], [[restore-undo]]
- **looks-like-but-is-not:** [[reference]]

## If you change this

- **Hits:** accept/restore freshness checks, `tools/fetch-report.sh`, `tests/review8_regress.py`
- **Does not hit:** [[fingerprint]]

## Surfaces

| `check`, `start` | write |
| person, `fetch-report.sh` | read |

Private: never committed (`.gitignore`).

## See

- Source: `src/start`
