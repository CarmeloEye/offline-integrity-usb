---
type: process
status: verified
verified: 2026-12-12 (before the first commit)
consumes: [config, profile, reference]
produces: [report, reports-sessions]
---

# check

Prove the installed system from outside it.

## Input → Movement → Output

Boot the stick → wrapper unlocks read-only and runs `integrity.py check` → a report with sections and a verdict.

## Why this shape

The tool copies itself to RAM and mounts nodev,nosuid,noexec, so nothing on the target can replace what runs.

## Steps

1. Guided start, network, fingerprint `src/start:130`
2. Wrapper: RAM copy, find disk by IDs, unlock, mount `src/integrity:33-175`
3. Engine: `cmd_check` `src/integrity.py:3230`; profile loaded `:4274`
4. Report saved; session record `src/start:84`

## If you change this

- **Hits:** [[report]], [[reports-sessions]]
- **Does not hit:** [[reference]] (read only)

## Surfaces

| `start` (tty1) | drives |
| person | answers YES/NO |

## See

- Objects: [[report]] [[proof]] [[snapshots]]
