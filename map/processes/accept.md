---
type: process
status: verified
verified: 2026-12-12 (before the first commit)
consumes: [report]
produces: [reference, approvals]
---

# accept

Pin what the person approved as the new reference.

## Input → Movement → Output

The newest report → plan with IN SHORT + everything shown in full → on YES (and matching plan hash) write reference + baseline.

## Why this shape

Approving a summary would let a hidden change through; the plan shows everything and the hash ties YES to exactly that plan.

## Steps

1. `cmd_accept` `src/integrity.py:3463`; `plan_gate` `:3445`
2. Claude reference copy `save_claude_reference` `:3618`
3. Baseline written, previous kept `:3582-3584`

## If you change this

- **Hits:** [[reference]], [[approvals]]
- **Does not hit:** [[fingerprint]]

## Surfaces

| person | approves |

## See

- Objects: [[reference]] [[approvals]] [[report]]
