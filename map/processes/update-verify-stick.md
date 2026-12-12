---
type: process
status: verified
verified: 2026-12-12 (before the first commit)
consumes: [profile, config]
produces: [boot-pin, fingerprint]
---

# update-verify-stick

Copy a changed tool onto the stick and prove the whole stick.

## Input → Movement → Output

Repo files → `update-stick.sh` installs tool + profile (+ pin files on casper) and prints old/new fingerprint → `verify-stick.sh` compares ISO, pin files and tool to the repo.

## Why this shape

The stick is only trustworthy if it is exactly the signed ISO plus the tested tool; verify reads it read-only after update wrote it.

## Steps

1. `tools/update-stick.sh:42-48` fingerprints; casper pinning block
2. `tools/verify-stick.sh` ISO check with the profile keyring, pin compare, tool compare `:145`

## If you change this

- **Hits:** [[boot-pin]], [[fingerprint]]
- **Does not hit:** [[reference]], [[config]] (kept)

## Surfaces

| person | runs with sudo |

## See

- Objects: [[boot-pin]] [[fingerprint]] [[profile]]
