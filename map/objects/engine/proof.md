---
type: object
cluster: engine
universe: live
status: verified
verified: 2026-12-12 (before the first commit)
entity: src/integrity.py
---

# Proof maps (PROVEN)

In-memory maps of what is proven this run: file hashes, symlink targets, folders — filled from signed packages and rebuilds.

## Why this shape

Proof comes only from the distro's signed index + the file inside the .deb (or a rebuild from proven inputs), never from the target's dpkg database, which an attacker could rewrite.

## Shape

- `PROVEN`, `PROVEN_LINKS`, `PROVEN_DIRS` `src/integrity.py:98-104`
- Filled by package verification; consumed by pycache `:1608`, initrd `:2474`, bootloader `:2671`, SUID `:3034`, baseline `:706`

## Connected to

- **joins:** [[profile]], [[snapshots]], [[approvals]]
- **looks-like-but-is-not:** [[reference]] (stored approvals)

## If you change this

- **Hits:** nearly every check section; all regression suites
- **Does not hit:** [[config]], [[fingerprint]]

## Surfaces

| `check` | builds and reads |

## See

- Source: `src/integrity.py`
