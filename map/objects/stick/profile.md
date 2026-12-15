---
type: object
cluster: stick
universe: live
status: verified
verified: 2026-12-12 (before the first commit)
entity: profiles/ubuntu.json
---

# Distro profile (profile.json)

Which signed archives, keyring and snapshot archive prove "official" for one distro; `profiles/<id>.json` in the repo, `profile.json` on the stick.

## Why this shape

Proof must come from the distro's signatures, checked with the **live** system's keyring. Making that data (not code) lets Debian and Mint reuse one engine. Missing file = built-in Ubuntu default, so old sticks keep working.

## Shape

- Default and allowed keys: `src/integrity.py:23-40`
- Load + validation (unknown key, non-https url → exit): `src/integrity.py:43`
- Used by: `apt_index` `src/integrity.py:850`, `Snapshots.index` `src/integrity.py:970`, `release_codes` `src/integrity.py:75`, `OFFICIAL()` `src/integrity.py:61`
- Files: `profiles/ubuntu.json` (tested), `profiles/debian.json`, `profiles/mint.json` (EXPERIMENTAL)
- `iso` section (ISO name pattern, checksum/signature file names, pinned fingerprints, keyrings): read only by `tools/iso-verify.sh`, never by the engine

## Connected to

- **owned-by:** [[build-stick]] (picks it from `/etc/os-release` ID), [[update-verify-stick]]
- **joins:** [[snapshots]], [[proof]], [[fingerprint]]
- **looks-like-but-is-not:** the target's `/etc/apt/sources.list` — third-party repos there need an approval ([[approvals]])

## If you change this

- **Hits:** [[fingerprint]], every package verdict, `tests/profiles_regress.py`; `live` != casper disables boot pinning in `tools/update-stick.sh`; `iso` changes which ISOs [[build-stick]] and [[update-verify-stick]] accept (`tests/iso_verify_test.sh`)
- **Does not hit:** [[config]], the wrapper's mount logic

## Surfaces

| `tools/build-usb.sh`, `tools/update-stick.sh` | install |
| `tools/iso-verify.sh` | reads `iso` |
| `integrity.py` | reads |

## See

- Source: `profiles/ubuntu.json`
