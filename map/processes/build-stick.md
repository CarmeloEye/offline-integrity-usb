---
type: process
status: verified
verified: 2026-12-12 (before the first commit)
consumes: [profile]
produces: [config, fingerprint]
---

# build-stick

Turn a USB stick into the integrity stick for this computer.

## Input → Movement → Output

A verified live ISO and this computer's disk → `dd` the ISO, add partition 4, record disk IDs and pick the profile → a stick with its fingerprint.

## Why this shape

Run on the computer while trusted, so the recorded IDs are the real ones; the ISO is checked against the distro's signed checksum file first (pinned key where the profile pins one), and the stick is checked against that signed hash after writing.

## Steps

1. Profile from os-release ID `tools/build-usb.sh:16-20`
2. ISO check: release in the name, then `tools/iso-verify.sh` (signature, pinned key, SHA-256) `tools/build-usb.sh:23-31`
3. USB stick choice `tools/build-usb.sh:33-63`; layout detection via lsblk; ext4 + UEFI required
4. Write + read-back against the signed hash `tools/build-usb.sh:64-84`
5. config.json via env vars `tools/build-usb.sh:134`
6. Fingerprint `tools/build-usb.sh:159`

## If you change this

- **Hits:** [[config]], [[profile]], [[fingerprint]]
- **Does not hit:** [[reference]] (empty until first accept)

## Surfaces

| person | runs with sudo |

## See

- Objects: [[config]] [[profile]] [[fingerprint]]
