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

Run on the computer while trusted, so the recorded IDs are the real ones; the ISO is checked against the distro's signed SHA256SUMS first.

## Steps

1. ISO + SHA256SUMS signature check `tools/build-usb.sh:23-26`
2. Profile from os-release ID, keyring from profile
3. USB stick choice `tools/build-usb.sh:31-56`; layout detection via lsblk; ext4 + UEFI required
4. config.json via env vars `tools/build-usb.sh:128`
5. Fingerprint `tools/build-usb.sh:153`

## If you change this

- **Hits:** [[config]], [[profile]], [[fingerprint]]
- **Does not hit:** [[reference]] (empty until first accept)

## Surfaces

| person | runs with sudo |

## See

- Objects: [[config]] [[profile]] [[fingerprint]]
