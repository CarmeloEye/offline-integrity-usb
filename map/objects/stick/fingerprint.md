---
type: object
cluster: stick
universe: live
status: verified
verified: 2026-12-12 (before the first commit)
entity: src/start
---

# Tool fingerprint

16 hex characters: `sha256(integrity.py + integrity + config.json + start [+ profile.json])`, printed on the card and on the first screen.

## Why this shape

The person compares it with the paper card, so a changed tool is noticed before the disk is unlocked. It is printed by the tool itself, so it is a tripwire, not proof (`tools/verify-stick.sh` is the proof).

## Shape

- Computed **six times in five files**, all must agree: `tools/build-usb.sh:153`, `tools/update-stick.sh:42` and `:48`, `tools/verify-stick.sh:145`, `src/start:130`, `src/integrity:44`
- Card: `tools/card.sh`, `tools/card-template.txt`

## Connected to

- **joins:** [[config]], [[profile]]
- **looks-like-but-is-not:** the report hash or the restore plan hash (`--expect-plan`)

## If you change this

- **Hits:** all six computations + the README and card text; adding a file to the hash means adding it everywhere
- **Does not hit:** [[reference]] — re-accepting is not needed after a tool update

## Surfaces

| person | compares |
| scripts above | compute |

## See

- Source: `src/start`
