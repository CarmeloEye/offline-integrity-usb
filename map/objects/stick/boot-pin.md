---
type: object
cluster: stick
universe: live
status: verified
verified: 2026-12-12 (before the first commit)
entity: src/stick-boot/make-stick-boot.sh
---

# Boot pinning (GRUB.CFG, CASPER.IMG)

Files on the ISO's ESP that make a casper live system boot only from this stick and start text mode on tty1.

## Why this shape

casper otherwise takes a live root from any disk, including a look-alike planted on the internal disk. The cpio is reproducible so verify-stick can rebuild and compare it byte for byte.

## Shape

- Builder: `src/stick-boot/make-stick-boot.sh` (USB id, keyboard env)
- Templates: `src/stick-boot/grub.cfg.in`, `99integrity`, `*.orig`
- FAT reader for verification: `src/stick-boot/fatread.py`
- casper only: `tools/update-stick.sh` (`LIVE` from the profile)

## Connected to

- **owned-by:** [[update-verify-stick]]
- **joins:** [[profile]] (`live`)
- **looks-like-but-is-not:** the ISO's own `grub.cfg` (unchanged)

## If you change this

- **Hits:** `tools/verify-stick.sh` comparison, `tests/stick_check_test.sh`, `tests/review8_regress.py`
- **Does not hit:** [[fingerprint]] (pin files are not hashed into it), Debian sticks (live-boot: not pinned)

## Surfaces

| `update-stick.sh` | writes |
| `verify-stick.sh` | rebuilds + compares |

## See

- Source: `src/stick-boot/make-stick-boot.sh`
