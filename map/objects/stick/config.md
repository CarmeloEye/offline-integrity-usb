---
type: object
cluster: stick
universe: live
status: verified
verified: 2026-12-12 (before the first commit)
entity: tools/build-usb.sh
---

# config.json

The stick's record of **this computer's disk** (layout, IDs, home, keyboard, which Claude Code parts to check); written once at build time.

## Why this shape

Everything on the checked disk is untrusted, so the disk is found by IDs recorded while it was trusted, never by label or device order. Values reach the file through environment variables read by Python, never pasted into code.

## Shape

- Written: `tools/build-usb.sh:128` (Python block reading `C_*` env vars; refuses missing ids)
- Keys: `layout` (luks-lvm | luks | plain), `luks_uuid`/`luks_partuuid`, `vg_uuid`/`root_lv_uuid`, `root_uuid`/`root_partuuid`, `boot_uuid` (optional), `efi_uuid`/`efi_partuuid`, `disk_id`, `home`, `keyboard_layout`/`keyboard_variant`, `claude_check`, `claude_rules_file`, `claude_rules_readonly`, `claude_rules_backup`
- Read by the wrapper: `src/integrity:33-37` (`cfgo`, layout check); by the engine: `src/integrity.py:515` (`claude_settings`); by `src/start` (keyboard)

## Connected to

- **owned-by:** [[build-stick]]
- **joins:** [[fingerprint]] (part of the hash), [[profile]]
- **looks-like-but-is-not:** `profile.json` — that one is per distro, this one per computer

## If you change this

- **Hits:** [[fingerprint]] (every byte), the wrapper's unlock/mount path, `tests/layout_test.sh`, `tests/c8_identity.sh`; a new key needs a default for old sticks (missing key = old behaviour)
- **Does not hit:** [[profile]], [[reference]] (approvals don't record disk ids)

## Surfaces

| `tools/build-usb.sh` | writes |
| `src/integrity`, `src/start`, `integrity.py` | read |

## See

- Source: `tools/build-usb.sh`
