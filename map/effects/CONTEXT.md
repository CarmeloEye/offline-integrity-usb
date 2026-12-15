# Change-impact index

Open these cards **before** the change. If this index and a card disagree, fix the card.

| If you are changing… | Open | Also run |
|---|---|---|
| any of `integrity.py`, `integrity`, `start`, `config.json`, `profile.json` | [[fingerprint]] | all tests; reprint the card after `update-stick.sh` |
| what counts as proven | [[proof]], [[profile]], [[snapshots]] | `tests/run_all.sh` incl. online |
| a profile / adding a distro | [[profile]], [[boot-pin]] (`live`) | `tests/profiles_regress.py` |
| how the live ISO is verified (`tools/iso-verify.sh`, a profile's `iso`) | [[profile]], [[build-stick]], [[update-verify-stick]] | `tests/iso_verify_test.sh`, `tests/stick_check_test.sh` |
| disk discovery, unlock, mounts, layouts | [[config]], [[check]] | `tests/layout_test.sh`, `tests/c8_identity.sh` |
| statuses, verdict, INCOMPLETE | [[report]] | `tests/start_flow.sh`, review suites |
| accept / what gets stored | [[accept]], [[reference]], [[approvals]] | `tests/restore_test.sh`, review3 |
| restore / undo | [[restore-undo]], [[reference]] | `tests/restore_test.sh` |
| boot menu, casper layer, text mode | [[boot-pin]], [[update-verify-stick]] | `tests/stick_check_test.sh`, review8 |
| the Claude Code checks | [[config]] (`claude_*`), [[reference]] | `tests/profiles_regress.py`, review3/6 |
| the card / manual wording | [[fingerprint]] | `bash tools/card.sh <fp>` |

**Pointing in from outside:** built sticks (copies of `src/`, a profile), printed cards (old fingerprint), and
`/etc/apt/apt.conf.d/99rebuild-initramfs` on computers that installed the hook.
