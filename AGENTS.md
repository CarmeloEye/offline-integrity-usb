# offline-integrity-usb

Offline integrity check for Debian-family Linux from a USB stick: proves installed files against the distro's
signed archives. Ubuntu tested; Debian and Mint EXPERIMENTAL. GPL-3.0-or-later.
`AGENTS.md` is a generated twin of this file (`bash map/_meta/make-twins.sh`): never hand-edit it.

| Task | Go to |
|---|---|
| What is X / what does a change hit | `map/CLAUDE.md` |
| Engine (all checks, accept, restore) | `src/integrity.py` |
| Root wrapper: RAM copy, disk unlock, mounts | `src/integrity` |
| Guided YES/NO start on the stick | `src/start` |
| Boot pinning (casper) | `src/stick-boot/` |
| Build / update / verify the stick | `tools/` |
| Distro data | `profiles/` |
| Tests | `bash tests/run_all.sh` (`SKIP_ONLINE=1` offline) |
| Threat model, design, review history | `docs/` |

Rules: never weaken a check to make a test pass; anything unproven must stay visible (WARN/FAIL, never OK);
coverage gaps make a run INCOMPLETE. After changing cited code, update the map card or mark it `stale`.
