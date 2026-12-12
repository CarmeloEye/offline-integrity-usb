# Contributing

Thank you for helping. This is a security tool: a bug can mean a false "OK", so the bar for changes is
"provably not weaker", and every change comes with a test.

## Ways to help (no code needed)

- **Test a distro on a real boot.** Debian 13 and Linux Mint 22 are implemented but have never been booted for
  real. Build a stick (`sudo bash tools/build-usb.sh /path/to/live.iso`), run a check, and open an issue with
  what happened. A report of "it worked" is just as useful as a bug.
- **Try to break it.** Make it report OK when it shouldn't, write outside the target, or crash. Report security
  issues **privately** (see [SECURITY.md](SECURITY.md)), not as public issues.
- **Read the threat model** ([docs/threat-model.md](docs/threat-model.md)) and challenge it.

Open tasks are labelled [`help wanted`](../../labels/help%20wanted) and [`good first issue`](../../labels/good%20first%20issue).

## Before you change code

1. Read `CLAUDE.md` → `map/CLAUDE.md`, then the card for what you change, and `map/effects/CONTEXT.md` for what
   else moves.
2. Run the tests: `bash tests/run_all.sh` (offline only: `SKIP_ONLINE=1 bash tests/run_all.sh`).
   Some tests read real system files or firmware and run only on Ubuntu 26.04 real hardware; elsewhere they SKIP.

## Rules for changes

- **Never weaken a check to make a test pass.** If a test is wrong, say why in the pull request.
- **Unproven stays visible.** Anything that cannot be proven must end as WARN/FAIL for approval, never OK.
- **Coverage gaps make a run INCOMPLETE**, never OK.
- **Nothing from the checked disk is trusted**: no code from it runs, its keyring is never used, its paths are
  never followed through symlinks.
- **New `config.json` keys need a default** that keeps old sticks working.
- **Every fix gets a regression test**, and changed line numbers cited in `map/` get updated (or the card is
  marked `stale`).
- Shell scripts pass `shellcheck -S style`; Python passes `pyflakes3`.

## A new distro

Add `profiles/<id>.json` (see `docs/design.md` → *Distro profiles*), tests in `tests/profiles_regress.py`, and
mark it `EXPERIMENTAL` until someone has booted it for real.

## License

Contributions are accepted under the project's license, GPL-3.0-or-later.
