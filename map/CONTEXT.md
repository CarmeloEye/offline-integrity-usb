# How to walk this map

1. Start at `CLAUDE.md` (catalog). 2. Open one card. 3. Follow its `Source:` to the code. Stop there.
Do not read every card; the index exists so you don't.

**Universes.** `live` = in force, cite and implement against it. `leftover` = still present, not the main
path. `ghost` = named but not wired. Everything mapped today is `live`; Debian/Mint profiles are live code with
EXPERIMENTAL status (not run on a real boot yet), which is a product status, not a universe.

**Status.** `verified` = citations checked on the date shown. `stale` = code moved since; re-check before
trusting line numbers. `stub` = name only. After editing cited code, update the card's line numbers or mark it
`stale`.

**Outside pointers into this tree** (break silently): a built stick holds copies of `src/*` and
`profiles/<id>.json` — changing them changes the fingerprint on the next `update-stick.sh`; printed cards hold
the old fingerprint.
