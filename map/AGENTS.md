# map/ — system map of offline-integrity-usb

L0 catalog. Answers *what is X* and *what moves if I change X*. The code is the truth; cards cite it.
`AGENTS.md` and `routing.md` here are generated twins (`bash _meta/make-twins.sh`): never hand-edit them.

## Names that collide

| You hear | It means |
|---|---|
| "the tool" | `src/integrity.py` (engine) + `src/integrity` (root wrapper) + `src/start` (guided start) |
| "the stick" | live ISO partitions + partition 4 `INTEGRITY` holding the tool and data |
| "official" | proven by the distro profile's signed archives (`OFFICIAL()` = profile id) |
| "reference" | what the person approved (stored); "proof" is computed fresh each run (never stored) |
| "INCOMPLETE" | a run with coverage gaps: never OK, even with no FAIL |

## Where to go

| Task | Open |
|---|---|
| Understand a noun | `objects/_index.md`, then one card |
| Understand a flow (build, check, accept, restore, update) | `processes/` (one card per flow) |
| About to change something | `effects/CONTEXT.md` first |
| Card format / statuses / universes | `CONTEXT.md`, `_meta/schema.md` |
| New card | copy from `_templates/` |
