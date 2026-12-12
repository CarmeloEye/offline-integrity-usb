# Node types (closed)

| type | folder | required frontmatter | required sections |
|---|---|---|---|
| object | `objects/<cluster>/` | type, cluster, universe, status, verified (if verified), entity | one sentence, Why this shape, Shape (with `path:line`), Connected to, If you change this (Hits / Does not hit), Surfaces, See |
| process | `processes/` | type, status, consumes, produces | Input → Movement → Output, Why this shape, Steps (cited), If you change this, Surfaces, See |

Clusters: `stick` (data and files on the stick), `engine` (in-memory structures of `integrity.py`).
Links: `[[card-name]]` = file name without `.md`.
