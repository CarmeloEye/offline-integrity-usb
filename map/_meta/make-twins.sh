#!/bin/bash
# Regenerate the byte-identical twins of the entry files. Never hand-edit AGENTS.md / routing.md.
set -euo pipefail
R=$(cd "$(dirname "$(readlink -f "$0")")/../.." && pwd)
cp "$R/CLAUDE.md" "$R/AGENTS.md"
cp "$R/map/CLAUDE.md" "$R/map/AGENTS.md"; cp "$R/map/CLAUDE.md" "$R/map/routing.md"
echo "twins regenerated"
