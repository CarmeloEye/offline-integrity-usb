#!/bin/bash
# Make the paper card for your stick:   bash tools/card.sh <fingerprint>   ->  integrity-card.txt
# The fingerprint is printed by build-usb.sh / update-stick.sh. Print the card and keep it with the stick.
set -euo pipefail
HERE=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
FP=${1:?usage: bash tools/card.sh <16-character fingerprint>}
[[ "$FP" =~ ^[0-9a-f]{16}$ ]] || { echo "That is not a 16-character fingerprint." >&2; exit 1; }
LINE=$(printf '|%-74s|' "        $FP   (since $(date +%Y-%m-%d))")
sed "s/^@FPLINE@\$/$LINE/" "$HERE/card-template.txt" > integrity-card.txt
echo "Wrote integrity-card.txt - print it (monospace font, one line for the start command) and keep it with the stick."
