#!/bin/bash
# Copy the newest report from the integrity stick (mounted READ-ONLY) and show whether accept ran:
#   sudo bash fetch-report.sh
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[ "$EUID" -eq 0 ] || { echo "Run with sudo: sudo bash $0" >&2; exit 1; }
HERE=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
U=${SUDO_USER:?run via sudo}
PART=$(for d in $(lsblk -dno NAME,TRAN | awk '$2=="usb"{print $1}'); do
         lsblk -lnpo NAME,PARTLABEL "/dev/$d" | awk '$2=="INTEGRITY"{print $1}'; done)
{ [ -n "$PART" ] && [ "$(echo "$PART" | wc -l)" = 1 ]; } || { echo "Need exactly one integrity stick plugged in." >&2; exit 1; }
M=$(mktemp -d)
{ findmnt -rno TARGET -S "$PART" || true; } | while read -r mp; do umount "$mp" || true; done
mount -o ro,nodev,nosuid,noexec "$PART" "$M"
trap 'umount "$M" 2>/dev/null; rmdir "$M" 2>/dev/null' EXIT
OUT="$HERE/../report"; mkdir -p "$OUT"
# newest by name, but never one named in the future (a stick used while the clock was set ahead)
LIMIT="$(date -d '+10 min' +%Y-%m-%d_%H%M%S).json.gz"
NEW=$(find "$M/reports" -maxdepth 1 -name '*.json.gz' -printf '%f\n' | LC_ALL=C sort | awk -v l="$LIMIT" '$0 <= l' | tail -1)
FUTURE=$(find "$M/reports" -maxdepth 1 -name '*.json.gz' -printf '%f\n' | awk -v l="$LIMIT" '$0 > l' | wc -l)
[ -n "$NEW" ] || { echo "No reports on the stick." >&2; exit 1; }
B=${NEW%.json.gz}
for f in "$B.txt" "$B.json.gz" "$B.exceptions.json"; do [ -f "$M/reports/$f" ] && cp "$M/reports/$f" "$OUT/"; done
# the newest session record (screen recording + step logs + live-system facts), never one named in the future
SES=$(find "$M/sessions" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' 2>/dev/null | LC_ALL=C sort | awk -v l="${LIMIT%.json.gz}" '$0 <= l' | tail -1)
if [ -n "$SES" ]; then
  rm -rf "${OUT:?}/session-$SES"; cp -r --no-dereference "$M/sessions/$SES" "$OUT/session-$SES"
fi
{
  echo "newest report: $B"
  echo "newest session record: ${SES:-none} (replay the screen:  scriptreplay -t terminal.timing terminal.log)"
  [ "$FUTURE" = 0 ] || echo "WARNING: $FUTURE report(s) on the stick are named in the FUTURE (clock was set ahead?): ignored"
  echo "reports on stick: $(find "$M/reports" -maxdepth 1 -name '*.json.gz' | wc -l)"
  for f in baseline/baseline.json.gz reference/approved.json reference/rules.json reference/claude/.items reference/boot/manifest.json; do
    if [ -e "$M/$f" ]; then echo "$f: $(stat -c '%y %s bytes' "$M/$f")"; else echo "$f: MISSING"; fi
  done
  echo "approved items: $(python3 -I -c 'import json,sys;print(len(json.load(open(sys.argv[1]))))' "$M/reference/approved.json" 2>/dev/null || echo none)"
  echo "restore runs: $(find "$M/restore-backups" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l)"
} > "$OUT/stick-status.txt"
chown -R "$U:$U" "$OUT"; find "$OUT" -type f -exec chmod 600 {} +; find "$OUT" -type d -exec chmod 700 {} +
cat "$OUT/stick-status.txt"
echo "REPORT-COPIED"
