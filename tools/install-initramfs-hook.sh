#!/bin/bash
# Optional, on your normal computer:   sudo bash tools/install-initramfs-hook.sh
# Installs an apt hook that rebuilds the initrd after package updates (see the comment in 99rebuild-initramfs),
# so the integrity check does not report a stale initrd after every library update.
# Undo:  sudo rm /etc/apt/apt.conf.d/99rebuild-initramfs
set -euo pipefail
[ "$EUID" -eq 0 ] || { echo "Run with sudo: sudo bash $0" >&2; exit 1; }
HERE=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
DST=/etc/apt/apt.conf.d/99rebuild-initramfs
if [ -e "$DST" ] && ! cmp -s "$HERE/99rebuild-initramfs" "$DST"; then
  cp -a "$DST" "$DST.bak-$(date +%Y%m%d%H%M%S)"; echo "Saved the existing file next to it (.bak-...)."
fi
install -m 644 -o root -g root "$HERE/99rebuild-initramfs" "$DST"
cmp -s "$HERE/99rebuild-initramfs" "$DST" && echo "Installed $DST.   Undo:  sudo rm $DST"
