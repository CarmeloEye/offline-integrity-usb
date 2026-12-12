#!/bin/bash
# Update the tool on an existing integrity stick:  sudo bash update-stick.sh
# Copies integrity, integrity.py, start, README.txt and START-HERE.txt onto the stick's INTEGRITY partition, and
# puts two boot files (BOOT/GRUB/GRUB.CFG, CASPER.IMG) on the stick's EFI partition so it boots ONLY from itself.
# Nothing else on the stick changes (config.json, reports, approvals, rules copy, baseline; the Ubuntu ISO part).
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[ "$EUID" -eq 0 ] || { echo "Run with sudo: sudo bash $0" >&2; exit 1; }
HERE=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
SRC=$(cd "$HERE/../src" && pwd); PROFILES=$(cd "$HERE/../profiles" && pwd)

# The INTEGRITY partition must be on a USB disk, and there must be exactly one.
PARTS=$(for d in $(lsblk -dno NAME,TRAN | awk '$2=="usb"{print $1}'); do
          lsblk -lnpo NAME,PARTLABEL "/dev/$d" | awk '$2=="INTEGRITY"{print $1}'; done)
[ -n "$PARTS" ] || { echo "No INTEGRITY partition on a USB stick found. Plug the stick in." >&2; exit 1; }
[ "$(echo "$PARTS" | wc -l)" = 1 ] || { echo "More than one INTEGRITY stick plugged in: unplug the others." >&2; exit 1; }
PART=$PARTS
[ "$(lsblk -no FSTYPE "$PART")" = ext4 ] || { echo "$PART is not the ext4 INTEGRITY partition. Stopping." >&2; exit 1; }

M=$(mktemp -d)
{ findmnt -rno TARGET -S "$PART" || true; } | while read -r mp; do umount "$mp" || true; done
mount -o nodev,nosuid,noexec "$PART" "$M"
trap 'set +e; mountpoint -q "$M" && umount "$M"; rmdir "$M" 2>/dev/null; true' EXIT
{ [ -f "$M/config.json" ] && [ -d "$M/reference" ]; } || { echo "$PART does not look like an integrity stick. Stopping." >&2; exit 1; }
# profile: keep the stick's distro (old sticks without one: Ubuntu), refreshed from profiles/ here
PROF=$(python3 -I -c "import json,os,sys;p=sys.argv[1];print(json.load(open(p))['id'] if os.path.exists(p) else 'ubuntu')" "$M/profile.json")
[ -f "$PROFILES/$PROF.json" ] || { echo "The stick's profile '$PROF' is unknown here. Stopping." >&2; exit 1; }
LIVE=$(python3 -I -c "import json,sys;print(json.load(open(sys.argv[1])).get('live',''))" "$PROFILES/$PROF.json")
KB_LAYOUT=$(python3 -I -c "import json,sys;print(json.load(open(sys.argv[1])).get('keyboard_layout','us'))" "$M/config.json")
KB_VARIANT=$(python3 -I -c "import json,sys;print(json.load(open(sys.argv[1])).get('keyboard_variant',''))" "$M/config.json")
# Checked BEFORE anything is changed - boot ONLY from this stick: GRUB's menu + casper's live medium pinned to the stick's own USB id (see
# stick-boot/make-stick-boot.sh). Two files on the stick's EFI partition; the Ubuntu ISO part is not touched.
DISK=/dev/$(lsblk -no PKNAME "$PART")
BYID=$(for l in /dev/disk/by-id/usb-*; do case "$l" in *-part*) continue;; esac
         [ "$(readlink -f "$l")" = "$DISK" ] && basename "$l"; done || true)
{ [ -n "$BYID" ] && [ "$(echo "$BYID" | wc -l)" = 1 ]; } || { echo "Cannot tell the stick's USB id. Stopping." >&2; exit 1; }
ESP=${DISK}2
if [ "$LIVE" = casper ]; then
  { [ "$(lsblk -no FSTYPE "$ESP")" = vfat ] && [ "$(lsblk -no PARTLABEL "$ESP")" = Appended2 ]; } \
    || { echo "$ESP is not the stick's live EFI partition. Stopping." >&2; exit 1; }
fi
OLD=$( { cat "$M/integrity.py" "$M/integrity" "$M/config.json" "$M/start" 2>/dev/null || true; cat "$M/profile.json" 2>/dev/null || true; } | sha256sum | cut -c1-16)   # older sticks lack start/profile.json
install -m 755 "$SRC/integrity" "$SRC/integrity.py" "$SRC/start" "$M/"
install -m 644 "$SRC/README.txt" "$SRC/START-HERE.txt" "$M/"
install -m 644 "$PROFILES/$PROF.json" "$M/profile.json"
cmp -s "$PROFILES/$PROF.json" "$M/profile.json" || { echo "Copy of profile.json does not match. Stopping." >&2; exit 1; }
for f in integrity integrity.py start README.txt START-HERE.txt; do cmp -s "$SRC/$f" "$M/$f" || { echo "Copy of $f does not match. Stopping." >&2; exit 1; }; done
NEW=$({ cat "$M/integrity.py" "$M/integrity" "$M/config.json" "$M/start"; cat "$M/profile.json" 2>/dev/null || true; } | sha256sum | cut -c1-16)
sync

if [ "$LIVE" = casper ]; then
  B=$(mktemp -d); E=$(mktemp -d)
  # (every step may fail harmlessly - e.g. already unmounted - and must never stop the rest of the cleanup)
  trap 'set +e; mountpoint -q "$E" && umount "$E"; mountpoint -q "$M" && umount "$M"; rmdir "$E" "$M" 2>/dev/null; rm -f "$B/grub.cfg" "$B/casper.img"; rmdir "$B" 2>/dev/null; true' EXIT
  KB_LAYOUT=$KB_LAYOUT KB_VARIANT=$KB_VARIANT bash "$SRC/stick-boot/make-stick-boot.sh" "$BYID" "$B" >/dev/null
  { findmnt -rno TARGET -S "$ESP" || true; } | while read -r mp; do umount "$mp" || true; done
  mount -o nodev,nosuid,noexec "$ESP" "$E"
  mkdir -p "$E/BOOT/GRUB"
  install -m 644 "$B/grub.cfg" "$E/BOOT/GRUB/GRUB.CFG"; install -m 644 "$B/casper.img" "$E/BOOT/GRUB/CASPER.IMG"
  sync
  if ! cmp -s "$B/grub.cfg" "$E/BOOT/GRUB/GRUB.CFG" || ! cmp -s "$B/casper.img" "$E/BOOT/GRUB/CASPER.IMG"; then
    echo "The boot files on the stick do not match. Stopping." >&2; exit 1
  fi
  umount "$E"
  echo "Boot pinned to this stick ($BYID): the menu must say '(integrity stick: boots only from this stick)'."
else
  echo "NOTE: boot pinning and text mode are not available for $PROF (live system: $LIVE) yet - the stick"
  echo "      boots like the plain ISO; type the start line from the card. See docs/design.md."
fi
echo "Stick updated ($PART). Old fingerprint: $OLD"
echo "   NEW tool fingerprint: $NEW   <- write this down; the old one is no longer valid."
