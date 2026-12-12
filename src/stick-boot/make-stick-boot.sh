#!/bin/bash
# Build the two files that make the stick boot ONLY from itself:   bash make-stick-boot.sh USB-ID OUTDIR
#   USB-ID = the stick's name in /dev/disk/by-id without "-partN", e.g. usb-Vendor_Model_SERIAL-0:0
# grub.cfg   - read by the stick's own GRUB from the stick's EFI partition (/boot/grub): it never searches other disks
#              for a menu, boots the stick's own Ubuntu partition, and tells casper to use only this stick;
# casper.img - a tiny extra initrd with /etc/casper.conf: casper waits up to 60 s for THIS stick and never scans other
#              disks for a live system (if the stick is not found it stops with an error - it fails safe);
#              and, for the "text mode" menu entry only, one extra casper step (99integrity) that runs the
#              guided check by itself on the first text screen, from THIS stick's INTEGRITY partition.
# Optional 3rd argument (tests only): another device path for the INTEGRITY partition.
set -euo pipefail
ID=$1; OUT=$2; HERE=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
# keyboard of the computer the stick checks (from the stick's config.json; default US), active from boot on
KBL=${KB_LAYOUT:-us}; KBV=${KB_VARIANT:-}
{ [[ "$KBL" =~ ^[a-z0-9_]{1,16}$ ]] && [[ "$KBV" =~ ^[a-z0-9_]{0,32}$ ]]; } || { echo "Bad keyboard layout/variant: '$KBL' '$KBV'" >&2; exit 1; }
KBD="keyboard-configuration/layoutcode=$KBL${KBV:+ keyboard-configuration/variantcode=$KBV}"
[[ "$ID" =~ ^usb-[A-Za-z0-9_.:-]+$ ]] || { echo "Not a USB by-id name: $ID" >&2; exit 1; }
MEDIA="/dev/disk/by-id/${ID}-part1"
INTEG=${3:-/dev/disk/by-id/${ID}-part4}
[[ "$INTEG" =~ ^/dev/disk/by-id/[A-Za-z0-9_.:-]+$ ]] || { echo "Bad INTEGRITY path: $INTEG" >&2; exit 1; }
mkdir -p "$OUT"; W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir -p "$W/etc" "$W/scripts/casper-bottom" "$W/scripts/casper-premount"
# casper-bottom: Ubuntu's steps WITHOUT 13swap (it would switch on a swap partition found on the internal
# disk, i.e. write to it), plus our text-mode step
grep -v '^/scripts/casper-bottom/13swap ' "$HERE/ORDER.orig" > "$W/scripts/casper-bottom/ORDER"
printf '/scripts/casper-bottom/99integrity "$@"\n[ -e /conf/param.conf ] && . /conf/param.conf\n' >> "$W/scripts/casper-bottom/ORDER"
sed "s#@INTEGRITY@#$INTEG#g" "$HERE/99integrity" > "$W/scripts/casper-bottom/99integrity"
# casper-premount (sourced in casper's own shell before the medium is searched): if THIS stick is not
# found, stop - never offer to download and boot a live system from the network instead
{ cat "$HERE/premount-ORDER.orig"; echo 'do_interactive_netmount() { return 1; }   # integrity stick: no netboot fallback'; } \
  > "$W/scripts/casper-premount/ORDER"
{ cat "$HERE/casper.conf.orig"; echo; echo "# integrity stick: use ONLY this stick as the live medium, never scan other disks"
  echo "export LIVEMEDIA=\"$MEDIA\""; echo "export LIVEMEDIA_TIMEOUT=60"; } > "$W/etc/casper.conf"
# byte-for-byte reproducible (verify-stick.sh rebuilds it and compares): fixed modes, times and inode numbers
chmod 755 "$W/etc" "$W/scripts" "$W/scripts/casper-bottom" "$W/scripts/casper-premount" "$W/scripts/casper-bottom/99integrity"
chmod 644 "$W/etc/casper.conf" "$W/scripts/casper-bottom/ORDER" "$W/scripts/casper-premount/ORDER"
LIST=(etc etc/casper.conf scripts scripts/casper-bottom scripts/casper-bottom/ORDER scripts/casper-bottom/99integrity
      scripts/casper-premount scripts/casper-premount/ORDER)
(cd "$W" && touch -h -d @0 "${LIST[@]}" && printf '%s\n' "${LIST[@]}" | cpio -o -H newc -R 0:0 --reproducible --quiet) > "$OUT/casper.img"
sed -e "s#@MEDIA@#$MEDIA#g" -e "s#@KBD@#$KBD#g" "$HERE/grub.cfg.in" > "$OUT/grub.cfg"
echo "built $OUT/grub.cfg and $OUT/casper.img for $MEDIA"
