#!/bin/bash
# Build the integrity USB:  sudo bash tools/build-usb.sh /path/to/live.iso [iso-signing-key-file]
# The ISO must be the official live ISO of the distro installed on this computer, with the distro's signed
# checksum files next to it, as downloaded from the distro (names per profile: Ubuntu SHA256SUMS + .gpg,
# Debian SHA256SUMS + .sign, Mint sha256sum.txt + .gpg). The key file is only needed where the profile says so
# (Mint); it is accepted only if it is the key pinned by fingerprint in the profile.
# Writes the verified live ISO to a USB stick (ERASES THE STICK), then adds an
# INTEGRITY partition with the tool, your disk's IDs and a copy of your rules.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[ "$EUID" -eq 0 ] || { echo "Run with sudo: sudo bash $0" >&2; exit 1; }
HERE=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
SRC=$(cd "$HERE/../src" && pwd); PROFILES=$(cd "$HERE/../profiles" && pwd)
ISO=$(readlink -f "${1:?usage: sudo bash tools/build-usb.sh /path/to/live.iso [iso-signing-key-file]}")
ISO_KEY=${2:-}
# Which distro profile: from this computer's /etc/os-release (the stick checks THIS installation)
OSID=$(sed -n 's/^ID="\{0,1\}\([a-z0-9._-]*\)"\{0,1\}$/\1/p' /etc/os-release | head -1)
case "${OSID:-}" in ubuntu) PROF=ubuntu ;; debian) PROF=debian ;; linuxmint) PROF=mint ;;
  *) echo "Distro '${OSID:-?}' has no profile in profiles/. Supported: ubuntu, debian, linuxmint." >&2; exit 1 ;; esac
python3 -I -c "import json,sys;d=json.load(open(sys.argv[1]));s=d.get('status','');print('Profile:',d['name'],'-',s)" "$PROFILES/$PROF.json"
USER_HOME=$(getent passwd "${SUDO_USER:?run via sudo from your account}" | cut -d: -f6)

echo "== 1/6 Verifying the ISO (distro signature with a pinned key + SHA-256)"
# the ISO must be the live system of THIS computer's release (e.g. 26.04, 13, 22.3 appear in the official names)
VID=$(sed -n 's/^VERSION_ID="\{0,1\}\([0-9.]*\)"\{0,1\}$/\1/p' /etc/os-release | head -1)
case "$(basename -- "$ISO")" in
  *-"${VID:?no VERSION_ID in /etc/os-release}".*|*-"$VID"-*) ;;
  *) echo "$(basename -- "$ISO") is not the live ISO of this computer's release ${VID:-?}. Stopping." >&2; exit 1 ;;
esac
EXPECTED=$(bash "$HERE/iso-verify.sh" "$ISO" "$PROFILES/$PROF.json" "$ISO_KEY") || { echo "Stopping." >&2; exit 1; }
[[ "$EXPECTED" =~ ^[0-9a-f]{64}$ ]] || { echo "ISO check gave no signed checksum. Stopping." >&2; exit 1; }

echo "== 2/6 Choose the USB stick"
lsblk -d -o NAME,SIZE,TRAN,MODEL,SERIAL | awk 'NR==1 || $3=="usb"'
USBS=$(lsblk -dno NAME,TRAN | awk '$2=="usb"{print $1}')
[ -n "$USBS" ] || { echo "No USB stick found. Plug it in and run again." >&2; exit 1; }
if [ "$(echo "$USBS" | wc -l)" = 1 ]; then
  read -rp "Only one USB stick found: $USBS. Press Enter to choose it (or type its NAME from the first column): " NAME
  NAME=${NAME:-$USBS}
else
  read -rp "Type the NAME (first column, e.g. sda) of the stick to ERASE: " NAME
fi
NAME=${NAME#/dev/}
# Typed the MODEL instead of the NAME? Map it, but only if exactly one USB disk has that model.
if ! [[ "$NAME" =~ ^sd[a-z]+$ ]]; then
  M=$(for d in $USBS; do if [ "$(lsblk -dno MODEL "/dev/$d" | sed 's/ *$//')" = "$NAME" ]; then echo "$d"; fi; done)
  [ -n "$M" ] && [ "$(echo "$M" | wc -l)" = 1 ] && NAME=$M
fi
[[ "$NAME" =~ ^sd[a-z]+$ ]] || { echo "Please type a whole-disk name like sda (not a partition)." >&2; exit 1; }
DEV=/dev/$NAME
[ -b "$DEV" ] || { echo "$DEV is not a disk." >&2; exit 1; }
[ "$(lsblk -dno TRAN "$DEV")" = usb ] || { echo "$DEV is not a USB disk. Refusing." >&2; exit 1; }
for mp in $(lsblk -nro MOUNTPOINTS "$DEV" | tr '\n' ' '); do
  case "$mp" in /|/boot|/boot/*|/home|/home/*|/usr|/var|/etc) echo "$DEV holds the system folder $mp. Refusing." >&2; exit 1;; esac
done
ID="$(lsblk -dno SERIAL,SIZE,MODEL "$DEV")"
SIZE=$(lsblk -bdno SIZE "$DEV"); ISOSZ=$(stat -c%s "$ISO")
[ "$SIZE" -ge $((ISOSZ + 1024*1024*1024)) ] || { echo "Stick too small (need ISO + 1 GB)." >&2; exit 1; }
lsblk -o NAME,SIZE,FSTYPE,LABEL,MOUNTPOINTS "$DEV"
read -rp "EVERYTHING on $DEV ($ID) will be erased. Type ERASE to continue: " OK
[ "$OK" = ERASE ] || { echo "Cancelled."; exit 1; }
[ "$(lsblk -dno SERIAL,SIZE,MODEL "$DEV" 2>/dev/null)" = "$ID" ] || { echo "The device changed since you chose it. Stopping." >&2; exit 1; }

echo "== 3/6 Writing the ISO"
# The desktop auto-mounts sticks - also a filesystem on the WHOLE stick (no partitions), e.g. NTFS.
# Unmount everything on it; never write under a live mount.
unmount_all() {
  for p in $(lsblk -lnpo NAME "$DEV"); do
    { findmnt -rno TARGET -S "$p" || true; } | while read -r mp; do umount "$mp" 2>/dev/null || umount -l "$mp" || true; done
  done
  udevadm settle
  if lsblk -nro MOUNTPOINTS "$DEV" | grep -q .; then
    echo "Something on $DEV is still mounted ($(lsblk -nro MOUNTPOINTS "$DEV" | tr '\n' ' ')). Stopping." >&2; exit 1
  fi
}
unmount_all
dd if="$ISO" of="$DEV" bs=4M conv=fsync oflag=direct status=progress
sync
echo "   Read-back check against the distro's signed checksum ..."
# hash what is ON THE STICK, not the ISO file again: the file could have been swapped since it was checked
if [ "$(head -c "$ISOSZ" "$DEV" | sha256sum | cut -c1-64)" != "$EXPECTED" ]; then
  echo "The stick does NOT hold the signed ISO. Stopping (try another stick, check the ISO folder)." >&2; exit 1
fi
echo "   Stick content = the distro's signed ISO (SHA-256 matches)."

echo "== 4/6 Adding the INTEGRITY partition"
udevadm settle; unmount_all                       # the freshly written ISO may have been auto-mounted
sgdisk -e "$DEV" >/dev/null                      # move the backup GPT to the end of the stick
sgdisk -n 0:0:0 -t 0:8300 -c 0:INTEGRITY "$DEV" >/dev/null 2>&1 || true   # may only complain that the kernel was busy
partx -a "$DEV" 2>/dev/null || true; partx -u "$DEV" 2>/dev/null || true; udevadm settle
PART=$(lsblk -lnpo NAME,PARTLABEL "$DEV" | awk '$2=="INTEGRITY"{print $1}')
[ -n "$PART" ] || { echo "Could not find the new partition." >&2; exit 1; }
mkfs.ext4 -F -q -L INTEGRITY "$PART"             # -F: the partition was created just now; old leftovers are ignored
udevadm settle; { findmnt -rno TARGET -S "$PART" || true; } | while read -r mp; do umount "$mp" || true; done

echo "== 5/6 Copying the tool, disk IDs and rules reference"
M=$(mktemp -d); mount "$PART" "$M"
trap 'set +e; mountpoint -q "$M" && umount "$M"; rmdir "$M" 2>/dev/null; true' EXIT
install -m 755 "$SRC/integrity" "$SRC/integrity.py" "$SRC/start" "$M/"
install -m 644 "$SRC/README.txt" "$SRC/START-HERE.txt" "$M/"
install -m 644 "$PROFILES/$PROF.json" "$M/profile.json"
# Identify the disk from what is really mounted (not from /etc/crypttab): root -> [LV] -> [crypt] -> partition -> disk
ROOTDEV=$(findmnt -no SOURCE /)
CHAIN=$(lsblk -nslpo NAME,TYPE "$ROOTDEV")
ROOTPART=$(echo "$CHAIN" | awk '!f && $2=="part"{print $1; f=1}')
if echo "$CHAIN" | awk '{print $2}' | grep -qx crypt; then
  LUKSPART=$ROOTPART; LUKS=$(cryptsetup luksUUID "$LUKSPART")
  if echo "$CHAIN" | awk '{print $2}' | grep -qx lvm; then LAYOUT=luks-lvm; else LAYOUT=luks; fi
else
  LUKSPART=""; LUKS=""; LAYOUT=plain
fi
[ -n "$ROOTPART" ] || { echo "Cannot find the partition under / ($ROOTDEV). Stopping." >&2; umount "$M"; exit 1; }
[ "$(findmnt -no FSTYPE /)" = ext4 ] || { echo "The root filesystem is not ext4: not supported yet (it must be mountable strictly read-only). Stopping." >&2; umount "$M"; exit 1; }
DISK=/dev/$(lsblk -dno PKNAME "$ROOTPART")
EFIPART=$(findmnt -no SOURCE /boot/efi) || { echo "No EFI partition at /boot/efi: only UEFI machines are supported. Stopping." >&2; umount "$M"; exit 1; }
if mountpoint -q /boot; then BOOTPART=$(findmnt -no SOURCE /boot); else BOOTPART=""; fi
for p in $BOOTPART "$EFIPART"; do
  [ "/dev/$(lsblk -dno PKNAME "$p")" = "$DISK" ] || { echo "$p is not on the same disk as the root filesystem. Stopping." >&2; umount "$M"; exit 1; }
done
[ -z "$BOOTPART" ] || [ "$(findmnt -no FSTYPE /boot)" = ext4 ] || { echo "/boot is not ext4: not supported yet. Stopping." >&2; umount "$M"; exit 1; }
# Keyboard of this computer (the stick's text mode and live session use the same)
KBL=$(sed -n 's/^XKBLAYOUT="\{0,1\}\([^",]*\).*/\1/p' /etc/default/keyboard 2>/dev/null | head -1)
KBV=$(sed -n 's/^XKBVARIANT="\{0,1\}\([^",]*\).*/\1/p' /etc/default/keyboard 2>/dev/null | head -1)
LUKS_PU=""; [ -n "$LUKSPART" ] && LUKS_PU=$(lsblk -dno PARTUUID "$LUKSPART")
VG=""; LV=""; if [ "$LAYOUT" = luks-lvm ]; then VG=$(lvs --noheadings -o vg_uuid "$ROOTDEV" | tr -d ' '); LV=$(lvs --noheadings -o lv_uuid "$ROOTDEV" | tr -d ' '); fi
BOOT_U=""; BOOT_PU=""; if [ -n "$BOOTPART" ]; then BOOT_U=$(findmnt -no UUID /boot); BOOT_PU=$(lsblk -dno PARTUUID "$BOOTPART"); fi
# values go in through the environment, never pasted into code
C_LAYOUT=$LAYOUT C_HOME=$USER_HOME C_ROOT=$(findmnt -no UUID /) C_ROOT_PU=$(lsblk -dno PARTUUID "$ROOTPART") \
C_EFI=$(findmnt -no UUID /boot/efi) C_EFI_PU=$(lsblk -dno PARTUUID "$EFIPART") \
C_DISK=$(lsblk -dno SERIAL,MODEL "$DISK" | tr -s ' ' | sed 's/ *$//') C_KBL=${KBL:-us} C_KBV=${KBV:-} \
C_CLAUDE=$([ -d "$USER_HOME/.claude" ] && echo 1) C_RULES=$([ -f "$USER_HOME/.claude/CLAUDE.md" ] && echo 1) \
C_RO=$([ -f "$USER_HOME/.claude/CLAUDE.md" ] && [ ! -w "$USER_HOME/.claude/CLAUDE.md" ] && echo 1) \
C_LUKS=$LUKS C_LUKS_PU=$LUKS_PU C_VG=$VG C_LV=$LV C_BOOT=$BOOT_U C_BOOT_PU=$BOOT_PU \
python3 -I - "$M/config.json" <<'PYEOF'
import json, os, sys
e = os.environ.get
c = {"layout": e("C_LAYOUT"), "home": e("C_HOME"), "root_uuid": e("C_ROOT"), "efi_uuid": e("C_EFI"),
     "efi_partuuid": e("C_EFI_PU"), "disk_id": e("C_DISK"), "keyboard_layout": e("C_KBL"), "keyboard_variant": e("C_KBV", ""),
     # Claude Code configuration: checked only if this computer has it (no backup copy unless you add one)
     "claude_check": bool(e("C_CLAUDE")), "claude_rules_file": bool(e("C_RULES")),
     "claude_rules_readonly": bool(e("C_RO")), "claude_rules_backup": ""}
if c["layout"] == "plain":
    c["root_partuuid"] = e("C_ROOT_PU")
else:
    c.update(luks_uuid=e("C_LUKS"), luks_partuuid=e("C_LUKS_PU"))
if c["layout"] == "luks-lvm":
    c.update(vg_uuid=e("C_VG"), root_lv_uuid=e("C_LV"))
if e("C_BOOT"):
    c.update(boot_uuid=e("C_BOOT"), boot_partuuid=e("C_BOOT_PU"))
need = [k for k, v in c.items() if not k.startswith(("keyboard_variant", "claude_")) and not str(v or "").strip()]
if need:
    sys.exit(f"could not read: {need}")
json.dump(c, open(sys.argv[1], "w"), indent=1)
PYEOF
[ -s "$M/config.json" ] || { echo "Could not read all disk IDs. Stopping." >&2; umount "$M"; exit 1; }
echo "   Layout: $LAYOUT, keyboard ${KBL:-us}${KBV:+ ($KBV)}, profile $PROF"
python3 -I "$M/integrity.py" snapshot-ref --root / --usb "$M"
mkdir -p "$M/reports" "$M/baseline"
FP=$({ cat "$M/integrity.py" "$M/integrity" "$M/config.json" "$M/start"; cat "$M/profile.json" 2>/dev/null || true; } | sha256sum | cut -c1-16)
sync; umount "$M"; rmdir "$M"

echo "   Pinning the boot to this stick (two files on its EFI partition) ..."
bash "$HERE/update-stick.sh" | tail -n 1

echo "== 6/6 Done"
echo "   Tool fingerprint: $FP   <- write this down (paper/phone). The USB prints it at every run."
echo "   Next: shut down, boot from the stick (F12/Esc boot menu), choose 'Try Ubuntu', connect to the"
echo "   internet, open a terminal and type the line from integrity-card.txt (it finds the stick you booted from)"
echo "   (every following step is a YES/NO question; see README.txt)"
