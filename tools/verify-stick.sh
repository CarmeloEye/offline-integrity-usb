#!/bin/bash
# Is the integrity stick still intact?   sudo bash tools/verify-stick.sh /path/to/live.iso [iso-signing-key-file]
# READ-ONLY: changes nothing.
# Run it on your normal computer, with the stick plugged in and the same live ISO it was built from. It checks:
#   1. the stick's INTEGRITY partition is cleanly unmounted (no hidden journal writes) - mounted read-only;
#   2. the ISO here is still the one the distro signed (tools/iso-verify.sh: pinned key, SHA-256); the ISO is then
#      opened once and every comparison below reads that same open file;
#   3. the stick's live part is byte-for-byte that ISO: boot code + all its partitions; the partition table still
#      puts them exactly where the ISO has them; the EFI partition is compared file by file (the ISO's files
#      unchanged + exactly the two boot-pinning files, for casper-based distros);
#   4. the tool on the stick is identical to the tested files here, and prints its fingerprint.
# Not compared: the partition tables themselves (the build added the INTEGRITY partition on purpose).
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[ "$EUID" -eq 0 ] || { echo "Run with sudo: sudo bash $0 /path/to/live.iso" >&2; exit 1; }
HERE=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
SRC=$(cd "$HERE/../src" && pwd); PROFILES=$(cd "$HERE/../profiles" && pwd)
ISO=$(readlink -f "${1:?usage: sudo bash tools/verify-stick.sh /path/to/live.iso [iso-signing-key-file]}")
ISO_KEY=${2:-}
PROBLEMS=0
bad() { echo "   PROBLEM: $*"; PROBLEMS=$((PROBLEMS + 1)); }
M=""; PIN=$(mktemp -d)
trap 'set +e; [ -n "$M" ] && mountpoint -q "$M" && umount "$M"; [ -n "$M" ] && rmdir "$M" 2>/dev/null; rm -f "$PIN/grub.cfg" "$PIN/casper.img"; rmdir "$PIN" 2>/dev/null; true' EXIT

echo "== 1/4 Find the stick and open its INTEGRITY partition read-only"
PARTS=$(for d in $(lsblk -dno NAME,TRAN | awk '$2=="usb"{print $1}'); do
          lsblk -lnpo NAME,PARTLABEL "/dev/$d" | awk '$2=="INTEGRITY"{print $1}'; done)
{ [ -n "$PARTS" ] && [ "$(echo "$PARTS" | wc -l)" = 1 ]; } || { echo "   Need exactly one integrity stick plugged in." >&2; exit 1; }
DEV=/dev/$(lsblk -dno PKNAME "$PARTS")
echo "   $DEV ($(lsblk -dno MODEL,SIZE "$DEV" | tr -s ' '))"
# The desktop may have auto-mounted the INTEGRITY partition (possibly writable): unmount it first, so
# nothing writes to it while we look. Then mount it read-only without replaying its journal (noload).
{ findmnt -rno TARGET -S "$PARTS" || true; } | while read -r mp; do umount "$mp" || { echo "   Could not unmount $mp. Close any window showing the stick and try again." >&2; exit 1; }; done
# A journal with unreplayed writes would be applied by a normal mount (as on the live system), but not
# by this read-only 'noload' mount: what we compare would not be what runs. So it must be clean.
FEAT=$(dumpe2fs -h "$PARTS" 2>/dev/null | sed -n 's/^Filesystem features: *//p') \
  || { echo "   Cannot read the stick's filesystem header. Stopping." >&2; exit 1; }
[ -n "$FEAT" ] || { echo "   Cannot read the stick's filesystem header. Stopping." >&2; exit 1; }
case " $FEAT " in
  *" needs_recovery "*|*" orphan_present "*)
    echo "   PROBLEM: the stick's filesystem has unfinished journal writes (not cleanly unmounted, or tampered)."
    echo "STICK NOT OK: its files cannot be compared reliably. Rebuild it (tools/build-usb.sh) or update it (tools/update-stick.sh)."
    exit 1 ;;
esac
M=$(mktemp -d)
mount -o ro,noload,nodev,nosuid,noexec "$PARTS" "$M"
# the stick's profile (old sticks without one: Ubuntu) and keyboard decide the keyring and the boot files
PROF=$(python3 -I -c "import json,os,sys;p=sys.argv[1];print(json.load(open(p))['id'] if os.path.exists(p) else 'ubuntu')" "$M/profile.json")
{ [[ "$PROF" =~ ^[a-z0-9]{1,32}$ ]] && [ -f "$PROFILES/$PROF.json" ]; } \
  || { echo "   The stick's profile id is not a known distro. Stopping." >&2; exit 1; }    # never a path from the stick
LIVE=$(python3 -I -c "import json,sys;print(json.load(open(sys.argv[1])).get('live',''))" "$PROFILES/$PROF.json")
KB_LAYOUT=$(python3 -I -c "import json,sys;print(json.load(open(sys.argv[1])).get('keyboard_layout','us'))" "$M/config.json")
KB_VARIANT=$(python3 -I -c "import json,sys;print(json.load(open(sys.argv[1])).get('keyboard_variant',''))" "$M/config.json")
echo "   profile $PROF, keyboard $KB_LAYOUT${KB_VARIANT:+ ($KB_VARIANT)}"

echo "== 2/4 The live ISO on this computer"
if EXPECTED=$(bash "$HERE/iso-verify.sh" "$ISO" "$PROFILES/$PROF.json" "$ISO_KEY") && [[ "$EXPECTED" =~ ^[0-9a-f]{64}$ ]]; then
  echo "   OK: signed by the distro, checksum matches"
else
  echo "   The ISO file here is not the signed one: cannot compare the stick against it. Stopping." >&2; exit 1
fi

echo "== 3/4 Live part of the stick vs the signed ISO (reads the whole ISO, a few minutes)"
# The only intended change (casper-based distros): two boot files on the stick's EFI partition that make it
# boot ONLY from itself (built here again for this stick's USB id and keyboard, and compared file by file).
BYID=$(for l in /dev/disk/by-id/usb-*; do case "$l" in *-part*) continue;; esac
         [ "$(readlink -f "$l")" = "$DEV" ] && basename "$l"; done || true)
{ [ -n "$BYID" ] && [ "$(echo "$BYID" | wc -l)" = 1 ]; } || { echo "   Cannot tell the stick's USB id. Stopping." >&2; exit 1; }
if [ "$LIVE" = casper ]; then
  KB_LAYOUT=$KB_LAYOUT KB_VARIANT=$KB_VARIANT bash "$SRC/stick-boot/make-stick-boot.sh" "$BYID" "$PIN" >/dev/null
fi
python3 -I - "$ISO" "$DEV" "$SRC/stick-boot/fatread.py" "$PIN" "$EXPECTED" <<'EOF' || PROBLEMS=$((PROBLEMS + 1))
import hashlib, json, os, subprocess, sys, tempfile
iso, dev, fatread, pin, expected = sys.argv[1:6]
# The ISO is opened ONCE: hashed against the distro's signed checksum, and every later read (partition table,
# EFI partition, compared ranges) comes from this same open file - never from the path again.
fi = open(iso, "rb")
h = hashlib.sha256()
for chunk in iter(lambda: fi.read(8 << 20), b""):
    h.update(chunk)
if h.hexdigest() != expected:
    print("   PROBLEM: the ISO file changed since it was verified. Stopping the comparison."); sys.exit(1)
isosz = os.fstat(fi.fileno()).st_size
def iso_copy(regions, size):                     # a sparse temp file holding only these regions of the opened ISO
    t = tempfile.NamedTemporaryFile(); t.truncate(size)
    for s, e in regions:
        fi.seek(s); t.seek(s); t.write(fi.read(e - s))
    t.flush(); return t
def table(p):
    return json.loads(subprocess.run(["sfdisk", "-J", p], capture_output=True, text=True, check=True).stdout)["partitiontable"]
iso_pt = iso_copy([(0, min(isosz, 2 << 20)), (max(0, isosz - (2 << 20)), isosz)], isosz)   # MBR/GPT + backup GPT
ti, td = table(iso_pt.name), table(dev)
ip, dp = ti["partitions"], td["partitions"]
ok = True
for n, a in enumerate(ip):
    b = dp[n] if n < len(dp) else None
    if not b or (a["start"], a["size"], a["type"].upper()) != (b["start"], b["size"], b["type"].upper()):
        print(f"   PROBLEM: partition {n + 1} on the stick is not where the ISO has it"); ok = False
extra = [p.get("name") for p in dp[len(ip):]]
if extra != ["INTEGRITY"]:
    print(f"   PROBLEM: unexpected extra partitions on the stick: {extra}"); ok = False
first, last = ip[0]["start"], max(p["start"] + p["size"] for p in ip)       # Ubuntu's partitions, back to back
esp = next(p for p in ip if p["type"].upper() == "C12A7328-F81F-11D2-BA4B-00A0C93EC93B")
e0, e1 = esp["start"] * 512, (esp["start"] + esp["size"]) * 512
# boot code, gap, all partitions - except the EFI partition's content after its first sector (checked by file)
ranges = [(0, 440), (34 * 512, first * 512), (first * 512, e0 + 512), (e1, last * 512)]
with open(dev, "rb") as fd:
    done = 0; total = sum(e - s for s, e in ranges)
    for s, e in ranges:
        fi.seek(s); fd.seek(s); pos = s
        while pos < e:
            n = min(8 << 20, e - pos)
            x, y = fi.read(n), fd.read(n)
            if x != y:
                i = next(k for k in range(min(len(x), len(y))) if x[k] != y[k]) if len(x) == len(y) else 0
                print(f"   PROBLEM: the stick differs from the signed ISO at byte {pos + i:,}"); ok = False; break
            pos += n; done += n
            if done % (512 << 20) < n:
                print(f"   {done * 100 // total}% compared", flush=True)
# EFI partition: consistent, the ISO's files unchanged, and exactly the two boot files added
import tempfile
with tempfile.NamedTemporaryFile() as t, open(dev, "rb") as fd:       # check a copy: nothing touches the stick
    fd.seek(e0); t.write(fd.read(e1 - e0)); t.flush()
    fsck = subprocess.run(["fsck.fat", "-n", t.name], capture_output=True, text=True)
if fsck.returncode != 0:
    print(f"   PROBLEM: the stick's EFI partition is not a clean FAT filesystem: {fsck.stdout.strip()[-200:]}"); ok = False
def files(img, off):
    r = subprocess.run([sys.executable, "-I", fatread, img, str(off)], capture_output=True, text=True)
    if r.returncode != 0:
        return None, r.stderr.strip() or r.stdout.strip()
    return json.loads(r.stdout), None
iso_esp = iso_copy([(e0, e1)], e1)                # the ISO's EFI partition, from the same opened file
want, err1 = files(iso_esp.name, e0)
have, err2 = files(dev, e0)
if want is None or have is None:
    print(f"   PROBLEM: cannot read the EFI partition ({err1 or err2})"); ok = False
else:
    sha = lambda f: hashlib.sha256(open(os.path.join(pin, f), "rb").read()).hexdigest()
    if os.path.exists(os.path.join(pin, "grub.cfg")):      # boot pinning exists only for casper-based distros
        want.update({"/BOOT": "DIR", "/BOOT/GRUB": "DIR", "/BOOT/GRUB/GRUB.CFG": sha("grub.cfg"), "/BOOT/GRUB/CASPER.IMG": sha("casper.img")})
    for k in sorted(set(want) | set(have)):
        if want.get(k) != have.get(k):
            what = "missing" if k not in have else ("not expected" if k not in want else "different")
            print(f"   PROBLEM: EFI partition: {k} is {what}"); ok = False
    if ok:
        print("   OK: EFI partition = the ISO's boot files, unchanged" + (", plus the two files that pin the boot to this stick"
              if os.path.exists(os.path.join(pin, "grub.cfg")) else " (no boot pinning for this distro)"))
print("   OK: boot code and all Ubuntu partitions are identical to the signed ISO" if ok else "")
sys.exit(0 if ok else 1)
EOF

echo "== 4/4 The tool on the stick"
for f in integrity integrity.py start README.txt START-HERE.txt; do
  if [ -L "$M/$f" ] || [ ! -f "$M/$f" ]; then bad "$f on the stick is not a plain file (symlink or missing)"
  elif cmp -s "$SRC/$f" "$M/$f"; then echo "   OK: $f identical to the tested file"; else bad "$f differs from the tested file here"; fi
done
if [ -e "$M/profile.json" ]; then
  if [ -L "$M/profile.json" ] || ! cmp -s "$PROFILES/$PROF.json" "$M/profile.json"; then bad "profile.json differs from profiles/$PROF.json here"
  else echo "   OK: profile.json identical to profiles/$PROF.json"; fi
fi
echo "   Tool fingerprint: $({ cat "$M/integrity.py" "$M/integrity" "$M/config.json" "$M/start"; cat "$M/profile.json" 2>/dev/null || true; } | sha256sum | cut -c1-16)   (must match your card)"

echo
if [ "$PROBLEMS" = 0 ]; then
  echo "STICK OK: the live part is exactly the signed ISO and the tool is the tested one."
else
  echo "STICK NOT OK: $PROBLEMS problem(s) above. Do not use it until it is rebuilt (tools/build-usb.sh)."
  exit 1
fi
