#!/bin/bash
# verify-stick.sh comparison logic on fake disks (no root, no real stick). Run: bash stick_check_test.sh <repo dir>
D=$1; TD=$(cd "$(dirname "$0")" && pwd); T=$(mktemp -d); cd "$T" || exit 1; pass=0; fail=0
t() { if eval "$2"; then echo "PASS $1"; pass=$((pass+1)); else echo "FAIL $1"; fail=$((fail+1)); fi; }
sed -n "/^python3 -I - \"\$ISO\" \"\$DEV\" \"\$SRC\/stick-boot\/fatread.py\" \"\$PIN\" \"\$EXPECTED\" <<'EOF'/,/^EOF$/p" "$D/tools/verify-stick.sh" | sed '1d;$d' > cmp.py
[ -s cmp.py ] || { echo "FAIL could not extract the comparison code"; exit 1; }
head -c 20M /dev/urandom > iso.img; dd if=/dev/zero of=iso.img bs=1M count=1 conv=notrunc status=none
sgdisk -o iso.img >/dev/null; for a in "1:64:30063 -t 1:0700 -c 1:ISO9660" "2:30064:32063 -t 2:EF00 -c 2:Appended2" "3:32064:32663 -t 3:0700 -c 3:Gap1"; do sgdisk -a 1 -n $a iso.img >/dev/null; done
head -c 440 /dev/urandom | dd of=iso.img conv=notrunc status=none
mkfs.fat -C esp.img 1000 >/dev/null; head -c 3000 /dev/urandom > grubx64; python3 -I "$TD/fatw.py" esp.img 0 /EFI/BOOT/GRUBX64.EFI grubx64 >/dev/null
dd if=esp.img of=iso.img bs=512 seek=30064 conv=notrunc status=none
bash "$D/src/stick-boot/make-stick-boot.sh" usb-Test_Stick_123-0:0 pin >/dev/null
ESPOFF=$((30064*512))
mk() { cp iso.img stick.img; truncate -s 40M stick.img; sgdisk -e stick.img >/dev/null 2>&1; sgdisk -n 0:0:0 -t 0:8300 -c 0:INTEGRITY stick.img >/dev/null 2>&1; }
pinit() { python3 -I "$TD/fatw.py" stick.img $ESPOFF /BOOT/GRUB/GRUB.CFG pin/grub.cfg >/dev/null; python3 -I "$TD/fatw.py" stick.img $ESPOFF /BOOT/GRUB/CASPER.IMG pin/casper.img >/dev/null; }
run() { python3 -I cmp.py iso.img stick.img "$D/src/stick-boot/fatread.py" pin "${EXP:-$(sha256sum iso.img | cut -c1-64)}"; }
mk; pinit; t "intact pinned stick -> OK" 'run >/dev/null'
EXP=$(printf '%064d' 0); t "ISO different from the signed checksum -> comparison refused" 'run | grep -q "ISO file changed since it was verified"'; unset EXP
mk; t "stick without the boot-pinning files -> found" 'run | grep -q "GRUB.CFG is missing"'
mk; pinit; printf '\xff' | dd of=stick.img bs=1 seek=$((5000*512+123)) conv=notrunc status=none
t "damaged byte in an Ubuntu partition -> found at its exact position" 'run | grep -q "at byte 2,560,123"'
mk; pinit; printf '\x00' | dd of=stick.img bs=1 seek=100 conv=notrunc status=none; t "damaged boot code -> found" '! run >/dev/null'
mk; pinit; sgdisk -d 4 stick.img >/dev/null 2>&1; t "INTEGRITY partition missing -> found" '! run >/dev/null'
mk; pinit; sgdisk -d 2 stick.img >/dev/null; sgdisk -a 1 -n 2:30080:32063 -t 2:EF00 stick.img >/dev/null 2>&1; t "Ubuntu partition moved -> found" '! run >/dev/null'
mk; pinit; echo evil > evil; python3 -I "$TD/fatw.py" stick.img $ESPOFF /EFI/BOOT/EVIL.EFI evil >/dev/null; t "extra file on the EFI partition -> found" 'run | grep -q "EVIL.EFI is not expected"'
mk; pinit; bash "$D/src/stick-boot/make-stick-boot.sh" usb-Other_Stick_9-0:0 other >/dev/null; cp stick.img s2.img
python3 -I - stick.img $ESPOFF other/grub.cfg <<'PY'
import sys; img, off, src = sys.argv[1], int(sys.argv[2]), sys.argv[3]
d = bytearray(open(img, "rb").read()); new = open(src, "rb").read()
i = d.find(b"usb-Test_Stick_123", off); assert i > 0
d[i:i + len(b"usb-Test_Stick_123")] = b"usb-Evil_Stick_123"; open(img, "wb").write(d)
PY
t "boot file pointing to another USB stick -> found" 'run | grep -q "GRUB.CFG is different"'
mk; pinit; python3 -I - stick.img $ESPOFF <<'PY'
import sys; img, off = sys.argv[1], int(sys.argv[2]); d = bytearray(open(img, "rb").read())
i = d.find(b"GRUBX64 EFI", off); d[i + 28] ^= 1; open(img, "wb").write(d)      # change the recorded file size
PY
t "changed ISO boot program on the EFI partition -> found" '! run >/dev/null'
bash "$D/src/stick-boot/make-stick-boot.sh" usb-Test_Stick_123-0:0 pin2 >/dev/null
t "boot files are byte-for-byte reproducible (verify-stick rebuilds and compares them)" 'cmp -s pin/casper.img pin2/casper.img && cmp -s pin/grub.cfg pin2/grub.cfg'
mk; pinit; python3 -I - stick.img $ESPOFF <<'PY2'
import sys; img, off = sys.argv[1], int(sys.argv[2]); d = bytearray(open(img, "rb").read())
i = d.find(b"BOOT       \x10", off); assert i > 0; d[i + 11] = 0x50; open(img, "wb").write(d)   # one reserved bit: GRUB skips it
PY2
t "review 8 S6: one odd attribute bit on the BOOT folder (GRUB would skip it) -> found, never STICK OK" '! run >/dev/null'
mk; pinit; python3 -I - stick.img $ESPOFF <<'PY2'
import sys; img, off = sys.argv[1], int(sys.argv[2]); d = bytearray(open(img, "rb").read())
i = d.find(b"GRUB    CFG", off); assert i > 0; d[i + 11] = 0x22; open(img, "wb").write(d)    # hidden file
PY2
t "review 8 S6: a hidden attribute on GRUB.CFG -> found" '! run >/dev/null'
cd /; rm -rf "$T"; echo "RESULT: $pass passed, $fail failed"
