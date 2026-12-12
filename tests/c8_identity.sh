#!/bin/bash
# C8: the wrapper's one_dev / on_disk logic, with stand-in blkid/lsblk/realpath (shell functions)
W=$1; pass=0; fail=0
t() { if eval "$2"; then echo "PASS $1"; pass=$((pass+1)); else echo "FAIL $1"; fail=$((fail+1)); fi; }
eval "$(sed -n '/^one_dev()/,/^on_disk()/p' "$W")"
realpath() { [ "$1" = -e ] && shift; echo "$1"; }
DISK=/dev/nvme0n1
blkid() { printf '%s\n' $BLKID_OUT; }
lsblk() { case "$*" in *PARTUUID*) echo "$PU";; *PKNAME*) echo "$PK";; esac; }
BLKID_OUT="/dev/nvme0n1p3";                    t "single device accepted"               'd=$(one_dev x) && [ "$d" = /dev/nvme0n1p3 ]'
BLKID_OUT="/dev/nvme0n1p3 /dev/nvme0n1p1";     t "duplicate UUID (decoy partition) refused" '! one_dev x >/dev/null'
BLKID_OUT="";                                  t "missing UUID refused"                  '! one_dev x >/dev/null'
BLKID_OUT="/dev/nvme0n1p3 /dev/nvme0n1p3";     t "same device listed twice still one"    'one_dev x >/dev/null'
PU=aaaa PK=nvme0n1;  t "right PARTUUID on the right disk accepted" 'on_disk /dev/nvme0n1p3 aaaa'
PU=bbbb PK=nvme0n1;  t "changed PARTUUID refused"                 '! on_disk /dev/nvme0n1p3 aaaa'
PU=aaaa PK=sdb;      t "same IDs on another disk (USB decoy) refused" '! on_disk /dev/sdb1 aaaa'
echo "RESULT: $pass passed, $fail failed"
