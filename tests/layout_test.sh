#!/bin/bash
# Disk layouts: the wrapper's layout choice from config.json, and build-usb.sh's config.json writer, for
# luks-lvm / luks / plain. No root, no disk: the code is extracted from the scripts and run on stand-in values.
# Run: bash layout_test.sh <repo dir>
R=$1; S=$(mktemp -d); pass=0; fail=0
t() { if eval "$2"; then echo "PASS $1"; pass=$((pass+1)); else echo "FAIL $1"; fail=$((fail+1)); fi; }
# --- wrapper: cfgo + the layout check, exactly as written in src/integrity
sed -n '/^cfgo() /p; /^LAYOUT=\$(cfgo layout/,/^case "\$LAYOUT" in/p' "$R/src/integrity" > "$S/layout.sh"
t "wrapper code extracted" '[ "$(grep -c . "$S/layout.sh")" -ge 3 ]'
lay() { RUN=$S; echo "$1" > "$S/config.json"; ( set -e; . "$S/layout.sh"; echo "$LAYOUT" ) 2>/dev/null; }
t "old config without 'layout' = luks-lvm"  '[ "$(lay "{}")" = luks-lvm ]'
t "layout luks accepted"                    '[ "$(lay "{\"layout\": \"luks\"}")" = luks ]'
t "layout plain accepted"                   '[ "$(lay "{\"layout\": \"plain\"}")" = plain ]'
t "unknown layout refused"                  '[ -z "$(lay "{\"layout\": \"zfs\"}")" ]'
# --- build-usb.sh's config writer (Python reading environment variables)
sed -n "/^python3 -I - \"\$M\/config.json\" <<'PYEOF'/,/^PYEOF$/p" "$R/tools/build-usb.sh" | sed '1d;$d' > "$S/cfg.py"
t "config writer extracted" '[ -s "$S/cfg.py" ]'
base="C_HOME=/home/u C_ROOT=r C_EFI=e C_EFI_PU=ep C_DISK=d C_KBL=us C_KBV= C_BOOT="
mk() { env -i PATH="$PATH" $base "$@" python3 -I "$S/cfg.py" "$S/out.json" >/dev/null 2>&1; }
has() { python3 -I -c "import json,sys;d=json.load(open(sys.argv[1]));sys.exit(0 if all(k in d and d[k] for k in sys.argv[2:]) else 1)" "$S/out.json" "$@"; }
mk C_LAYOUT=plain C_ROOT_PU=rp;                                   t "plain: root partition anchored"     'has layout root_uuid root_partuuid'
mk C_LAYOUT=luks C_LUKS=l C_LUKS_PU=lp;                          t "luks: LUKS anchored"                'has layout luks_uuid luks_partuuid'
mk C_LAYOUT=luks-lvm C_LUKS=l C_LUKS_PU=lp C_VG=v C_LV=lv;       t "luks-lvm: VG and LV recorded"       'has vg_uuid root_lv_uuid luks_uuid'
rm -f "$S/out.json"; mk C_LAYOUT=luks;                           t "luks without LUKS ids refused"      '[ ! -s "$S/out.json" ]'
mk C_LAYOUT=plain C_ROOT_PU=rp 'C_DISK=x"); import os; os.system("touch '"$S"'/pwned"); ("'
t "values are data, never code"             '[ ! -e "$S/pwned" ] && python3 -I -c "import json,sys;json.load(open(sys.argv[1]))" "$S/out.json"'
rm -rf "$S"
echo "RESULT: $pass passed, $fail failed"; [ "$fail" -eq 0 ]
