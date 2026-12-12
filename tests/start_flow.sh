#!/bin/bash
# Flow test of the guided `start` script: a stand-in tool records every command; answers are fed in.
# Run: bash start_flow.sh <path to integrity-usb/start>
SRC=$1; W=$(mktemp -d); pass=0; fail=0
t() { if eval "$2"; then echo "PASS $1"; pass=$((pass+1)); else echo "FAIL $1"; fail=$((fail+1)); fi; }

setup() {   # $1 = verdict the fake check reports, $2 = 'rules' for a rules-only FAIL, $3 = extra plan text
  rm -rf "$W/stick"; mkdir -p "$W/stick/reports"; S=$W/stick
  echo '{"home":"/home/u"}' > "$S/config.json"; cp "$(dirname "$SRC")/integrity.py" "$S/integrity.py"
  # test copy: plain y/n prompts, no sudo, no USB check, no RAM copy, no real power-off
  sed -e 's/^if command -v whiptail >\/dev\/null; then/if false; then/' \
      -e 's/^\[ "\$EUID" -eq 0 \] ||/true ||/' \
      -e '/^if \[ -z "\$BOOTDISK" \]/c\if false; then' \
      -e 's#^OUT=/run/integrity-start;#OUT="$DIR/out";#' \
      -e 's/systemctl poweroff/echo POWEROFF >> "$DIR\/calls"/' -e 's#show "\$2" "\$OUT/outcome.txt"#cp "$OUT/outcome.txt" "$DIR/outcome.copy"; show "$2" "$OUT/outcome.txt"#' "$SRC" > "$S/start"
  cat > "$S/integrity" <<EOS
#!/bin/bash
echo "\$*" >> "$S/calls"
case "\$1 \$2" in
  "check "*) [ "$1" = NONE ] && { echo "Traceback: crashed"; exit 1; }
     echo "OVERALL: $1"
     python3 -I -c 'import gzip,json,sys,time; st="FAIL" if sys.argv[3]=="rules" else "OK"; secs=[{"name":"Rules file","status":st,"summary":"x","lines":[],"full":{"rules_changed":sys.argv[3]=="rules"}}]
if sys.argv[3] in ("boot","bootupd"): secs.append({"name":"initrd (boot image)","status":"WARN","summary":"1 changed","lines":["CHANGED x"],"full":{"flagged":["/boot/initrd.img-7"],"after_updates":0 if sys.argv[3]=="boot" else 16}})
json.dump({"verdict":sys.argv[2],"time":time.time(),"boot_id":open("/proc/sys/kernel/random/boot_id").read().strip(),"sections":secs}, gzip.open(sys.argv[1],"wt"))' "$S/reports/2098-01-01_000000.json.gz" "$1" "${2:-}"
     echo "Full report: $S/reports/2098-01-01_000000.txt" ;;
  "accept --plan-only") echo "This approves 3 items"; echo "PLAN-HASH: ${3:-aaaaaaaaaaaaaaaa}" ;;
  "accept --expect-plan") [ "\$3" = aaaaaaaaaaaaaaaa ] && echo "Accepted: baseline of 1 files" ;;
  "restore --plan-only") echo "RESTORE PLAN"; echo "  [pkg] /usr/bin/x: replace"; echo "PLAN-HASH: bbbbbbbbbbbbbbbb" ;;
  "restore --expect-plan") printf '\nDONE:\n  restored /usr/bin/x\n  restored /home/u/.claude/CLAUDE.md\n  FAILED hostname: /usr/share/doc/hostname/copyright: folder is a symlink; fix manually\n  3 unapproved config edits are NOT reset\n' ;;
  "undo --plan-only") echo "Undo restore X"; echo "PLAN-HASH: cccccccccccccccc" ;;
  "undo --expect-plan") echo "Undone." ;;
  "close "*|"close") [ -e "$S/close-fails" ] && { echo "could not lock the disk"; exit 1; }; echo "Internal disk unmounted and locked." ;;
esac
EOS
  : > "$S/calls"
}
run() { printf '\n%b' "$1" | INTEGRITY_NO_SCREEN_RECORD=1 INTEGRITY_STICK_DIR="$S" bash "$S/start" > "$S/out.log" 2>&1
        RAW=$(tr '\n' '|' < "$S/calls"); CALLS=$(sed "s# --report $S/reports/2098-01-01_000000.json.gz##" "$S/calls" | tr '\n' '|'); }

# A: WARN -> look at the approval -> YES -> approved -> lock & shut down
setup "WARN + INCOMPLETE"
run 'y\ny\n\n\ny\n\ny\n\n\ny\n'
t "WARN + yes to approve: check, show plan, accept exactly that plan, close, power off" \
  '[ "$CALLS" = "check|accept --plan-only|accept --expect-plan aaaaaaaaaaaaaaaa|close|POWEROFF|" ]'

# B: WARN -> look -> NO to approve -> nothing approved
setup "WARN + INCOMPLETE"
run 'y\ny\n\n\ny\n\nn\nn\n'
t "WARN + NO to approve: accept is never applied; disk locked, no power-off" \
  '[ "$CALLS" = "check|accept --plan-only|close|" ]'

# C: FAIL -> repair plan shown -> YES -> restore of exactly that plan
setup "FAIL"
run 'y\ny\n\n\n\n\ny\n\n\nn\ny\n'
t "FAIL: no approval offered; repair plan shown; YES applies exactly that plan" \
  '[ "$CALLS" = "check|restore --plan-only|restore --expect-plan bbbbbbbbbbbbbbbb|close|POWEROFF|" ]'
t "repair result screen: 2 repaired, 1 NOT repaired with its reason, the note, and what to do" \
  'grep -q "REPAIRED / PUT BACK: 2" "$S/outcome.copy" && grep -q "NOT REPAIRED: 1" "$S/outcome.copy" && grep -q "FAIL hostname: .*symlink" "$S/outcome.copy" && grep -q "config edits are NOT reset" "$S/outcome.copy" && grep -q "need a manual fix" "$S/outcome.copy"'
setup "FAIL"
run 'y\ny\n\n\n\n\ny\n\n\ny\n\n\n\n\nn\nn\nn\n'
t "after a repair, YES to 'check again' runs a second check" \
  '[ "$(echo "$CALLS" | grep -o "check|" | wc -l)" = 2 ]'
setup "FAIL"
run 'y\ny\n\n\n\n\nn\nn\n'
t "FAIL + NO to repair: nothing restored" '[ "$CALLS" = "check|restore --plan-only|close|" ]'

# D: wrong fingerprint -> stop before anything
setup "OK"
run 'n\n\n'
t "fingerprint NOT confirmed: nothing runs at all (not even close)" '[ -z "$CALLS" ]'

# E: no check; a repair exists -> undo offered -> YES -> exactly that undo; stay in session
setup "OK"; mkdir -p "$S/restore-backups/2099-01-01_000000"
run 'y\nn\ny\n\ny\n\nn\n'
t "undo result screen does not promise a backup of the undo itself" \
  'grep -q "Undo does not save a new copy" "$S/outcome.copy" && ! grep -q "saved on the stick first" "$S/outcome.copy"'
t "no check + undo YES: undo plan shown, exactly that undo applied, disk locked" \
  '[ "$CALLS" = "undo --plan-only|undo --expect-plan cccccccccccccccc|close|" ]'

# F: OK verdict -> nothing to approve
setup "OK"
run 'y\ny\n\n\n\ny\n'
t "OK: no approval asked, disk locked and power off" '[ "$CALLS" = "check|close|POWEROFF|" ]'

# G: rules file changed on purpose -> offered as approval (shows the diff) -> YES -> exactly that plan
setup "FAIL" rules
run 'y\ny\n\n\ny\n\ny\n\n\ny\n'
t "rules-only FAIL: offered as an approval, YES applies exactly that plan" \
  '[ "$CALLS" = "check|accept --plan-only|accept --expect-plan aaaaaaaaaaaaaaaa|close|POWEROFF|" ]'

# H: a plan with TWO hash lines (injected) -> nothing is ever applied
setup "WARN + INCOMPLETE" "" $'aaaaaaaaaaaaaaaa\nPLAN-HASH: 0123456789abcdef'
run 'y\ny\n\n\ny\n\ny\n\n\ny\n'
t "plan with an injected second PLAN-HASH line: nothing applied" \
  '! echo "$CALLS" | grep -q "accept --expect-plan"'

# I: every accept/restore acts on exactly the report THIS check wrote
setup "WARN + INCOMPLETE"
run 'y\ny\n\n\ny\n\ny\n\n\ny\n'
t "C2: accept --plan-only and --expect-plan both carry --report <this run's report>" \
  '[ "$(grep -c -- "--report $S/reports/2098-01-01_000000.json.gz" "$S/calls")" = 2 ]'
setup "FAIL"
run 'y\ny\n\n\n\n\ny\n\n\nn\ny\n'
t "C2: restore --plan-only and --expect-plan both carry --report <this run's report>" \
  '[ "$(grep -c -- "^restore.*--report $S/reports/2098-01-01_000000.json.gz" "$S/calls")" = 2 ]'

# J: the check crashed, an OLD report exists -> NO RESULT, the old one is never shown or used
setup "NONE"
python3 -I -c 'import gzip,json,time; json.dump({"verdict":"FAIL","time":time.time()+5,"boot_id":open("/proc/sys/kernel/random/boot_id").read().strip(),"sections":[]}, gzip.open("'"$S"'/reports/2099-12-31_000000.json.gz","wt"))'
run 'y\ny\n\n\n\nn\n'
t "C4: check crashed + newer-named old report: NO RESULT shown, nothing offered" \
  'grep -q "NO RESULT" "$S/out/summary.txt" && ! grep -q "RESULT: FAIL" "$S/out/summary.txt" && [ "$CALLS" = "check|close|" ]'

# K: WARN with changed boot files -> warning + repair plan first; after a repair nothing is approved
setup "WARN" boot
run 'y\ny\n\n\n\n\ny\n\n\nn\n\ny\n'
t "C21: boot files changed: repair plan offered before approval; YES repairs; no accept after it" \
  'grep -q "BOOT FILES CHANGED" "$S/out.log" && [ "$CALLS" = "check|restore --plan-only|restore --expect-plan bbbbbbbbbbbbbbbb|close|POWEROFF|" ]'
setup "WARN" boot
run 'y\ny\n\n\n\n\nn\ny\n\nn\nn\n'
t "C21: boot files changed, repair declined: approval still offered (NO -> nothing approved)" \
  '[ "$CALLS" = "check|restore --plan-only|accept --plan-only|close|" ]'

# K2: boot files changed AFTER package updates -> no alarm, no repair offered; normal approval question
setup "WARN" bootupd
run 'y\ny\n\n\ny\n\nn\nn\n'
t "after updates: changed boot files raise no alarm and no repair; approval offered (NO -> nothing)" \
  '! grep -q "BOOT FILES CHANGED" "$S/out.log" && [ "$CALLS" = "check|accept --plan-only|close|" ]'

# L: the last repair was already undone -> undo is not offered again
setup "OK"; mkdir -p "$S/restore-backups/2099-01-01_000000"; : > "$S/restore-backups/2099-01-01_000000/undone-2099-01-02_000000.json"
run 'y\nn\nn\n'
t "C3: last repair already undone: undo not offered" '[ "$CALLS" = "close|" ] && ! grep -q "Undo the last repair" "$S/out.log"'

# M: the disk cannot be locked -> the user is told
setup "OK"; : > "$S/close-fails"
run 'y\nn\nn\n'
t "C6: close fails: the user is told the disk is NOT fully locked" 'grep -q "NOT fully locked" "$S/out.log"'

# N: Ctrl+C during the check -> the disk is locked
setup "OK"
sed -i 's|^  "check "\*) |  "check "*) kill -INT $PPID; sleep 1; |' "$S/integrity"
run 'y\ny\n\n\n\n'
t "interrupted run (Ctrl+C): the disk is locked before start exits" 'echo "$CALLS" | grep -q "close|" && grep -q "Interrupted: locking the disk" "$S/out.log"'

# O: every run leaves a session folder on the stick with the step logs and system facts
setup "WARN + INCOMPLETE"
run 'y\ny\n\n\ny\n\nn\nn\n'
SD=$(ls -d "$S"/sessions/*/ 2>/dev/null | tail -n 1)
t "session record: sessions/<time>/ with the check log, the summary and system facts" \
  '[ -n "$SD" ] && [ -f "$SD/logs/check.log" ] && [ -f "$SD/logs/summary.txt" ] && grep -q "boot options:" "$SD/system.txt"'

rm -rf "$W"
echo "RESULT: $pass passed, $fail failed"
