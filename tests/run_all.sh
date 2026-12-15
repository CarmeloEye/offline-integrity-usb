#!/bin/bash
# Run every test suite and the linters:  bash run_all.sh
T=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd); I=$T/src/integrity.py; cd "$T/tests" || exit 1
BAD=0                                              # exit status for CI: 1 if anything failed or crashed
r() { local n=$1; shift; out=$("$@" 2>&1); p=$(echo "$out" | grep -c '^PASS'); f=$(echo "$out" | grep -c '^FAIL')
      if echo "$out" | grep -q '^Traceback'; then f=$((f + 1)); echo "== $n: CRASHED after $p passed (counted as a failure)"
      else echo "== $n: $p passed, $f failed"; fi
      [ "$p" -gt 0 ] || f=$((f + 1))                 # a suite that ran no check at all is a failure too
      [ "$f" -eq 0 ] || BAD=1
      echo "$out" | grep -E '^FAIL|Traceback|Error' | head -5 | sed 's/^/   /'; }
r run1 python3 -I run1_regress.py "$I"
r run2 python3 -I run2_regress.py "$I"
r review3 python3 -I review3_regress.py "$I"
r review4 python3 -I review4_regress.py "$I"
r review5 python3 -I review5_regress.py "$I"
r review6 python3 -I review6_regress.py "$I"
r review7 python3 -I review7_regress.py "$I"
r profiles python3 -I profiles_regress.py "$I"
r zstd_fallback python3 -I zstd_fallback_test.py "$I"
r review8 python3 -I review8_regress.py "$I" "$T/src/stick-boot"
r start_flow bash start_flow.sh "$T/src/start"
r apt_download bash apt_download_test.sh "$I"
r stick_check bash stick_check_test.sh "$T"
r unit bash unit.sh
r c8 bash c8_identity.sh "$T/src/integrity"
r layouts bash layout_test.sh "$T"
r iso_verify bash iso_verify_test.sh "$T"
r mount_only bash mount_only.sh
if [ -n "${SKIP_ONLINE:-}" ]; then echo "== online (online, restore): skipped (SKIP_ONLINE)"
else   # these contact the distro archive and use this computer's installed packages
  r online python3 -I online_regress.py "$I"
  r restore bash restore_test.sh
fi
echo "== lint"; if pyflakes3 "$I" "$T/src/stick-boot/fatread.py"; then echo "   pyflakes clean"; else BAD=1; fi
cd "$T" || exit 1
if shellcheck -S style src/integrity src/start src/stick-boot/make-stick-boot.sh tools/*.sh && shellcheck -S error -s bash tests/*.sh && sh -n src/stick-boot/99integrity
then echo "   shellcheck clean"; else BAD=1; fi
for f in profiles/*.json; do python3 -I -m json.tool "$f" >/dev/null || { echo "   bad JSON: $f"; BAD=1; }; done
[ "$BAD" -eq 0 ] && echo "ALL PASSED" || echo "SOMETHING FAILED (see above)"
exit "$BAD"
