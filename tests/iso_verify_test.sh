#!/bin/bash
# tools/iso-verify.sh with throwaway signing keys (never your own keyring): pinned fingerprints, keys from
# anywhere, bad/expired/revoked signatures, tampered files, name tricks, files swapped during the check,
# subkeys, several signers - plus how build-usb.sh and verify-stick.sh use the result.
# Every refusal is checked for its REASON, so a case cannot pass by failing for something else.
# Run: bash iso_verify_test.sh <repo dir>
R=$(cd "${1:?usage: bash iso_verify_test.sh <repo dir>}" && pwd); V=$R/tools/iso-verify.sh
command -v gpg >/dev/null && command -v gpgv >/dev/null || { echo "   [SKIP] gpg/gpgv not installed"; echo "RESULT: 0 passed, 0 failed"; exit 0; }
S=$(mktemp -d); export GNUPGHOME=$S/gnupg; mkdir -m 700 "$GNUPGHOME"
pass=0; fail=0
t() { if eval "$2"; then echo "PASS $1"; pass=$((pass+1)); else echo "FAIL $1"; fail=$((fail+1)); fi; }
cleanup() { gpgconf --kill gpg-agent >/dev/null 2>&1; rm -rf "$S"; }
trap cleanup EXIT
g() { gpg --batch --quiet --pinentry-mode loopback --passphrase '' "$@" 2>/dev/null; }
fpr() { gpg --batch --with-colons --fingerprint "$1" 2>/dev/null | awk -F: '$1=="fpr"{print $10; exit}'; }
g --quick-gen-key "Distro CD key <a@test>" ed25519 sign never
g --quick-gen-key "Attacker <b@test>" ed25519 sign never
A=$(fpr a@test); B=$(fpr b@test)
g --export "$A" > "$S/a.gpg"; g --export "$B" > "$S/b.gpg"; g --export "$A" "$B" > "$S/ab.gpg"
t "throwaway keys made" '[ ${#A} = 40 ] && [ ${#B} = 40 ] && [ "$A" != "$B" ]'

# a fake "ISO" and its checksum files
D=$S/iso; mkdir "$D"; head -c 200000 /dev/urandom > "$D/live.iso"; ISO=$D/live.iso
HASH=$(sha256sum < "$ISO" | cut -c1-64)
sums() { (cd "$D" && sha256sum live.iso | sed "s/  /${1:-  }/") > "$D/$2"; }
sign() { local u=$1 out=$2 f=$3; shift 3; g --yes -u "$u" "$@" --detach-sign -o "$D/$out" "$D/$f"; }
# profile: sums sig "fingerprints" "keyrings" [pattern]; keyrings "TOP:<file>" = no iso.keyrings, top-level "keyring"
prof() { python3 -I - "$S/p.json" "$1" "$2" "$3" "$4" "${5:-*.iso}" <<'EOF'
import json, sys
p, sums, sig, fprs, rings, pattern = sys.argv[1:7]
d = {"iso": {"sums": sums, "sig": sig, "fingerprints": fprs.split(), "pattern": pattern, "key_hint": "HINT"}}
if rings.startswith("TOP:"):
    d["keyring"] = rings[4:]
else:
    d["iso"]["keyrings"] = rings.split()
json.dump(d, open(p, "w"))
EOF
}
ok()      { bash "$V" "$ISO" "$S/p.json" "$@" >/dev/null 2>&1; }
refused() { local iso=$ISO; [ "${1:-}" = "--iso" ] && { iso=$2; shift 2; }; local why=$1; shift
            ! bash "$V" "$iso" "$S/p.json" "$@" >/dev/null 2>"$S/err" && grep -q -- "$why" "$S/err"; }

# 1. Debian style: SHA256SUMS + detached SHA256SUMS.sign, key pinned and in a keyring
sums "  " SHA256SUMS; sign "$A" SHA256SUMS.sign SHA256SUMS
prof SHA256SUMS SHA256SUMS.sign "$A" "$S/a.gpg";            t "pinned key, valid signature, matching ISO = verified" 'ok'
t "  ... stdout is exactly the signed SHA-256 (callers check the stick against it)" '[ "$(bash "$V" "$ISO" "$S/p.json" 2>/dev/null)" = "$HASH" ]'
prof SHA256SUMS SHA256SUMS.sign "$A" "$S/nonexistent.gpg";  t "pinned key but no key file anywhere = refused, with the key hint" 'refused "No signing key available.*HINT"'
t "key given as the extra argument (Mint style) = verified" 'ok "$S/a.gpg"'
g --armor --export "$A" > "$S/a.asc"
t "key given as an ARMORED export = verified" 'ok "$S/a.asc"'
t "missing extra key file = refused" 'refused "Key file .* not found" "$S/missing.gpg"'
t "extra key file in a missing folder = refused with a message" 'refused "Key file .* not found" "$S/no/such/dir/k.gpg"'
t "ISO that does not exist = 'not found', not a checksum mismatch" 'refused --iso "$D/nothere.iso" "not found"'
t "ISO in a missing folder = 'not found'" 'refused --iso "$S/no/dir/x.iso" "not found"'

# 2. the attacker signs with their own key
sign "$B" SHA256SUMS.sign SHA256SUMS
prof SHA256SUMS SHA256SUMS.sign "$A" "$S/ab.gpg";           t "valid signature by an UNPINNED key in the keyring = refused" 'refused "not validly signed by a pinned key"'
prof SHA256SUMS SHA256SUMS.sign "$A" "";                    t "attacker passes their own key file = refused" 'refused "not validly signed by a pinned key" "$S/b.gpg"'
prof SHA256SUMS SHA256SUMS.sign "" "$S/a.gpg";              t "no pinned fingerprints: key file argument refused" 'refused "pins no fingerprint" "$S/b.gpg"'

# 3. Ubuntu style: no pinned fingerprints, any valid signature from the profile's keyring
sign "$A" SHA256SUMS.gpg SHA256SUMS
prof SHA256SUMS SHA256SUMS.gpg "" "$S/a.gpg";               t "unpinned profile: valid signature from its keyring = verified" 'ok'
prof SHA256SUMS SHA256SUMS.gpg "" "$S/b.gpg";               t "unpinned profile: signer not in its keyring = refused" 'refused "not validly signed by a key"'
prof SHA256SUMS SHA256SUMS.gpg "" "TOP:$S/a.gpg";           t "no iso.keyrings: the profile's top-level keyring is used (ubuntu.json)" 'ok'
gpg --batch --quiet --no-default-keyring --keyring "$GNUPGHOME/trustedkeys.kbx" --import "$S/b.gpg" 2>/dev/null
sign "$B" SHA256SUMS.gpg SHA256SUMS
prof SHA256SUMS SHA256SUMS.gpg "" "$S/nonexistent.gpg"
t "distro keyring missing: never falls back to a GnuPG home's trustedkeys.kbx" 'refused "No signing key available"'
rm -f "$GNUPGHOME/trustedkeys.kbx"*

# 4. tampering after signing
prof SHA256SUMS SHA256SUMS.sign "$A" "$S/a.gpg"; sign "$A" SHA256SUMS.sign SHA256SUMS
cp "$D/SHA256SUMS" "$S/sums.bak"; echo "0000  evil.iso" >> "$D/SHA256SUMS"
t "checksum file changed after signing = refused as BAD" 'refused "BAD signature"'
cp "$S/sums.bak" "$D/SHA256SUMS"; t "restored checksum file verifies again" 'ok'
cp "$ISO" "$S/iso.bak"; printf X >> "$ISO";                 t "ISO changed = checksum MISMATCH" 'refused "MISMATCH"'
cp "$S/iso.bak" "$ISO"
rm "$D/SHA256SUMS.sign";                                    t "signature file missing = refused" 'refused "Missing .*SHA256SUMS.sign"'
printf 'garbage' > "$D/SHA256SUMS.sign";                    t "garbage signature file = refused" 'refused "not validly signed"'
sign "$A" SHA256SUMS.sign SHA256SUMS
cp "$D/SHA256SUMS" "$S/sums.bak"; { cat "$S/sums.bak"; head -c 1100000 /dev/zero | tr '\0' '#'; } > "$D/SHA256SUMS"
sign "$A" SHA256SUMS.sign SHA256SUMS;                       t "checksum file over 1 MiB (even if signed) = refused" 'refused "larger than 1 MiB"'
cp "$S/sums.bak" "$D/SHA256SUMS"; sign "$A" SHA256SUMS.sign SHA256SUMS

# 5. files swapped DURING the check (a user-level process racing the root script): a gpgv wrapper that runs the
#    real gpgv, then replaces SHA256SUMS with a forged one and the ISO with an evil one
mkdir "$S/bin"; REAL=$(command -v gpgv)
printf '#!/bin/bash\n"%s" "$@"; rc=$?\ncp "%s" "%s"; head -c 99 /dev/zero > "%s"\n(cd "%s" && sha256sum live.iso) > "%s"\nexit $rc\n' \
  "$REAL" "$ISO" "$S/iso.keep" "$ISO" "$D" "$D/SHA256SUMS" > "$S/bin/gpgv"; chmod +x "$S/bin/gpgv"
t "files swapped right after the signature check = still refused (only private copies are read)" \
  'PATH="$S/bin:$PATH" refused "MISMATCH"'
cp "$S/iso.keep" "$ISO"; cp "$S/sums.bak" "$D/SHA256SUMS"; sign "$A" SHA256SUMS.sign SHA256SUMS; rm -rf "$S/bin"
t "  ... and the real files verify again afterwards" 'ok'

# 6. file-name tricks
(cd "$D" && { sha256sum live.iso | sed 's/live.iso/live.iso.old/'; echo "$HASH  other-live.iso"; }) > "$D/SHA256SUMS"
sign "$A" SHA256SUMS.sign SHA256SUMS;                       t "only look-alike names (live.iso.old, other-live.iso) = refused" 'refused "no line for live.iso"'
(cd "$D" && { sha256sum live.iso; echo "$(printf %064d 0)  live.iso"; }) > "$D/SHA256SUMS"
sign "$A" SHA256SUMS.sign SHA256SUMS;                       t "two lines for the same name = refused" 'refused "more than one line"'
sums "  " SHA256SUMS; sign "$A" SHA256SUMS.sign SHA256SUMS
# backslash escapes: 'liv\145.iso' / 'live\056iso' must never be read as 'live.iso' (awk -v did that)
head -c 999 /dev/urandom > "$D/liv\\145.iso"; head -c 999 /dev/urandom > "$D/live\\056iso"
t "evil file 'liv\\145.iso' next to the genuine one = refused (no escape decoding)" 'refused --iso "$D/liv\\145.iso" "no line for"'
prof SHA256SUMS SHA256SUMS.sign "$A" "$S/a.gpg" "live*"
t "evil file 'live\\056iso' = refused (no escape decoding)" 'refused --iso "$D/live\\056iso" "no line for"'
prof SHA256SUMS SHA256SUMS.sign "$A" "$S/a.gpg" "debian-live-*-amd64-*.iso"
t "ISO name not matching the profile's pattern = refused" 'refused "does not look like"'
sums " *" sha256sum.txt; sign "$A" sha256sum.txt.gpg sha256sum.txt
prof sha256sum.txt sha256sum.txt.gpg "$A" "$S/a.gpg";       t "Mint format ('hash *name') with Mint file names = verified" 'ok'
(cd "$D" && sha256sum live.iso | sed 's/  /  .\//') > "$D/sha256sum.txt"; sign "$A" sha256sum.txt.gpg sha256sum.txt
t "'./name' form = verified" 'ok'
mkdir -p "$S/elsewhere"; cp "$D/sha256sum.txt" "$S/elsewhere/SHA256SUMS"; cp "$D/sha256sum.txt" "$D/.SHA256SUMS"
for bad in "../elsewhere/SHA256SUMS" ".SHA256SUMS" "" "a/b"; do
  prof "$bad" sha256sum.txt.gpg "$A" "$S/a.gpg";            t "checksum file name '$bad' in the profile = refused" 'refused "Bad checksum file name"'
done
prof SHA256SUMS SHA256SUMS.sign "$A" "relative/key.gpg";    t "relative keyring path in the profile = refused" 'refused "absolute paths"'
prof SHA256SUMS SHA256SUMS.sign "ABCD" "$S/a.gpg";          t "malformed pinned fingerprint in the profile = refused" 'refused "Bad fingerprint"'
python3 -I -c "import json,sys;json.dump({'iso':{'sums':'SHA256SUMS','sig':'SHA256SUMS.sign'},'keyring':sys.argv[2]},open(sys.argv[1],'w'))" "$S/p.json" "$S/a.gpg"
t "profile without an ISO name pattern = refused" 'refused "no ISO name pattern"'

# 7. signing subkey: the pinned PRIMARY fingerprint is what counts
g --quick-add-key "$A" ed25519 sign never; g --export "$A" > "$S/a.gpg"; g --export "$A" "$B" > "$S/ab.gpg"
sums "  " SHA256SUMS; sign "$A" SHA256SUMS.sign SHA256SUMS
SUBUSED=$(gpgv --status-fd 1 --keyring "$S/a.gpg" "$D/SHA256SUMS.sign" "$D/SHA256SUMS" 2>/dev/null | awk '$2=="VALIDSIG"{print ($3!=$12)}')
prof SHA256SUMS SHA256SUMS.sign "$A" "$S/a.gpg"
t "signature made by a SUBKEY of the pinned key = verified (subkey used: $SUBUSED)" 'ok && [ "$SUBUSED" = 1 ]'

# 8. several signers on one file
g --yes -u "$A" -u "$B" --detach-sign -o "$D/SHA256SUMS.sign" "$D/SHA256SUMS"
g --export "$B" > "$S/b-only.gpg"
prof SHA256SUMS SHA256SUMS.sign "$A" "$S/b-only.gpg";       t "pinned key's signature unverifiable, other key valid = refused" 'refused "not validly signed by a pinned key"'
prof SHA256SUMS SHA256SUMS.sign "$A" "$S/ab.gpg";           t "signed by pinned + another key = verified (pinned one counts)" 'ok'
prof SHA256SUMS SHA256SUMS.sign "$(printf 'F%.0s' {1..40})" "$S/ab.gpg"; t "signed by two keys, neither pinned = refused" 'refused "not validly signed by a pinned key"'

# 9. revoked and expired keys
g --quick-gen-key "Revoked CD key <c@test>" ed25519 sign never; C=$(fpr c@test)
sign "$C" SHA256SUMS.sign SHA256SUMS
sed 's/^:-----BEGIN/-----BEGIN/' "$GNUPGHOME/openpgp-revocs.d/$C.rev" > "$S/c.rev"; g --import "$S/c.rev"; g --export "$C" > "$S/c.gpg"
prof SHA256SUMS SHA256SUMS.sign "$C" "$S/c.gpg";            t "pinned key REVOKED = refused" 'refused "expired or revoked"'
g --faked-system-time 20200101T000000 --quick-gen-key "Old CD key <e@test>" ed25519 sign 1d; E=$(fpr e@test)
g --export "$E" > "$S/e.gpg"
g --faked-system-time 20200101T120000 --yes -u "$E" --detach-sign -o "$S/e.sig" "$D/SHA256SUMS"
cp "$S/e.sig" "$D/SHA256SUMS.sign"
prof SHA256SUMS SHA256SUMS.sign "$E" "$S/e.gpg";            t "pinned key EXPIRED = refused" 'refused "expired or revoked"'
sign "$A" SHA256SUMS.sign SHA256SUMS; cat "$D/SHA256SUMS.sign" "$S/e.sig" > "$S/ae.sig"; cp "$S/ae.sig" "$D/SHA256SUMS.sign"
cat "$S/a.gpg" "$S/e.gpg" > "$S/ae.gpg"
prof SHA256SUMS SHA256SUMS.sign "$A" "$S/ae.gpg";           t "valid pinned signature + an old signature by an expired OTHER key = verified" 'ok'
sign "$A" SHA256SUMS.sign SHA256SUMS

# 10. the verdict comes from status lines, never from gpgv's (translated) messages: a gpgv whose messages are in
#     German (simulated, so this does not depend on an installed locale) gives the same verdict
mkdir "$S/bin"; printf '#!/bin/bash\n"%s" "$@" 2> >(sed "s/Good signature/Korrekte Signatur/;s/Signature made/Signatur erstellt/" >&2)\n' "$REAL" > "$S/bin/gpgv"; chmod +x "$S/bin/gpgv"
prof SHA256SUMS SHA256SUMS.sign "$A" "$S/a.gpg"
t "gpgv messages in another language: same verdict" 'PATH="$S/bin:$PATH" ok'
rm -rf "$S/bin"

# 11. the real profiles
t "debian pins exactly the three Debian CD keys, mint exactly the Mint ISO key, ubuntu nothing" \
  'python3 -I -c "
import json,sys
d,m,u=(json.load(open(f\"{sys.argv[1]}/profiles/{x}.json\")) for x in (\"debian\",\"mint\",\"ubuntu\"))
assert sorted(d[\"iso\"][\"fingerprints\"])==sorted([\"10460DAD76165AD81FBC0CE9988021A964E6EA7D\",\"DF9B9C49EAA9298432589D76DA87E80D6294BE9B\",\"F41D30342F3546695F65C66942468F4009EA8AC3\"])
assert m[\"iso\"][\"fingerprints\"]==[\"27DEB15644C6B3CF3BD7D291300F846BA25BAE09\"] and m[\"iso\"][\"keyrings\"]==[]
assert not u[\"iso\"].get(\"fingerprints\") and \"keyrings\" not in u[\"iso\"]
assert (d[\"iso\"][\"sums\"],d[\"iso\"][\"sig\"],m[\"iso\"][\"sums\"],m[\"iso\"][\"sig\"])==(\"SHA256SUMS\",\"SHA256SUMS.sign\",\"sha256sum.txt\",\"sha256sum.txt.gpg\")
" "$R"'
t "real profile patterns accept the official ISO names" \
  'python3 -I -c "
import fnmatch,json,sys
for x,n in ((\"ubuntu\",\"ubuntu-26.04.1-desktop-amd64.iso\"),(\"debian\",\"debian-live-13.8.0-amd64-gnome.iso\"),(\"mint\",\"linuxmint-22.3-cinnamon-64bit.iso\")):
    assert fnmatch.fnmatchcase(n, json.load(open(f\"{sys.argv[1]}/profiles/{x}.json\"))[\"iso\"][\"pattern\"].replace(\"{release}\",\"*\")), x
" "$R"'
UK=/usr/share/keyrings/ubuntu-archive-keyring.gpg
if [ -f "$UK" ]; then
  t "ubuntu's keyring holds the Ubuntu CD Image signing key 843938DF..." \
    'gpg --batch --show-keys --with-colons "$UK" 2>/dev/null | grep -q "^fpr:.*843938DF228D22F7B3742BC0D94AA3F0EFE21092"'
else echo "   [SKIP] $UK not on this computer"; fi

# 12. how the callers use the result (they must stop on failure and check what they write against the hash)
BU=$R/tools/build-usb.sh; VS=$R/tools/verify-stick.sh
t "build-usb.sh stops when the ISO check fails and keeps the signed hash" \
  'grep -Fqx "EXPECTED=\$(bash \"\$HERE/iso-verify.sh\" \"\$ISO\" \"\$PROFILES/\$PROF.json\" \"\$ISO_KEY\") || { echo \"Stopping.\" >&2; exit 1; }" "$BU"'
t "build-usb.sh checks the STICK against the signed hash (not the ISO file again)" \
  'grep -Fq "head -c \"\$ISOSZ\" \"\$DEV\" | sha256sum" "$BU" && ! grep -q "cmp -n" "$BU"'
t "verify-stick.sh compares only after a verified ISO and passes the signed hash on" \
  'grep -Fq "if EXPECTED=\$(bash \"\$HERE/iso-verify.sh\" \"\$ISO\" \"\$PROFILES/\$PROF.json\" \"\$ISO_KEY\") && [[ \"\$EXPECTED\" =~ ^[0-9a-f]{64}\$ ]]; then" "$VS" && grep -Fq "\"\$PIN\" \"\$EXPECTED\" <<" "$VS"'
idok() { PROF=$1 bash -c "$(grep -F '[[ "$PROF" =~' "$VS" | head -1 | sed 's/^{ //; s/ && \[ -f .*//') && echo yes" 2>/dev/null | grep -q yes; }
t "verify-stick.sh: the stick's profile id is never a path" '! idok "../../../../proc/self/cwd/p" && ! idok "a/b" && ! idok "" && idok ubuntu'
rel() { VID=$1 ISO=$2 bash -c "set -e; $(sed -n '/^case "$(basename -- "$ISO")" in$/,/^esac$/p' "$BU")" >/dev/null 2>&1; }
t "build-usb.sh: ISO of this computer's release accepted (26.04 / 13 / 22.3)" \
  'rel 26.04 ubuntu-26.04.1-desktop-amd64.iso && rel 26.04 ubuntu-26.04-desktop-amd64.iso && rel 13 debian-live-13.8.0-amd64-gnome.iso && rel 22.3 linuxmint-22.3-cinnamon-64bit.iso'
t "build-usb.sh: ISO of another release refused" \
  '! rel 26.04 ubuntu-24.04.3-desktop-amd64.iso && ! rel 13 debian-live-12.13.0-amd64-gnome.iso && ! rel 22.3 linuxmint-22.2-cinnamon-64bit.iso && ! rel "" ubuntu-.iso'

echo "RESULT: $pass passed, $fail failed"; [ "$fail" -eq 0 ]
