#!/bin/bash
# Verify an official live ISO before it is used:  bash tools/iso-verify.sh <live.iso> <profiles/ID.json> [key-file]
#  1. the checksum and signature files (names from the profile's "iso" section; Ubuntu defaults SHA256SUMS +
#     SHA256SUMS.gpg) are copied ONCE into a private folder, and only those copies are checked and read;
#  2. the signature must be VALID and made by a key whose fingerprint is PINNED in the profile (so a key file from
#     a keyserver or a download is accepted only if it really is that key); profiles without pinned fingerprints
#     (Ubuntu) accept a valid signature from the distro keyrings they list (default: the profile's "keyring");
#  3. the ISO's file name must match the profile's pattern, and the signed checksum file must have exactly one line
#     for exactly that name; the ISO itself is hashed (in Python - no shell or awk ever interprets the name).
# On success: a message on stderr and ONLY the signed SHA-256 on stdout, so callers can check what they write.
# Anything else: exit 1 - do NOT use the ISO.
set -euo pipefail
die() { echo "$*" >&2; exit 1; }
[ $# -ge 2 ] || die "usage: bash tools/iso-verify.sh <live.iso> <profiles/ID.json> [key-file]"
ISO=$(readlink -m -- "$1"); PJ=$2; EXTRA=${3:-}
[ -f "$ISO" ] || die "ISO $ISO not found (or not a regular file)."
[ -f "$PJ" ] || die "Profile $PJ not found."
ISO_DIR=$(dirname -- "$ISO")
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT            # private (0700; root's own when run with sudo)
mkdir -m 700 "$W/gh"; export GNUPGHOME="$W/gh"      # an empty GnuPG home: gpgv never falls back to anyone's keys

python3 -I - "$PJ" > "$W/cfg" <<'PYEOF'
import json, re, sys
d = json.load(open(sys.argv[1])); iso = d.get("iso") or {}
sums, sig = iso.get("sums", "SHA256SUMS"), iso.get("sig", "SHA256SUMS.gpg")
for n in (sums, sig):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", n):
        sys.exit(f"Bad checksum file name {n!r} in the profile.")
fprs = [f.replace(" ", "").upper() for f in iso.get("fingerprints", [])]
if not all(re.fullmatch(r"[0-9A-F]{40}", f) for f in fprs):
    sys.exit("Bad fingerprint in the profile.")
rings = iso.get("keyrings", [d["keyring"]] if d.get("keyring") else [])
if not all(r.startswith("/") for r in rings):
    sys.exit("Profile keyrings must be absolute paths.")
if not iso.get("pattern"):
    sys.exit("The profile has no ISO name pattern.")
print(sums); print(sig); print(" ".join(fprs)); print(iso["pattern"])
print(" ".join(iso.get("key_hint", "").split()))
for r in rings:
    print(r)
PYEOF
mapfile -t F < "$W/cfg"
SUMS=${F[0]}; SIG=${F[1]}; PINNED=${F[2]}; PATTERN=${F[3]}; HINT=${F[4]}; KEYRINGS=("${F[@]:5}")

for f in "$SUMS" "$SIG"; do                         # one read each, size-capped, into the private folder
  [ -f "$ISO_DIR/$f" ] || die "Missing $ISO_DIR/$f - download it from the same place as the ISO."
  head -c 1048577 -- "$ISO_DIR/$f" > "$W/$f"
  [ "$(stat -c %s "$W/$f")" -le 1048576 ] || die "$f is larger than 1 MiB: not a checksum/signature file."
done

ARGS=()
for k in "${KEYRINGS[@]}"; do [ -f "$k" ] && ARGS+=(--keyring "$k"); done
if [ -n "$EXTRA" ]; then
  [ -n "$PINNED" ] || die "This profile pins no fingerprint, so an extra key file is not accepted."
  X=$(readlink -m -- "$EXTRA"); [ -f "$X" ] || die "Key file $X not found."
  head -c 1048577 -- "$X" > "$W/extra.in"
  if head -c 14 "$W/extra.in" | grep -q -- '-----BEGIN PGP'; then         # armored export: gpgv needs binary
    gpg --batch --quiet --dearmor -o "$W/extra.gpg" "$W/extra.in" 2>/dev/null || die "Key file $X: cannot read it."
  else
    cp -- "$W/extra.in" "$W/extra.gpg"
  fi
  ARGS+=(--keyring "$W/extra.gpg")
fi
[ ${#ARGS[@]} -gt 0 ] || die "No signing key available to check $SIG. $HINT"
gpgv --status-fd 3 "${ARGS[@]}" "$W/$SIG" "$W/$SUMS" 3>"$W/status" >/dev/null 2>&1 || true

python3 -I - "$W/status" "$W/$SUMS" "$ISO" "$PINNED" "$PATTERN" "$SIG" "$SUMS" "$HINT" <<'PYEOF'
import fnmatch, hashlib, os, re, stat, sys
status, sums, iso, pinned, pattern, sig, sumsname, hint = sys.argv[1:9]
pinned = set(pinned.split())
def die(m):
    print(m, file=sys.stderr); sys.exit(1)
# 1. signatures, judged one by one (a file may carry several)
blocks, cur = [], None
for line in open(status, errors="replace"):
    p = line.split()
    if len(p) < 2 or p[0] != "[GNUPG:]":
        continue
    if p[1] == "NEWSIG" or cur is None:
        cur = {"tags": set(), "fprs": set()}; blocks.append(cur)
    cur["tags"].add(p[1])
    if p[1] == "VALIDSIG" and len(p) >= 3:
        cur["fprs"].add(p[2])
        if len(p) >= 12:
            cur["fprs"].add(p[11])
if any("BADSIG" in b["tags"] for b in blocks):
    die(f"{sig} carries a BAD signature: {sumsname} was changed after signing. Do not use this ISO.")
unclean = {"EXPKEYSIG", "REVKEYSIG", "EXPSIG"}
ours = [b for b in blocks if "VALIDSIG" in b["tags"] and (not pinned or b["fprs"] & pinned)]
if pinned and any(b["tags"] & unclean for b in ours):
    die(f"{sumsname} is signed by the distro's pinned key, but that key is expired or revoked. Do not use this ISO.")
good = [b for b in ours if not b["tags"] & unclean]
if not good:
    die(f"{sumsname} is not validly signed by {'a pinned key' if pinned else 'a key'} of this distro. {hint}".strip())
signer = sorted((good[0]["fprs"] & pinned) or good[0]["fprs"])[0]
# 2. the name: the profile's pattern, then exactly one line for exactly this name
name = os.path.basename(iso)
if not fnmatch.fnmatchcase(name, pattern.replace("{release}", "*")):
    die(f"{name} does not look like this distro's live ISO (expected {pattern}).")
hits = []
for raw in open(sums, "rb").read().split(b"\n"):
    m = re.fullmatch(rb"([0-9a-fA-F]{64}) [ *](?:\./)?(.+)", raw)
    if m and m.group(2) == os.fsencode(name):
        hits.append(m.group(1).decode().lower())
if len(hits) != 1:
    die(f"{sumsname} has {'no' if not hits else 'more than one'} line for {name}.")
# 3. the ISO's own bytes
h = hashlib.sha256()
with open(iso, "rb") as f:
    if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
        die(f"{iso} is not a regular file.")
    for chunk in iter(lambda: f.read(8 << 20), b""):
        h.update(chunk)
if h.hexdigest() != hits[0]:
    die("ISO checksum MISMATCH. Do not use this ISO.")
print(f"   ISO verified: {sumsname} signed by {signer}, SHA-256 of {name} matches.", file=sys.stderr)
print(hits[0])
PYEOF
