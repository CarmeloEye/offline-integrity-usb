#!/bin/bash
# apt-based download of third-party packages, tested against a LOCAL test repository (no network).
# Run: bash apt_download_test.sh <path to integrity.py>
IP=$1; W=$(mktemp -d); cd "$W" || exit 1
mkdir -p repo pkg/DEBIAN pkg/usr/share/demo work/lists/partial work/cache/archives/partial
printf 'Package: demo-pkg\nVersion: 1.0\nArchitecture: all\nMaintainer: t <t@t>\nDescription: test\n' > pkg/DEBIAN/control
echo hi > pkg/usr/share/demo/file
dpkg-deb --build pkg repo/demo-pkg_1.0_all.deb >/dev/null
(cd repo && dpkg-scanpackages . /dev/null > Packages 2>/dev/null)
WANT=$(sha256sum < repo/demo-pkg_1.0_all.deb | cut -d' ' -f1)
echo "deb [trusted=yes] file:$W/repo ./" > work/sources.list; : > work/status
python3 -I - "$IP" "$W/work" "$WANT" </dev/null 2>&1 <<'EOF'
import importlib.util, os, subprocess, sys
spec = importlib.util.spec_from_file_location("I", sys.argv[1]); I = importlib.util.module_from_spec(spec); spec.loader.exec_module(I)
w, want = sys.argv[2], sys.argv[3]
opts = ["-o", f"Dir::Etc::sourcelist={w}/sources.list", "-o", "Dir::Etc::sourceparts=-", "-o", f"Dir::State::Lists={w}/lists",
        "-o", f"Dir::State::status={w}/status", "-o", f"Dir::Cache={w}/cache", "-o", "Dir::Etc::preferencesparts=-",
        "-o", f"APT::Sandbox::User={os.environ.get('USER', 'nobody')}", "-o", "Debug::NoLocking=1", "-o", "Acquire::Languages=none",
        "-o", "APT::Architectures=amd64"]
r = subprocess.run(["apt-get", "update", "-q"] + opts, capture_output=True, text=True, timeout=60)
print("apt update rc", r.returncode)
I.APT_CTX.update(opts=opts, work=w)
deb = os.path.join(w, "got.deb")
e = I.apt_download("demo-pkg", "1.0", "all", want, deb)
print("PASS apt download + hash check" if e is None and I.sha256_path(deb) == want else f"FAIL apt download: {e}")
e2 = I.apt_download("demo-pkg", "1.0", "all", "0" * 64, deb + "2")
print("PASS wrong hash refused, nothing kept" if e2 == "HASH MISMATCH" and not os.path.exists(deb + "2") else f"FAIL wrong hash: {e2}")
e3 = I.apt_download("demo-pkg", "9.9", "all", want, deb + "3")
print("PASS missing version reported" if e3 and e3.startswith("apt download failed") else f"FAIL missing: {e3}")
rep = I.Report(False); rep.add("Official package hashes", "WARN", "x", [], {"incomplete_reasons": ["download/archive errors"]})
print("PASS packages not checked -> verdict INCOMPLETE" if rep.verdict() == "WARN + INCOMPLETE" else f"FAIL verdict {rep.verdict()}")
EOF
cd /; rm -rf "$W"
