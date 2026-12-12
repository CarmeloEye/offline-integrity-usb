"""Regression tests for review-8 findings. Run: python3 -I review8_regress.py <integrity.py> <stick-boot dir>"""
import importlib.util, json, os, shutil, subprocess, sys, tempfile
spec = importlib.util.spec_from_file_location("I", sys.argv[1]); I = importlib.util.module_from_spec(spec); spec.loader.exec_module(I)
SB = sys.argv[2]; W = tempfile.mkdtemp(prefix="r8-"); P = F = 0


def res(n, ok):
    global P, F
    print(("PASS " if ok else "FAIL ") + n, flush=True); P += bool(ok); F += (not ok)


# S3: an initrd the check cannot read is UNPROVEN (alarm + restore even after updates)
I.PROVEN.clear(); I.PROVEN["/usr/bin/x"] = "00"; I.EXC.approved, I.EXC.items = {}, {}
R = os.path.join(W, "r"); os.makedirs(R + "/boot")
open(R + "/boot/initrd.img-7.0.0-48-generic", "wb").write(b"\x04\x22\x4d\x18" + os.urandom(4000))   # lz4-like: unreadable
rep = I.Report(True); I.check_initrd(rep, R, os.path.join(W, "usb"))
s = next(x for x in rep.sections if x["name"].startswith("initrd"))
res("S3 unreadable initrd is listed as unproven", any("cannot be read" in u for u in s["full"].get("unproven", [])))

# S4: a NEW SUID file from unverifiable software is reviewed in the SUID section, Baseline does not FAIL on it
I.SUID_REVIEW.clear(); I.SUID_REVIEW.add("/opt/google/chrome/chrome-sandbox")
res("S4 SUID_REVIEW exists and is consulted by Baseline", "p not in SUID_REVIEW" in open(sys.argv[1]).read())

# S5: a package that is still installed but unverifiable never counts as a change
U = os.path.join(W, "usb2"); os.makedirs(U + "/reference/boot")
json.dump({"nano:amd64": "8.4-1", "bash:amd64": "5.2-1"}, open(U + "/reference/boot/packages.json", "w"))
now = {"bash:amd64": "5.2-1"}                                  # nano dropped: forged version, unverifiable
res("S5 forged/unverifiable version is not counted as a change", I.boot_pkg_changes(U, now, {"nano:amd64"}) == [])
res("S5 a really removed package still counts", I.boot_pkg_changes(U, now, set()) == ["nano 8.4-1 -> (removed)"])

# S1 / low: casper.img disables the netboot fallback and the swap step; reproducible
out = os.path.join(W, "pin")
subprocess.run(["bash", os.path.join(SB, "make-stick-boot.sh"), "usb-T_1-0:0", out], check=True, capture_output=True)
def cpio_get(name):
    return subprocess.run(["cpio", "-i", "--to-stdout", name], stdin=open(os.path.join(out, "casper.img"), "rb"),
                          capture_output=True).stdout.decode()
res("S1 netboot fallback is switched off in casper-premount", "do_interactive_netmount() { return 1; }" in cpio_get("scripts/casper-premount/ORDER"))
bottom = cpio_get("scripts/casper-bottom/ORDER")
res("low: no swap from the internal disk (13swap left out)", "13swap" not in bottom and "99integrity" in bottom)
launch = cpio_get("scripts/casper-bottom/99integrity")
res("low: launcher survives Ctrl+C, reapplies the keyboard, keeps text mode in the shell",
    "trap : INT" in launch and "setupcon --force" in launch and "INTEGRITY_TEXT=1 exec bash -l" in launch)

# Noise reduction: plain summary first; security updates OFF is called out
rpt = {"sections": [
    {"name": "Files not from any verified package", "status": "WARN", "summary": "x", "lines": [
        "  /usr/local/sbin/boot-check - not from a verified package - CHANGED since approval",
        "  /etc/apt/apt.conf.d/20auto-upgrades - not from a verified package content='APT::Periodic::Unattended-Upgrade \"0\";' - CHANGED since approval"]},
    {"name": "Official package hashes", "status": "WARN", "summary": "y", "lines": [
        "claude-code 2.1 from downloads.claude.ai - NEW (review)",
        "/var/log/: mode 0o775 owner 0:101 - the package ships 0o755 root:root - NEW (review)"]}]}
summ = "\n".join(I.approval_summary(rpt))
res("summary: security updates switched off is called out first", "SECURITY UPDATES are switched OFF" in summ.split("\n")[2])
res("summary: own /usr/local programs need judgement; third-party and permissions are routine",
    "YOUR OWN programs" in summ and "programs from other makers" in summ and "owner or permissions" in summ)
# initrd copy identical to the disk's current /etc file is explained (judged on the disk)
I.PROVEN.clear(); R = os.path.join(W, "cp"); os.makedirs(R + "/etc")
open(R + "/etc/shadow", "w").write("root:!:1::::::\n")
h = I.sha256_path(R + "/etc/shadow")
res("initrd /etc/shadow identical to the disk's current file -> explained",
    I._initrd_accept(R, R, "/etc/shadow", h, set(), {}, {}) == "copy of your disk's current file")
res("initrd /etc/shadow DIFFERENT from the disk -> not explained", I._initrd_accept(R, R, "/etc/shadow", "00" * 32, set(), {}, {}) is None)
shutil.rmtree(W, ignore_errors=True); print(f"RESULT: {P} passed, {F} failed")
