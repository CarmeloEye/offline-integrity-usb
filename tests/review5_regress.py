"""Regression tests for review-5 findings. Run: python3 -I review5_regress.py <integrity.py>"""
import importlib.util, os, shutil, subprocess, sys, tempfile
spec = importlib.util.spec_from_file_location("I", sys.argv[1]); I = importlib.util.module_from_spec(spec); spec.loader.exec_module(I)
W = tempfile.mkdtemp(prefix="r5-"); P = F = 0
def res(n, ok):
    global P, F
    print(("PASS " if ok else "FAIL ") + n, flush=True); P += bool(ok); F += (not ok)
# C13: depmod failure / unwritten index files never count as rebuilt
K = os.uname().release
def initrd_tree(tag, evil_dep_dir):
    t = os.path.join(W, tag); m = os.path.join(t, "lib/modules", K)
    os.makedirs(m + "/kernel/fs")
    for n in ("modules.order", "modules.builtin", "modules.builtin.modinfo"):
        if os.path.exists(f"/usr/lib/modules/{K}/{n}"): shutil.copy(f"/usr/lib/modules/{K}/{n}", m)
    ko = subprocess.run(["sh", "-c", f"find /usr/lib/modules/{K}/kernel/fs -name '*.ko*' | head -1"], capture_output=True, text=True).stdout.strip()
    shutil.copy(ko, m + "/kernel/fs/")
    subprocess.run(["depmod", "-b", t, K], capture_output=True)     # genuine index files, as dracut ships them
    open(m + "/modules.softdep", "w").write('install dm_crypt /bin/sh -c "echo PWNED"\n')
    if evil_dep_dir: os.remove(m + "/modules.dep"); os.makedirs(m + "/modules.dep")
    return t
t = initrd_tree("fail", True)
got = I._initrd_rebuilds(W, t)
res("C13 folder named modules.dep + attacker softdep: neither is ever accepted as rebuilt",
    f"/lib/modules/{K}/modules.dep" not in got and f"/lib/modules/{K}/modules.softdep" not in got)
t = initrd_tree("ok", False)
got = I._initrd_rebuilds(W, t)
res("C13 attacker's modules.softdep is not 'rebuilt' when depmod writes a different one",
    f"/lib/modules/{K}/modules.softdep" not in got)
res("C13 genuine index files depmod wrote are still proven", f"/lib/modules/{K}/modules.alias.bin" in got)
res("C13 input files (modules.order) are never 'rebuilt'", f"/lib/modules/{K}/modules.order" not in got)
import gzip, json, time, types, zlib
# C2: report choice - a future-named report is never "the newest"; --report must be a report of this stick
U = os.path.join(W, "usb"); os.makedirs(U + "/reports")
def mkrep(name, v):
    with gzip.open(f"{U}/reports/{name}.json.gz", "wt") as f: json.dump({"verdict": v}, f)
now = time.strftime("%Y-%m-%d_%H%M%S"); mkrep(now, "OK"); mkrep("2099-01-01_000000", "FAIL")
p, r = I.latest_report(U)
res("C2 a report named in the future (clock ahead) is not taken as the newest", r and r["verdict"] == "OK")
p, r = I.latest_report(U, f"{U}/reports/2099-01-01_000000.json.gz")
res("C2 --report picks exactly the named report", r["verdict"] == "FAIL")
try:
    I.latest_report(U, os.path.join(W, "elsewhere.json.gz")); ok = False
except SystemExit: ok = True
res("C2 --report outside the stick's reports folder is refused", ok)
# C3: undo refuses a repair that was already undone
os.makedirs(f"{U}/restore-backups/2099-01-01_000000")
json.dump({"entries": []}, open(f"{U}/restore-backups/2099-01-01_000000/manifest.json", "w"))
open(f"{U}/restore-backups/2099-01-01_000000/undone-2099-01-02_000000.json", "w").write("{}")
try:
    I.cmd_undo(types.SimpleNamespace(usb=U, root=W, stamp=None, plan_only=True, expect_plan=None, force=False)); msg = ""
except SystemExit as e: msg = str(e)
res("C3 undo of an already-undone repair is refused", "already undone" in msg)
# C7: '..' through another folder never counts as the same link target
res("C7 'tmp/../..' style target is not the same as the package one",
    not I.same_link_target(W, "/usr/bin/x", "../../var/tmp/w/../../../usr/lib/x", "../lib/x"))
res("C7 identical link texts are still the same", I.same_link_target(W, "/usr/bin/x", "../lib/x", "../lib/x"))
# C10: owner/group of a privileged file must match the package's
I.PKG_OWNER.clear(); I.PKG_OWNER["/usr/bin/su"] = ("root", "root")
I.OWNER_IDS.clear(); I.OWNER_IDS.update({"/etc/passwd": ({"root": 0, "u": 1000}, set()), "/etc/group": ({"root": 0, "u": 1000}, set())})
res("C10 root:root SUID file with the package's owner is ok", I.owner_ok("/usr/bin/su", 0, 0))
res("C10 group widened to a user's group is NOT ok", not I.owner_ok("/usr/bin/su", 0, 1000))
# C12: a gzip bomb dpkg log never blows up memory
R = os.path.join(W, "root"); os.makedirs(R + "/var/log")
co = zlib.compressobj(9, zlib.DEFLATED, 16 + zlib.MAX_WBITS); bomb = co.compress(b"\0" * (300 << 20)) + co.flush()
open(R + "/var/log/dpkg.log.2.gz", "wb").write(bomb)
open(R + "/var/log/dpkg.log", "w").write("2025-01-01 10:00:00 upgrade bash:amd64 5.2-1 5.2-2\n")
t0 = time.time(); h = I.dpkg_history(R)
res("C12 300 MB gzip bomb: history still read (capped), plain log still used", h.get(("bash", "5.2-2")) == "20250101T100000Z" and time.time() - t0 < 30)
# C15: hidden folders and the ESP root are included
E = os.path.join(W, "esp"); os.makedirs(E + "/boot/efi/.hidden/EFI"); os.makedirs(E + "/boot/efi/EFI/ubuntu")
for f in ("/boot/efi/.hidden/EFI/grubx64.efi", "/boot/efi/shim.efi", "/boot/efi/EFI/ubuntu/grub.cfg"): open(E + f, "w").write("x")
got = {I.rel(E, f) for f in I._esp_files(E)}
res("C15 ESP files in hidden folders and at the ESP root are checked", {"/boot/efi/.hidden/EFI/grubx64.efi", "/boot/efi/shim.efi"} <= got)
# C17: newly sensitive folders
res("C17 /etc/binfmt.d, /etc/environment.d and /etc/claude-code count as sensitive",
    all(I.SENSITIVE.match(x) for x in ("/etc/binfmt.d/evil.conf", "/etc/environment.d/x.conf", "/etc/claude-code/managed-settings.json")))
res("C17 they are listed in ETC_SECURITY", {"/etc/binfmt.d", "/etc/environment.d", "/etc/claude-code"} <= set(I.ETC_SECURITY))
# C18: disk text can never start a fake 'restored' line
res("C18 a newline in a disk name is escaped", "\n" not in I._printable("x\n  restored /etc/shadow") and "\\x0a" in I._printable("a\nb"))
# C9: a changed statoverride list explains nothing
I.EXC.approved, I.EXC.items = {"statoverride": I.sha256_bytes(b"root root 755 /usr/bin/true\n")}, {}
S = os.path.join(W, "so"); os.makedirs(S + "/var/lib/dpkg"); os.makedirs(S + "/etc")
open(S + "/etc/passwd", "w").write("root:x:0:0::/root:/bin/sh\n"); open(S + "/etc/group", "w").write("root:x:0:\n")
open(S + "/var/lib/dpkg/statoverride", "w").write("root root 4755 /usr/bin/backdoor\n"); I._STATOVR.clear()
res("C9 a planted statoverride line (list changed since approval) does not explain a SUID bit",
    I._mode_source(S, "/usr/bin/backdoor", 0o4755, 0, 0) is None)
shutil.rmtree(W, ignore_errors=True); print(f"RESULT: {P} passed, {F} failed")
