"""Regression tests for the false alarms found in the first real check, using this
computer's real files where possible. Run: python3 -I run1_regress.py <path to integrity.py>"""
import importlib.util, os, shutil, stat, sys, tempfile, types

spec = importlib.util.spec_from_file_location("I", sys.argv[1]); I = importlib.util.module_from_spec(spec); spec.loader.exec_module(I)
W = tempfile.mkdtemp(prefix="run1-")
P = F = 0


def res(name, ok):
    global P, F
    print(("PASS " if ok else "FAIL ") + name); P += bool(ok); F += (not ok)


def reset():
    for g in (I.PROVEN, I.PROVEN_LINKS, I.PKG_MODE, I.FILE_PKG):
        g.clear()
    I.VERIFIED_SCRIPTS.clear(); I.CONF_PATHS.clear(); I._DRACUT.clear()
    I.EXC.approved, I.EXC.items = {}, {}


# ---- xkb: same target written as relative vs absolute link
R = os.path.join(W, "r1"); os.makedirs(R + "/usr/share/X11"); os.makedirs(R + "/usr/share/xkeyboard-config-2")
os.symlink("/usr/share/xkeyboard-config-2", R + "/usr/share/X11/xkb")
res("xkb: '../xkeyboard-config-2' and '/usr/share/xkeyboard-config-2' are the same target",
    I.same_link_target(R, "/usr/share/X11/xkb", "/usr/share/xkeyboard-config-2", "../xkeyboard-config-2"))
os.makedirs(R + "/usr/share/evil")
res("xkb: a link to a different folder is still a difference",
    not I.same_link_target(R, "/usr/share/X11/xkb", "/usr/share/evil", "../xkeyboard-config-2"))

# ---- sudoedit via update-alternatives (Ubuntu 26.04: sudo-rs)
reset()
R = os.path.join(W, "r2"); os.makedirs(R + "/usr/bin"); os.makedirs(R + "/etc/alternatives"); os.makedirs(R + "/usr/lib/cargo/bin")
open(R + "/usr/lib/cargo/bin/sudo", "wb").write(b"SUDO-RS")
os.symlink("/etc/alternatives/sudoedit", R + "/usr/bin/sudoedit")
os.symlink("/usr/lib/cargo/bin/sudo", R + "/etc/alternatives/sudoedit")
I.PROVEN["/usr/lib/cargo/bin/sudo"] = I.sha256_bytes(b"SUDO-RS")
ok, info = I.judge_alternative(R, "/usr/bin/sudoedit", "/usr/bin/sudoedit", "/etc/alternatives/sudoedit")
res(f"sudoedit -> alternatives -> proven sudo-rs accepted ({info})", ok)
os.remove(R + "/etc/alternatives/sudoedit"); open(R + "/tmp-evil", "wb").write(b"EVIL")
os.symlink("/tmp-evil", R + "/etc/alternatives/sudoedit")
ok, info = I.judge_alternative(R, "/usr/bin/sudoedit", "/usr/bin/sudoedit", "/etc/alternatives/sudoedit")
res("alternative pointing to an unproven file is refused", not ok)
os.remove(R + "/etc/alternatives/sudoedit"); os.symlink("/usr/lib/cargo/bin/hop", R + "/etc/alternatives/sudoedit")
os.symlink("/usr/lib/cargo/bin/sudo", R + "/usr/lib/cargo/bin/hop")
ok, info = I.judge_alternative(R, "/usr/bin/sudoedit", "/usr/bin/sudoedit", "/etc/alternatives/sudoedit")
res("an extra unproven link in the chain is refused", not ok)

# ---- .pyc compiled through an equivalent path: this computer's real libstdcxx files
reset()
src = "/usr/share/gcc/python/libstdcxx"
if os.path.isdir(src):
    R = os.path.join(W, "r3"); shutil.copytree(src, R + src)
    for d, _, fs in os.walk(R + src):
        for n in fs:
            if n.endswith(".py"):
                p = os.path.join(d, n); I.PROVEN[I.rel(R, p)] = I.sha256_path(p)
    rep = I.Report(True); I.check_pycache(rep, R)
    s = rep.sections[0]
    res(f"real libstdcxx .pyc (compiled via ../../share path) proven: {s['summary']}", s["status"] == "OK" and "0 differ" in s["summary"])
    pycs = sorted(os.path.join(d, n) for d, _, fs in os.walk(R + src) for n in fs if n.endswith(".pyc") and len(open(os.path.join(d, n), "rb").read()) > 64)
    if pycs:                                   # whichever Python version compiled them on this computer
        pyc = pycs[0]
        data = bytearray(open(pyc, "rb").read()); data[-40] ^= 0xFF; open(pyc, "wb").write(bytes(data))
        rep = I.Report(True); I.check_pycache(rep, R)
        res("a tampered libstdcxx .pyc is still caught", rep.sections[0]["status"] == "FAIL")
    else:
        print("   [SKIP] no compiled libstdcxx .pyc on this computer")
else:
    print("   [SKIP] real libstdcxx .pyc test: gcc python files not on this computer")

# ---- SUID bits set after install: real statoverride and real install scripts
reset()
I.FILE_PKG.update({"/usr/bin/pkexec": "pkexec", "/usr/bin/ssh-agent": "openssh-client", "/usr/bin/fusermount3": "fuse3",
                   "/usr/bin/ls": "coreutils"})
for pk in ("pkexec", "openssh-client", "fuse3"):
    I.VERIFIED_SCRIPTS.add(f"/var/lib/dpkg/info/{pk}.postinst")
ON_REFERENCE = 'VERSION_ID="26.04"' in open("/etc/os-release").read() and os.path.exists("/var/lib/dpkg/info/pkexec.postinst")
for path, mode in (("/usr/bin/pkexec", 0o4755), ("/usr/bin/ssh-agent", 0o2755), ("/usr/bin/fusermount3", 0o4755),
                   ("/usr/bin/crontab", 0o2755), ("/usr/lib/dbus-1.0/dbus-daemon-launch-helper", 0o4754)):
    if not ON_REFERENCE:                       # these read this computer's real install scripts (Ubuntu 26.04)
        print(f"   [SKIP] {path}: real install-script test runs on Ubuntu 26.04 only"); continue
    src_ = I._mode_source("/", path, mode)
    res(f"{path} {oct(mode)} explained by: {src_}", bool(src_))
res("SUID on /usr/bin/ls is NOT explained (would stay FAIL)", I._mode_source("/", "/usr/bin/ls", 0o4755) is None)
res("pkexec with a different mode (6755) is NOT explained", I._mode_source("/", "/usr/bin/pkexec", 0o6755) is None)
I.VERIFIED_SCRIPTS.clear()
res("an install script that was not verified explains nothing", I._mode_source("/", "/usr/bin/pkexec", 0o4755) is None)

# ---- config files of verified packages are not listed again as unowned
reset()
R = os.path.join(W, "r5"); os.makedirs(R + "/etc/pam.d"); os.makedirs(R + "/usr/bin")
open(R + "/etc/pam.d/sudo", "w").write("@include u2f-keyonly\n"); open(R + "/etc/pam.d/evil", "w").write("auth sufficient pam_permit.so\n")
open(R + "/usr/bin/x", "w").write("x"); I.PROVEN["/usr/bin/x"] = I.sha256_bytes(b"x"); I.CONF_PATHS.add("/etc/pam.d/sudo")
rep = I.Report(True); I.check_unowned(rep, R)
txt = "\n".join(l for s in rep.sections for l in s["lines"])
res("edited conffile /etc/pam.d/sudo not listed again as unowned", "/etc/pam.d/sudo" not in txt)
res("a planted /etc/pam.d/evil is still listed", "/etc/pam.d/evil" in txt)

# ---- CUPS backend hard link and .pyc not double-listed
reset()
R = os.path.join(W, "r6"); os.makedirs(R + "/usr/lib/cups/backend-available"); os.makedirs(R + "/usr/lib/cups/backend")
os.makedirs(R + "/usr/lib/python3/x/__pycache__")
open(R + "/usr/lib/cups/backend-available/usb", "wb").write(b"USB-BACKEND")
os.link(R + "/usr/lib/cups/backend-available/usb", R + "/usr/lib/cups/backend/usb")
open(R + "/usr/lib/cups/backend/evil", "wb").write(b"USB-BACKEND")          # same content, NOT a hard link
open(R + "/usr/lib/python3/x/__pycache__/m.cpython-314.pyc", "wb").write(b"pyc")
I.PROVEN["/usr/lib/cups/backend-available/usb"] = I.sha256_bytes(b"USB-BACKEND")
rep = I.Report(True); I.check_unowned(rep, R)
sec = next(x for x in rep.sections if x["name"].startswith("Files not"))
txt = "\n".join(sec["lines"])
res(f"CUPS backend/usb (hard link of a proven file) counted and SHOWN once in the pinned list: {sec['summary']}",
    "/usr/lib/cups/backend/usb = hard link of /usr/lib/cups/backend-available/usb" in txt and "1 hard links of proven files" in sec["summary"])
res("a same-content copy that is NOT a hard link is still listed", "/usr/lib/cups/backend/evil" in txt)
res(".pyc files are left to the bytecode check (not listed twice)", "m.cpython-314.pyc" not in txt)

# ---- AMD microcode: dracut host-only puts only this CPU family's file into the initrd
reset()
R = os.path.join(W, "r7"); os.makedirs(R + "/usr/lib/firmware/amd-ucode"); T = os.path.join(W, "t7")
os.makedirs(T + "/kernel/x86/microcode")
for n, body in (("microcode_amd.bin", b"FAM-OLD"), ("microcode_amd_fam17h.bin", b"FAM17"), ("microcode_amd_fam19h.bin", b"FAM19")):
    open(f"{R}/usr/lib/firmware/amd-ucode/{n}", "wb").write(body); I.PROVEN[f"/usr/lib/firmware/amd-ucode/{n}"] = I.sha256_bytes(body)
open(T + "/kernel/x86/microcode/AuthenticAMD.bin", "wb").write(b"FAM17")
res("host-only AMD microcode (only the fam17h file) proven", "/kernel/x86/microcode/AuthenticAMD.bin" in I._initrd_rebuilds(R, T))
open(T + "/kernel/x86/microcode/AuthenticAMD.bin", "wb").write(b"FAM-OLDFAM17FAM19")
res("all-families AMD microcode still proven", "/kernel/x86/microcode/AuthenticAMD.bin" in I._initrd_rebuilds(R, T))
open(T + "/kernel/x86/microcode/AuthenticAMD.bin", "wb").write(b"EVIL-MICROCODE")
res("other microcode content is NOT proven", "/kernel/x86/microcode/AuthenticAMD.bin" not in I._initrd_rebuilds(R, T))

# ---- dracut renamed module scripts: real dracut files from this computer
reset()
pairs = (("/usr/lib/dracut/modules.d/70crypt/parse-crypt.sh", "/var/lib/dracut/hooks/cmdline/30-parse-crypt.sh"),
         ("/usr/lib/dracut/modules.d/77dracut-systemd/dracut-cmdline.sh", "/usr/bin/dracut-cmdline"))
for srcp, initrd_name in pairs:
    if os.path.exists(srcp):
        h = I.sha256_path(srcp); I.PROVEN[srcp] = h
for srcp, initrd_name in pairs:
    if os.path.exists(srcp):
        h = I.sha256_path(srcp)
        res(f"dracut: {initrd_name} == proven {os.path.basename(srcp)}",
            I._initrd_accept(W, W, initrd_name, h, set(), {}, {}) == "dracut module file")
res("dracut: other content under a dracut name is NOT accepted",
    I._initrd_accept(W, W, "/usr/bin/dracut-cmdline", I.sha256_bytes(b"evil"), set(), {}, {}) is None)
if os.path.exists(pairs[0][0]):
    res("dracut: proven dracut content under an unrelated name is NOT accepted",
        I._initrd_accept(W, W, "/init", I.sha256_path(pairs[0][0]), set(), {}, {}) is None)
else:
    print("   [SKIP] dracut real-file tests: dracut is not installed on this computer")

shutil.rmtree(W, ignore_errors=True)
print(f"RESULT: {P} passed, {F} failed")
sys.exit(1 if F else 0)
