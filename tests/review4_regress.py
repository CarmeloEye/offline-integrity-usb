"""Regression tests for review-4 findings (C1-C14 + lows). Run: python3 -I review4_regress.py <integrity.py>"""
import gzip, importlib.util, io, json, os, shutil, stat, sys, tempfile, time, types

spec = importlib.util.spec_from_file_location("I", sys.argv[1]); I = importlib.util.module_from_spec(spec); spec.loader.exec_module(I)
W = tempfile.mkdtemp(prefix="r4-")
P = F = 0


def res(name, ok):
    global P, F
    print(("PASS " if ok else "FAIL ") + name, flush=True); P += bool(ok); F += (not ok)


def reset():
    for g in (I.PROVEN, I.PROVEN_LINKS, I.PKG_MODE, I.FILE_PKG):
        g.clear()
    I.VERIFIED_SCRIPTS.clear(); I.CONF_PATHS.clear(); I.PROVEN_DIRS.clear(); I._DRACUT.clear(); I._STATOVR.clear()
    I.DPKG_NEW.clear(); I.EXC.approved, I.EXC.items = {}, {}


def unowned_text(R):
    rep = I.Report(True); I.check_unowned(rep, R)
    sec = next(x for x in rep.sections if x["name"].startswith("Files not"))
    return "\n".join(sec["lines"]), sec


# ---- C9 hard links
reset()
R = os.path.join(W, "c9"); os.makedirs(R + "/usr/bin"); os.makedirs(R + "/usr/local/bin"); os.makedirs(R + "/etc/systemd/system")
os.makedirs(R + "/usr/lib/cups/backend-available"); os.makedirs(R + "/usr/lib/cups/backend")
open(R + "/usr/bin/true", "wb").write(b"TRUE"); I.PROVEN["/usr/bin/true"] = I.sha256_bytes(b"TRUE")
os.link(R + "/usr/bin/true", R + "/usr/local/bin/apt")
os.link(R + "/usr/bin/true", R + "/etc/systemd/system/apparmor.service")
open(R + "/usr/lib/cups/backend-available/usb", "wb").write(b"USB"); I.PROVEN["/usr/lib/cups/backend-available/usb"] = I.sha256_bytes(b"USB")
os.link(R + "/usr/lib/cups/backend-available/usb", R + "/usr/lib/cups/backend/usb")
txt, sec = unowned_text(R)
res("C9 hard link of a proven file in /usr/local/bin is listed on its own", "/usr/local/bin/apt - not from a verified package" in txt)
res("C9 hard link into /etc/systemd is listed on its own", "/etc/systemd/system/apparmor.service - not from a verified package" in txt)
res("C9 the CUPS backend hard link is SHOWN in the pinned hard-link list (not silent)",
    "hard links of proven files at other places (1) - NEW" in txt and "/usr/lib/cups/backend/usb = hard link of" in txt)

# ---- C10 statoverride: owner/group must match; a NEW/CHANGED list explains nothing after approval
reset()
R = os.path.join(W, "c10"); os.makedirs(R + "/var/lib/dpkg"); os.makedirs(R + "/etc")
open(R + "/etc/passwd", "w").write("root:x:0:0::/root:/bin/sh\n"); open(R + "/etc/group", "w").write("root:x:0:\ncrontab:x:107:\n")
open(R + "/var/lib/dpkg/statoverride", "w").write("root crontab 2755 /usr/bin/crontab\n")
res("C10 first review: matching entry explains (and the list is shown)", bool(I._mode_source(R, "/usr/bin/crontab", 0o2755, 0, 107)))
res("C10 owner/group mismatch: NOT explained", I._mode_source(R, "/usr/bin/crontab", 0o2755, 0, 0) is None)
I.EXC.approved["statoverride"] = I.sha256_bytes(b"root crontab 2755 /usr/bin/crontab\n"); I._STATOVR.clear()
res("C10 approved, unchanged list still explains", bool(I._mode_source(R, "/usr/bin/crontab", 0o2755, 0, 107)))
open(R + "/var/lib/dpkg/statoverride", "a").write("root root 4755 /usr/bin/python3.14\n"); I._STATOVR.clear()
res("C10 attacker adds a line after approval: nothing is explained any more (stays FAIL)",
    I._mode_source(R, "/usr/bin/python3.14", 0o4755, 0, 0) is None and I._mode_source(R, "/usr/bin/crontab", 0o2755, 0, 107) is None)

# ---- C11 install-script explanation needs one command line with this mode and this file (real scripts)
reset()
for pk in ("pkexec", "openssh-client", "fuse3", "man-db"):
    I.VERIFIED_SCRIPTS.add(f"/var/lib/dpkg/info/{pk}.postinst")
I.FILE_PKG.update({"/usr/bin/pkexec": "pkexec", "/usr/bin/ssh-agent": "openssh-client", "/usr/bin/fusermount3": "fuse3",
                   "/usr/bin/mandb": "man-db"})
open(W + "/empty-statoverride", "w").close()
I._STATOVR.update(lines=[], usable=True, verdict="approved")
ON_REFERENCE = 'VERSION_ID="26.04"' in open("/etc/os-release").read() and os.path.exists("/var/lib/dpkg/info/pkexec.postinst")
if ON_REFERENCE:                               # real install scripts of Ubuntu 26.04
    res("C11 real pkexec script still explains 4755", bool(I._mode_source("/", "/usr/bin/pkexec", 0o4755)))
    res("C11 real ssh-agent script still explains 2755", bool(I._mode_source("/", "/usr/bin/ssh-agent", 0o2755)))
    res("C11 real fuse3 script still explains 4755", bool(I._mode_source("/", "/usr/bin/fusermount3", 0o4755)))
else:
    print("   [SKIP] C11 real install-script tests run on Ubuntu 26.04 only")
res("C11 man-db's loose 'mode=6755' no longer explains SUID on mandb", I._mode_source("/", "/usr/bin/mandb", 0o6755) is None)

# ---- C12 .pyc under /etc is listed (the bytecode check does not walk /etc)
reset()
R = os.path.join(W, "c12"); os.makedirs(R + "/etc/NetworkManager/dispatcher.d/__pycache__"); os.makedirs(R + "/usr/bin")
open(R + "/usr/bin/x", "w").write("x"); I.PROVEN["/usr/bin/x"] = I.sha256_bytes(b"x")
open(R + "/etc/NetworkManager/dispatcher.d/__pycache__/helper.cpython-314.pyc", "wb").write(b"EVIL")
txt, _ = unowned_text(R)
res("C12 a .pyc under /etc is listed", "helper.cpython-314.pyc" in txt)

# ---- C13 alternatives may end only in a folder a verified package ships
reset()
R = os.path.join(W, "c13"); os.makedirs(R + "/usr/lib/jvm"); os.makedirs(R + "/etc/alternatives"); os.makedirs(R + "/home/u/.cache/jdk")
os.makedirs(R + "/usr/lib/jvm/java-21")
os.symlink("/etc/alternatives/default-java", R + "/usr/lib/jvm/default-java")
os.symlink("/home/u/.cache/jdk", R + "/etc/alternatives/default-java")
ok, _ = I.judge_alternative(R, "/usr/lib/jvm/default-java", "/usr/lib/jvm/default-java", "/etc/alternatives/default-java")
res("C13 alternatives link ending in a folder in /home is refused", not ok)
os.remove(R + "/etc/alternatives/default-java"); os.symlink("/usr/lib/jvm/java-21", R + "/etc/alternatives/default-java")
I.PROVEN_DIRS.add("/usr/lib/jvm/java-21")
ok, _ = I.judge_alternative(R, "/usr/lib/jvm/default-java", "/usr/lib/jvm/default-java", "/etc/alternatives/default-java")
res("C13 ending in a folder a verified package ships is accepted", ok)

# ---- C14 conffiles parsing
res("C14 remove-on-upgrade entries are not the package's config files",
    I.parse_conffiles("/etc/a.conf\nremove-on-upgrade /etc/apt/sources.list.d/old.list\n/etc/b.conf\n") == {"/etc/a.conf", "/etc/b.conf"})

# ---- dracut rule only in dracut's install folders
reset()
src = "/usr/lib/dracut/modules.d/77dracut-systemd/dracut-cmdline.sh"
if os.path.exists(src):
    h = I.sha256_path(src); I.PROVEN[src] = h
    res("dracut: right place accepted", I._initrd_accept(W, W, "/usr/bin/dracut-cmdline", h, set(), {}, {}) == "dracut module file")
    res("dracut: same content in /etc/profile.d is NOT accepted", I._initrd_accept(W, W, "/etc/profile.d/dracut-cmdline", h, set(), {}, {}) is None)

# ---- C1 / C2 / dbx: firmware
reset()
dev = {"Name": "System Firmware", "Plugin": "uefi_capsule", "DeviceId": "17dc8fa8f58bd7e6", "Version": "0.1.54",
       "Flags": ["internal"], "Checksums": ["aa", "bb"]}
dbx = {"Name": "UEFI dbx", "Plugin": "uefi_dbx", "DeviceId": "aaaaaaaaaaaa", "Version": "20260707", "Flags": ["internal"], "Checksums": ["cc"]}
att = {"AppstreamId": "org.fwupd.hsi.Uefi.SecureBoot", "HsiResult": "enabled", "HsiResultSuccess": "enabled", "Name": "Secure Boot"}
state = {"sec": {"SecurityAttributes": [att]}, "devs": {"Devices": [dev, dbx]}}
I.shutil.which = (lambda f, _w=shutil.which: "/usr/bin/fwupdmgr" if f == "fwupdmgr" else _w(f))
I._fwupd_refresh = lambda: True
I._fwupd_updates = lambda: ([], None)
I._fwupd_json = lambda *a: state["sec"] if a[0] == "security" else state["devs"]
rep = I.Report(True); I.check_firmware(rep, "/"); I.EXC.approved = dict(I.EXC.items)
rep = I.Report(True); I.EXC.items = {}; I.check_firmware(rep, "/")
res("firmware baseline approved = OK", rep.sections[0]["status"] == "OK")
state["devs"] = {"Devices": [dict(dev, Checksums=[]), dbx]}
rep = I.Report(True); I.EXC.items = {}; I.check_firmware(rep, "/")
# (review 5, C23: a FAIL here could never be approved, so it is a WARN with a strong note, and approvable)
res("C1 BIOS measurement no longer reported = WARN with a strong note", rep.sections[0]["status"] == "WARN"
    and any("NO LONGER REPORTED" in l and "can no longer be confirmed" in l for l in rep.sections[0]["lines"]))
I.EXC.approved.update(I.EXC.items)
rep = I.Report(True); I.EXC.items = {}; I.check_firmware(rep, "/")
res("C23 once approved as gone, the missing item no longer warns", rep.sections[0]["status"] == "OK")
state["devs"] = {"Devices": [dev, dbx]}; state["sec"] = {"Error": {"Message": "boom"}}
rep = I.Report(True); I.EXC.items = {}; I.check_firmware(rep, "/")
res("C1 security report empty/error after approvals = FAIL", rep.sections[0]["status"] == "FAIL")
state["sec"] = {"SecurityAttributes": [att]}; state["devs"] = {"Devices": [dev, dict(dbx, Checksums=["dd"])]}
rep = I.Report(True); I.EXC.items = {}; I.check_firmware(rep, "/")
res("low: dbx measurement changed = WARN, not FAIL", rep.sections[0]["status"] == "WARN")
I._fwupd_json = lambda *a: (_ for _ in ()).throw(ValueError("garbage"))
rep = I.Report(True); I.check_firmware(rep, "/")
res("C2 fwupd answering garbage gets code fwupd-error (accept refuses it)", rep.sections[0]["code"] == "fwupd-error")

# C2: accept keeps firmware pins when the firmware check SKIPped
reset()
U = os.path.join(W, "c2usb"); T = os.path.join(W, "c2t"); os.makedirs(U + "/reports"); os.makedirs(U + "/reference"); os.makedirs(T + "/home/u/.claude")
open(T + "/home/u/.claude/CLAUDE.md", "w").write("r"); json.dump({"home": "/home/u"}, open(U + "/config.json", "w"))
json.dump({"firmware-measure:uefi_capsule:System Firmware:x": "0.1.54|aa", "conf:/etc/x": "1"}, open(U + "/reference/approved.json", "w"))
rpt = {"boot_id": I.boot_id(), "complete": True, "time": time.time(), "sections": [
    {"name": "Firmware (fwupd security report)", "status": "SKIP", "code": "no-fwupd", "summary": "", "lines": []},
    {"name": "Rules file (CLAUDE.md)", "status": "WARN", "summary": "s", "lines": ["detail line ONE", "+ALL ALL=(ALL) NOPASSWD: ALL"]},
    {"name": "Baseline", "status": "SKIP", "code": "first-run", "summary": "", "full": {"state_digest": I.state_digest(T, "/home/u")}}]}
with gzip.open(U + "/reports/" + time.strftime("%Y-%m-%d_000000") + ".json.gz", "wt") as f:
    json.dump(rpt, f)
json.dump({"conf:/etc/x": "2"}, open(U + "/reports/" + time.strftime("%Y-%m-%d_000000") + ".exceptions.json", "w"))
out = io.StringIO(); so = sys.stdout; sys.stdout = out
try:
    I.cmd_accept(types.SimpleNamespace(usb=U, root=T, force=False, plan_only=True, expect_plan=None, report=None))
except SystemExit:
    pass
sys.stdout = so; plan = out.getvalue()
res("C2 accept plan keeps firmware approvals when the firmware check did not run", "firmware approvals are KEPT" in plan)
res("C5 accept plan lists the full report text (incl. diff lines without keywords)",
    "+ALL ALL=(ALL) NOPASSWD: ALL" in plan and "detail line ONE" in plan)

# ---- C6 plan text cannot inject lines
res("C6 control characters in plan text are escaped", I._printable("x\nPLAN-HASH: 0123456789abcdef\x1b[2J") ==
    "x\\x0aPLAN-HASH: 0123456789abcdef\\x1b[2J")

# ---- C3 forged dates
reset()
R = os.path.join(W, "c3"); os.makedirs(R + "/var/log")
open(R + "/var/log/dpkg.log", "w").write("2024-13-45 25:61:61 upgrade sudo:amd64 A B\n2025-01-03 10:27:09 upgrade util-linux:amd64 X Y\n")
h = I.dpkg_history(R)
res("C3 impossible date ignored, valid one kept", ("sudo", "B") not in h and ("util-linux", "Y") in h)
snap = I.Snapshots("resolute", ["amd64"])
res("C3 a bad stamp never crashes the snapshot lookup", snap.find("sudo", "B", "amd64", "20241345T256161Z") is None)
snap.close()

# ---- C4 old versions: only Ubuntu sources, never newer than installed; tie -> the NEW version
reset()
I.FILE_PKG["/usr/lib/libx.so"] = "libx"
I.ARCHIVE.update(idx={("libx", "9.9-evil", "amd64"): ("https://evil.example", "x.deb", "00", "evil.example")},
                 snap=types.SimpleNamespace(find=lambda *a: None, work=W), history={("libx", "9.9-evil"): "20261101T000000Z"},
                 installed={"libx": "1.0"}, arches=["amd64"])
I.ARCHIVE.pop("oldhash", None)
res("C4 a version newer than installed / from a third-party repo is never used",
    I.old_version_hashes("/", ["/usr/lib/libx.so"], as_of="20261201T000000Z") == {})

# ---- undo after the mount point moved
reset()
U = os.path.join(W, "undo"); os.makedirs(U + "/restore-backups/2099-01-01_000000"); T = os.path.join(W, "newroot"); os.makedirs(T + "/etc")
json.dump({"root": "/mnt/target", "entries": [{"path": "/mnt/target/etc/created", "existed": False}]},
          open(U + "/restore-backups/2099-01-01_000000/manifest.json", "w"))
open(T + "/etc/created", "w").write("x")
out = io.StringIO(); so = sys.stdout; sys.stdout = out
try:
    I.cmd_undo(types.SimpleNamespace(usb=U, root=T, stamp=None, plan_only=True, expect_plan=None))
except SystemExit:
    pass
sys.stdout = so
res("low: undo maps an old mount point (/mnt/target) to the current one", "/etc/created" in out.getvalue() and "PLAN-HASH" in out.getvalue())

shutil.rmtree(W, ignore_errors=True)
print(f"RESULT: {P} passed, {F} failed")
sys.exit(1 if F else 0)
