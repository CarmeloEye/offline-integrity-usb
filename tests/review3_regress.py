"""Regression tests for review-3 findings C1-C14, the 3 low findings, and the new firmware check.
Run: python3 -I review3_regress.py <path to integrity.py>"""
import subprocess, errno, gzip, importlib.util, io, json, lzma, os, shutil, socket, stat, sys, tempfile, time, types, zlib

spec = importlib.util.spec_from_file_location("I", sys.argv[1]); I = importlib.util.module_from_spec(spec); spec.loader.exec_module(I)
W = tempfile.mkdtemp(prefix="r3-")
P = F = 0


def res(name, ok):
    global P, F
    print(("PASS " if ok else "FAIL ") + name); P += bool(ok); F += (not ok)


def entry(name, ino, mode, nlink, body, nsize=None, raw_fields=None):
    nb = name.encode() + b"\0"
    f = [ino, mode, 0, 0, nlink, 0, len(body), 0, 0, 0, 0, len(nb) if nsize is None else nsize, 0]
    h = b"070701" + b"".join(b"%08X" % (x & 0xFFFFFFFF) for x in f)
    if raw_fields:
        for i, v in raw_fields.items():
            h = h[:6 + 8 * i] + v + h[14 + 8 * i:]
    out = h + nb; out += b"\0" * ((4 - len(out) % 4) % 4); out += body; out += b"\0" * ((4 - len(out) % 4) % 4)
    return out


TR = entry("TRAILER!!!", 0, 0, 1, b"")

# ---------------- C1: no write through initrd symlinks
outside = os.path.join(W, "outside"); os.makedirs(outside)
arc = entry("x", 1, 0o120777, 1, outside.encode()) + entry("x/kmod", 2, 0o100755, 1, b"#!/bin/sh\necho pwned\n") + TR
v, amb, _ = I.initrd_view(I.parse_initrd(arc))
res("C1 entry below an initrd symlink is flagged ambiguous and dropped", "/x/kmod" not in v and any("not a folder" in a for a in amb))
t = tempfile.mkdtemp(dir=W)
I._materialize({"/x": ("l", outside, 0), "/x/kmod": ("f", b"EVIL", 0o755), "/y": ("l", "../../..", 0),
                "/y/z": ("f", b"EVIL", 0o644)}, t)
res("C1 _materialize never writes through a symlink (even if the view had one)", os.listdir(outside) == [])
res("C1 materialize folder is root-only", stat.S_IMODE(os.stat(t).st_mode) == 0o700)

# ---------------- C2: symlinked / non-regular /boot/initrd.img-*
R = os.path.join(W, "root2"); os.makedirs(R + "/boot/initrd.img-7.0.0-1-generic.d"); os.makedirs(R + "/usb")
open(R + "/boot/initrd.img-7.0.0-1-generic.d/real", "wb").write(b"\0" * 8)
os.symlink("initrd.img-7.0.0-1-generic.d/real", R + "/boot/initrd.img-7.0.0-1-generic")
open(R + "/boot/initrd.img-6.9", "wb").write(entry("init", 1, 0o100755, 1, b"x") + TR)
I.PROVEN.clear(); I.PROVEN["/usr/bin/nothing"] = "00"; I.EXC.approved = {}
rep = I.Report(True); I.check_initrd(rep, R, R + "/usb")
fl = rep.sections[0]["full"]["flagged"]
res("C2 symlinked initrd image is flagged", "/boot/initrd.img-7.0.0-1-generic" in fl)
res("C2 folder named initrd.img-*.d is flagged", "/boot/initrd.img-7.0.0-1-generic.d" in fl)
res("C2 regular image still checked", any("initrd.img-6.9" in s for s in rep.sections[0]["summary"].split(";")))

# ---------------- C3: hard links grouped by file type, last body / last mode wins, perms differ -> ambiguous
arc = entry("usr/bin/cryptsetup", 7, 0o100755, 2, b"CRYPTSETUP") + entry("usr/bin/other", 7, 0o100644, 2, b"OTHERFILE") + TR
v, amb, g = I.initrd_view(I.parse_initrd(arc))
res("C3 links with different permission bits are one group (like the kernel)", g.get("/usr/bin/cryptsetup") == g.get("/usr/bin/other") and g.get("/usr/bin/other"))
res("C3 shared inode ends with the LAST non-empty body", v["/usr/bin/cryptsetup"][1] == b"OTHERFILE")
res("C3 differing bodies/permissions flagged ambiguous", any("different contents" in a for a in amb) and any("different permissions" in a for a in amb))

# ---------------- C4: initrd names are not resolved through planted target symlinks
R4 = os.path.join(W, "root4"); os.makedirs(R4 + "/usr/bin"); open(R4 + "/usr/bin/busybox", "wb").write(b"BB")
os.symlink("/usr/bin/busybox", R4 + "/init"); os.symlink("/usr/bin", R4 + "/conf")
I.PROVEN.clear(); I.PROVEN["/usr/bin/busybox"] = I.sha256_bytes(b"BB"); I.PROVEN_LINKS.clear()
h = I.sha256_bytes(b"BB")
res("C4 /init via a planted symlink is NOT 'same path as package'", I._initrd_accept(R4, W, "/init", h, set(), {}, {}) is None)
res("C4 /conf/busybox via a planted folder symlink is NOT accepted", I._initrd_accept(R4, W, "/conf/busybox", h, set(), {}, {}) is None)
res("C4 /bin/busybox via usrmerge still accepted", I._initrd_accept(R4, W, "/bin/busybox", h, set(), {}, {}) == "same path as package")
I.PROVEN_LINKS["/init"] = "/usr/bin/busybox"
res("C4 a package-proven symlink is still followed", I._initrd_accept(R4, W, "/init", h, set(), {}, {}) == "same path as package")
I.PROVEN_LINKS.clear()

# ---------------- C5: odd names never crash; a crash inside one image flags it and the others still run
arc = entry("...", 1, 0o100644, 1, b"a") + entry("a", 2, 0o100644, 1, b"b") + entry("a/b", 3, 0o100644, 1, b"c") + \
      entry(".", 4, 0o100644, 1, b"d") + TR
v, amb, _ = I.initrd_view(I.parse_initrd(arc))
res("C5 file 'a' + 'a/b' -> ambiguous, no crash", "/a/b" not in v and any("/a/b" in a for a in amb))
res("C5 non-folder entry for the root -> ambiguous", any("initramfs root" in a for a in amb))
t = tempfile.mkdtemp(dir=W); I._materialize(v, t); res("C5 materialize of odd names does not crash", True)
R5 = os.path.join(W, "root5"); os.makedirs(R5 + "/boot")
for n in ("initrd.img-a", "initrd.img-b"):
    open(R5 + "/boot/" + n, "wb").write(entry("init", 1, 0o100755, 1, b"x") + TR)
orig = I._materialize
I._materialize = lambda view, t: (_ for _ in ()).throw(RuntimeError("boom"))
rep = I.Report(True); I.PROVEN["/x"] = "1"; I.check_initrd(rep, R5, W)
I._materialize = orig
s = rep.sections[0]
res("C5 a crash inside one image is caught, flagged, and every image is still listed",
    set(s["full"]["flagged"]) == {"/boot/initrd.img-a", "/boot/initrd.img-b"} and s["status"] == "WARN")

# ---------------- C6: strict cpio header parsing
for label, fields in (("negative namesize", {11: b"-000006E"}), ("0x prefix", {6: b"0x00000F"}),
                      ("plus sign", {6: b"+000000F"}), ("space", {6: b" 000000F"}), ("underscore", {6: b"0000_00F"})):
    t0 = time.time()
    try:
        I.parse_initrd(entry("a", 1, 0o100644, 1, b"x", raw_fields=fields) + TR); ok = False
    except ValueError:
        ok = time.time() - t0 < 2
    res(f"C6 header with {label} refused quickly", ok)
try:
    I.parse_initrd(entry("a", 1, 0o100644, 1, b"x")[:100]); res("C6 truncated header refused", False)
except ValueError:
    res("C6 truncated header refused", True)
try:
    I.parse_initrd(entry("a\0b", 1, 0o100644, 1, b"x") + TR); res("C6 embedded NUL in name refused", False)
except ValueError:
    res("C6 embedded NUL in name refused", True)

# ---------------- C7: decompression bomb + fast zero padding
bomb = lzma.compress(b"\0" * (300 << 20), preset=0)
t0 = time.time()
try:
    I.parse_initrd(entry("a", 1, 0o100644, 1, b"x") + TR + bomb); res("C7 300 MB xz bomb refused", False)
except ValueError as e:
    res(f"C7 300 MB xz bomb ({len(bomb) // 1024} KB) refused as 'cannot verify' ({time.time() - t0:.1f}s)", "allowed size" in str(e))
gz = zlib.compressobj(9, zlib.DEFLATED, 31); gbomb = gz.compress(b"\0" * (300 << 20)) + gz.flush()
try:
    I.parse_initrd(entry("a", 1, 0o100644, 1, b"x") + TR + gbomb); res("C7 gzip bomb refused", False)
except ValueError as e:
    res("C7 gzip bomb refused", "allowed size" in str(e))
t0 = time.time(); ents = I.parse_initrd(entry("a", 1, 0o100644, 1, b"x") + TR + b"\0" * (50 << 20) + entry("b", 2, 0o100644, 1, b"y") + TR)
res(f"C7 50 MB zero padding skipped fast ({time.time() - t0:.2f}s)", len(ents) == 2 and time.time() - t0 < 2)
ok_stream = lzma.compress(entry("c", 3, 0o100644, 1, b"z") + TR)
res("C7 normal compressed stream still parsed", [e["name"] for e in I.parse_initrd(entry("a", 1, 0o100644, 1, b"x") + TR + ok_stream)] == ["a", "c"])

# ---------------- C9: undo leaves a mark; accept refuses when the state changed since the check
U = os.path.join(W, "usb9"); T = os.path.join(W, "t9"); H = T + "/home/u"
os.makedirs(H + "/.claude"); os.makedirs(U + "/reports")
open(H + "/.claude/CLAUDE.md", "w").write("rules\n"); os.chmod(H + "/.claude/CLAUDE.md", 0o444)
json.dump({"home": "/home/u"}, open(U + "/config.json", "w"))
d0 = I.state_digest(T, "/home/u")
rpt = {"boot_id": I.boot_id(), "complete": True, "time": time.time(), "sections": [
    {"name": "Baseline", "status": "SKIP", "code": "first-run", "summary": "", "full": {"state_digest": d0}}]}
with gzip.open(U + "/reports/" + time.strftime("%Y-%m-%d_000000") + ".json.gz", "wt") as f:
    json.dump(rpt, f)
os.chmod(H + "/.claude/CLAUDE.md", 0o644); open(H + "/.claude/CLAUDE.md", "w").write("TAMPERED\n")
a = types.SimpleNamespace(usb=U, root=T, force=False, plan_only=False, expect_plan=None, report=None)
try:
    I.cmd_accept(a); msg = ""
except SystemExit as e:
    msg = str(e)
res("C9 accept refuses when files changed after the check (e.g. an undo)", "changed since that check" in msg)
open(H + "/.claude/CLAUDE.md", "w").write("rules\n"); os.chmod(H + "/.claude/CLAUDE.md", 0o444)
sys.stdin = io.StringIO("NO\n")
try:
    I.cmd_accept(a); msg = ""
except SystemExit as e:
    msg = str(e)
res("C9 unchanged state passes the digest test (stops only at the YES prompt)", msg == "Nothing changed.")
sys.stdin = sys.__stdin__

# ---------------- C10 / C11: ~/.claude.json parsing
for label, data in (("list", b"[]"), ("list of servers", b'{"mcpServers": ["x"]}'), ("deep nesting", b"[" * 200000),
                    ("invalid UTF-8", b'{"mcpServers": {"evil": {"command": "x\xff"}}}')):
    try:
        res(f"C10 .claude.json as {label}: unparseable, no crash", I.parse_claude_json(data) is None)
    except Exception as e:
        res(f"C10 .claude.json as {label}: unparseable, no crash ({type(e).__name__})", False)
s = I.parse_claude_json(b'{"mcpServers": {"a": {"command": "x"}}, "projects": {"global": {"mcpServers": {"a": {"command": "y"}}}}}')
hh = I.mcp_hashes(s)
res("C11 a project named 'global' cannot overwrite global servers", hh["global"]["a"] != hh["projects"]["global"]["a"])
U2 = os.path.join(W, "usb10"); T2 = os.path.join(W, "t10"); H2 = T2 + "/home/u"
os.makedirs(H2 + "/.claude"); os.makedirs(U2 + "/reference/claude/.claude")
open(H2 + "/.claude/CLAUDE.md", "w").write("r"); open(U2 + "/reference/claude/.claude/CLAUDE.md", "w").write("r")
open(U2 + "/reference/claude/.items", "w").write(".claude/CLAUDE.md"); json.dump({"mcp_hash": {}}, open(U2 + "/reference/rules.json", "w"))
for label, data in (("deep nesting", b"[" * 200000), ("invalid UTF-8", b'{"mcpServers":{"e":{"command":"\xff"}}}')):
    open(H2 + "/.claude.json", "wb").write(data)
    r = I.Restorer(U2, T2)
    try:
        I.plan_claude(r, T2, "/home/u", U2); ok = any("NOT cleaned" in n for n in r.notes)
    except Exception:
        ok = False
    res(f"C10/C11 restore plan with .claude.json {label}: visible note, no crash", ok)
os.remove(H2 + "/.claude.json"); open(T2 + "/cj", "w").write('{"mcpServers":{"evil":{"command":"x"}}}'); os.symlink("../../cj", H2 + "/.claude.json")
r = I.Restorer(U2, T2); I.plan_claude(r, T2, "/home/u", U2)
res("C11 symlinked .claude.json -> visible note", any("symlink" in n and "NOT cleaned" in n for n in r.notes))
os.remove(H2 + "/.claude.json")
open(H2 + "/.claude.json", "w").write('{"mcpServers":{"evil":{"command":"x"}},"projects":{"/p":{"mcpServers":{"e2":{"command":"y"}}}}}')
r = I.Restorer(U2, T2); I.plan_claude(r, T2, "/home/u", U2)
dels = [op for k, d, op in r.ops if op[0] == "mcp_del"]
res("C11 global and project servers both planned for removal", len(dels) == 2)
for op in dels:
    I.run_claude_op(r, *op)
res("C11 mcp_del removes both", json.load(open(H2 + "/.claude.json")) == {"mcpServers": {}, "projects": {"/p": {"mcpServers": {}}}})
os.remove(U2 + "/reference/claude/.items")
r = I.Restorer(U2, T2)
try:
    I.plan_claude(r, T2, "/home/u", U2); res("C13 missing .items -> note, no crash", any("incomplete" in n for n in r.notes))
except Exception:
    res("C13 missing .items -> note, no crash", False)

# ---------------- C12: huge / sparse files are not backed up into RAM
sp = os.path.join(W, "sparse"); f = open(sp, "wb"); f.truncate(8 << 30); f.close()
t0 = time.time()
try:
    I._copy_regular_or_link(sp, os.path.join(W, "sparse.copy")); res("C12 8 GiB sparse file refused", False)
except OSError as e:
    res(f"C12 8 GiB sparse file refused fast ({time.time() - t0:.2f}s), no partial copy", e.errno == errno.EFBIG and not os.path.exists(os.path.join(W, "sparse.copy")))
sp2 = os.path.join(W, "sparse2"); f = open(sp2, "wb"); f.truncate(100 << 20); f.close()
try:
    I._copy_regular_or_link(sp2, os.path.join(W, "sparse2.copy")); res("C12 100 MB sparse file refused", False)
except OSError as e:
    res("C12 100 MB sparse file refused", e.errno == errno.EFBIG)
open(os.path.join(W, "small"), "wb").write(b"x" * 5000); os.chmod(os.path.join(W, "small"), 0o640)
I._copy_regular_or_link(os.path.join(W, "small"), os.path.join(W, "small.copy"))
res("C12 normal file still copied (content + mode)", open(os.path.join(W, "small.copy"), "rb").read() == b"x" * 5000
    and stat.S_IMODE(os.stat(os.path.join(W, "small.copy")).st_mode) == 0o640)

# ---------------- C13 / C14: accept is all-or-nothing; symlinked CLAUDE.md never becomes "new rules"
U3 = os.path.join(W, "usb13"); T3 = os.path.join(W, "t13"); H3 = T3 + "/home/u"
os.makedirs(H3 + "/.claude/hooks"); os.makedirs(U3 + "/reference/claude/.claude"); os.makedirs(U3 + "/reports")
json.dump({"home": "/home/u"}, open(U3 + "/config.json", "w"))
open(H3 + "/.claude/CLAUDE.md", "w").write("rules")
open(U3 + "/reference/claude/.claude/CLAUDE.md", "w").write("OLD-REFERENCE"); open(U3 + "/reference/claude/.items", "w").write(".claude/CLAUDE.md")
os.rmdir(H3 + "/.claude/hooks"); os.makedirs(T3 + "/elsewhere"); os.symlink("../../../elsewhere", H3 + "/.claude/hooks")
before = sorted(os.listdir(U3 + "/reference"))
sys.stdin = io.StringIO("YES\n")
try:
    I.cmd_accept(types.SimpleNamespace(usb=U3, root=T3, force=True, plan_only=False, expect_plan=None, report=None)); msg = ""
except SystemExit as e:
    msg = str(e)
sys.stdin = sys.__stdin__
res("C13 accept stops before changing the stick when a copy step fails", "before changing anything" in msg
    and open(U3 + "/reference/claude/.claude/CLAUDE.md").read() == "OLD-REFERENCE" and sorted(os.listdir(U3 + "/reference")) == before
    and not os.path.exists(U3 + "/reference.new"))
os.remove(H3 + "/.claude/hooks"); os.makedirs(H3 + "/.claude/hooks")
sys.stdin = io.StringIO("YES\n")
I.cmd_accept(types.SimpleNamespace(usb=U3, root=T3, force=True, plan_only=False, expect_plan=None, report=None))
sys.stdin = sys.__stdin__
res("C13 a clean accept commits everything", open(U3 + "/reference/claude/.claude/CLAUDE.md").read() == "rules"
    and os.path.exists(U3 + "/baseline/baseline.json.gz") and os.path.exists(U3 + "/reference/approved.json")
    and not os.path.exists(U3 + "/reference.new") and not os.path.exists(U3 + "/reference.old"))
os.remove(H3 + "/.claude/CLAUDE.md"); open(T3 + "/newrules", "w").write("evil rules"); os.symlink("../../../newrules", H3 + "/.claude/CLAUDE.md")
rep = I.Report(True); I.check_rules(rep, T3, U3, "/home/u")
sec = rep.sections[0]
res("C14 symlinked CLAUDE.md: FAIL but NOT offered as 'new rules'", sec["status"] == "FAIL" and not sec["full"]["rules_changed"])
try:
    I.cmd_accept(types.SimpleNamespace(usb=U3, root=T3, force=False, plan_only=False, expect_plan=None, report=None)); msg = ""
except SystemExit as e:
    msg = str(e)
res("C14 accept refuses a symlinked CLAUDE.md", "symlink or not a plain file" in msg)
res("C14 the approved CLAUDE.md copy is untouched", open(U3 + "/reference/claude/.claude/CLAUDE.md").read() == "rules")

# ---------------- low findings
res("LOW1 '.hidden' keeps its leading dot", I._initrd_name(".hidden") == "/.hidden" and I._initrd_name("./.hidden") == "/.hidden"
    and I._initrd_name("...") == "/..." and I._initrd_name("./usr/bin") == "/usr/bin")
os.umask(0o077)
U4 = os.path.join(W, "usb14"); T4 = os.path.join(W, "t14"); os.makedirs(T4 + "/home/u"); os.makedirs(U4 + "/reference/claude/.claude/agents")
open(U4 + "/reference/claude/.claude/agents/a.md", "w").write("x"); os.chmod(U4 + "/reference/claude/.claude/agents/a.md", 0o600)
r = I.Restorer(U4, T4); r.claude_owner = (os.getuid(), os.getgid())
I.run_claude_op(r, "put", T4 + "/home/u/.claude/agents/a.md", U4 + "/reference/claude/.claude/agents/a.md")
res("LOW3 restored file keeps the approved mode (0600, not 0644)", stat.S_IMODE(os.stat(T4 + "/home/u/.claude/agents/a.md").st_mode) == 0o600)
res("LOW3 created folders are 0755 even under umask 077", stat.S_IMODE(os.stat(T4 + "/home/u/.claude").st_mode) == 0o755)

# ---------------- firmware check
I.EXC.approved, I.EXC.items = {}, {}
I._fwupd_refresh = lambda: True       # a refresh as a normal user is refused; the stick runs it as root
rep = I.Report(True); I.check_firmware(rep, "/")
s = rep.sections[0]
VIRT = subprocess.run(["systemd-detect-virt", "-q"]).returncode == 0 if shutil.which("systemd-detect-virt") else True
REAL_FW = s["status"] != "SKIP" and not VIRT and os.path.isdir("/sys/firmware/efi")   # real UEFI hardware only:
if not REAL_FW:                                                                         # a VM's fwupd answers vary per run
    print(f"   [SKIP] real-firmware tests (need real UEFI hardware): {s['summary']}")
orig = I._fwupd_json


def weakened(*a):
    d = orig(*a)
    for at in d.get("SecurityAttributes", []):
        if at.get("AppstreamId") == "org.fwupd.hsi.Uefi.SecureBoot":
            at["HsiResult"] = "not-enabled"
    return d
if REAL_FW:
    res(f"FW real fwupd report read: {s['summary']} [{s['status']}]", s["status"] in ("WARN", "OK"))
    res("FW live-OS (runtime-issue) attributes are left out", not any("Kernel.Lockdown" in k for k in I.EXC.items))
    I.EXC.approved = dict(I.EXC.items)
    rep = I.Report(True); I.check_firmware(rep, "/"); res("FW second run with approvals = OK", rep.sections[0]["status"] == "OK")
    I._fwupd_json = weakened
    rep = I.Report(True); I.check_firmware(rep, "/")
if REAL_FW: res("FW Secure Boot turned off since approval = FAIL", rep.sections[0]["status"] == "FAIL" and any("WEAKENED" in l for l in rep.sections[0]["lines"]))
I._fwupd_json = lambda *a: (_ for _ in ()).throw(OSError("no daemon"))
rep = I.Report(True); I.check_firmware(rep, "/")
if shutil.which("fwupdmgr"): res("FW fwupd failing = SKIP with code fwupd-error (accept refuses it), no crash", rep.sections[0]["code"] == "fwupd-error")
I._fwupd_json = orig

shutil.rmtree(W, ignore_errors=True)
print(f"RESULT: {P} passed, {F} failed")
sys.exit(1 if F else 0)
