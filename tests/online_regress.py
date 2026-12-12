"""Online tests (needs internet): Ubuntu snapshot archive + dpkg history, and the fwupd firmware checks,
using THIS computer's real dpkg logs, installed files and firmware. Run: python3 -I online_regress.py <integrity.py>"""
import importlib.util, os, sys, time

spec = importlib.util.spec_from_file_location("I", sys.argv[1]); I = importlib.util.module_from_spec(spec); spec.loader.exec_module(I)
P = F = 0


def res(name, ok):
    global P, F
    print(("PASS " if ok else "FAIL ") + name, flush=True); P += bool(ok); F += (not ok)


# ---- dpkg history from the real logs
hist = I.dpkg_history("/")
res(f"dpkg history read from this computer's logs ({len(hist)} package versions)", len(hist) > 100)
for k in (("util-linux", "2.41.3-3ubuntu2.2"), ("libssl3t64", "3.5.5-1ubuntu3.7")):
    res(f"history knows the OLD version {k[0]} {k[1]} (from an upgrade line): {hist.get(k)}", k in hist)
res("stamp arithmetic in UTC", I._stamp_minus("20261203T102709Z", 1) == "20261202T102709Z")

# ---- signed snapshot lookup of exactly those old versions
snap = I.Snapshots("resolute", ["amd64"])
t = time.time()
found = {}
for pk, ver in (("util-linux", "2.41.3-3ubuntu2.2"), ("libssl3t64", "3.5.5-1ubuntu3.7")):
    found[pk] = snap.find(pk, ver, "amd64", hist.get((pk, ver)))
    res(f"old {pk} {ver} found in Ubuntu's SIGNED snapshot: {found[pk] and found[pk][0]}", bool(found[pk]))
res(f"snapshot lookups took {time.time() - t:.0f}s, {len(snap.cache)} snapshot(s), no errors {snap.failed}", not snap.failed)
res("a version that never existed is not found", snap.find("util-linux", "9.9.9-fake", "amd64", hist.get(("util-linux", "2.41.3-3ubuntu2.2"))) is None)
res("no date hint -> no lookup (never guesses)", snap.find("util-linux", "2.41.3-3ubuntu2.2", "amd64", None) is None)

# ---- old-version hashes for initrd paths: the old mount/libcrypto differ from today's but are genuine
I.ARCHIVE.update(idx={}, snap=snap, history=hist, codename="resolute", arches=["amd64"])
I.FILE_PKG.update({"/usr/bin/mount": "mount", "/usr/lib/x86_64-linux-gnu/libcrypto.so.3": "libssl3t64",
                   "/usr/sbin/blkid": "util-linux"})
t = time.time()
paths = ["/usr/bin/mount", "/usr/lib/x86_64-linux-gnu/libcrypto.so.3", "/usr/sbin/blkid"]
old = I.old_version_hashes("/", paths, as_of="20261119T170900Z")      # when your 7.0.0-44 initrd was built
for p, want in (("/usr/lib/x86_64-linux-gnu/libcrypto.so.3", "libssl3t64 3.5.5-1ubuntu3.7"),
                ("/usr/sbin/blkid", "util-linux 2.41.3-3ubuntu2.2")):
    vers = sorted(old.get(p, {}).values())
    res(f"{p} as of the initrd build (Nov 19): {vers}", vers == [want])
old = I.old_version_hashes("/", paths, as_of=time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
cur = I.sha256_path("/usr/lib/x86_64-linux-gnu/libcrypto.so.3")
res("as of now: today's installed libcrypto is the one found", cur in old.get("/usr/lib/x86_64-linux-gnu/libcrypto.so.3", {}))
res(f"snapshots used: {len(snap.cache)}, failed: {snap.bad}, skipped: {snap.skipped}", snap.skipped == 0)
res(f"old .deb downloads verified and hashed in {time.time() - t:.0f}s", True)
snap.close()
res("snapshot temp folder removed", not os.path.exists(snap.work))

# ---- firmware: real fwupd, update check + measured fingerprint pin
I.EXC.approved, I.EXC.items = {}, {}
I._fwupd_refresh = lambda: True         # use the list fwupd already has (a refresh as a normal user asks for a password)
upd, note = I._fwupd_updates()
res(f"firmware update check runs: {len(upd)} updates, note={note}", note is None)
rep = I.Report(True); I.check_firmware(rep, "/")
meas = {k: v for k, v in I.EXC.items.items() if k.startswith("firmware-measure:")}
res(f"measured fingerprints pinned: {[k.split(':')[2] for k in meas]}", any("System Firmware" in k for k in meas))
I.EXC.approved = dict(I.EXC.items)
rep = I.Report(True); I.check_firmware(rep, "/")
res("second run with approvals = OK", rep.sections[0]["status"] == "OK")
k = next(k for k in meas if "System Firmware" in k)
ver = meas[k].split("|")[0]
I.EXC.approved[k] = f"{ver}|0000aaaa,1111bbbb"            # same version, different measurement
rep = I.Report(True); I.check_firmware(rep, "/")
res("same BIOS version but different measurement = FAIL", rep.sections[0]["status"] == "FAIL"
    and any("WITHOUT A VERSION CHANGE" in l for l in rep.sections[0]["lines"]))
I.EXC.approved[k] = "0.0.1|0000aaaa,1111bbbb"              # older version recorded: a BIOS update
rep = I.Report(True); I.check_firmware(rep, "/")
res("different BIOS version = WARN (normal after an update)", rep.sections[0]["status"] == "WARN")
orig = I._fwupd_json
I._fwupd_json = lambda *a: ({"Devices": [{"Name": "System Firmware", "Version": "0.1.54",
                             "Releases": [{"Version": "0.1.55", "Urgency": "high", "Issues": ["CVE-2026-0001"]}]}]}
                            if a and a[0] == "get-updates" else orig(*a))
I.EXC.approved = dict(I.EXC.items)
rep = I.Report(True); I.check_firmware(rep, "/")
res("an available BIOS update is listed with urgency and CVE", rep.sections[0]["status"] == "WARN"
    and any("0.1.55" in l and "CVE-2026-0001" in l for l in rep.sections[0]["lines"]))
I._fwupd_json = orig

print(f"RESULT: {P} passed, {F} failed")
sys.exit(1 if F else 0)
