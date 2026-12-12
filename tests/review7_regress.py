"""Regression tests for a live failure: a package update (sssd, kernel/initrd) after approval
made the check FAIL and the repair put back OLD boot files. Run: python3 -I review7_regress.py <integrity.py>"""
import importlib.util, json, os, shutil, sys, tempfile
spec = importlib.util.spec_from_file_location("I", sys.argv[1]); I = importlib.util.module_from_spec(spec); spec.loader.exec_module(I)
W = tempfile.mkdtemp(prefix="r7-"); P = F = 0


def res(n, ok):
    global P, F
    print(("PASS " if ok else "FAIL ") + n, flush=True); P += bool(ok); F += (not ok)


def reset():
    I.PROVEN.clear(); I.PKG_MODE.clear(); I.PKG_OWNER.clear(); I.PKG_VERSIONS.clear(); I.OWNER_IDS.clear()
    I.EXC.approved, I.EXC.items = {}, {}; I._STATOVR.clear()


# 1. a privileged program updated by its (proven) package, same mode as approved -> not FAIL
reset(); R = os.path.join(W, "suid"); os.makedirs(R + "/usr/libexec/sssd"); os.makedirs(R + "/var/lib/dpkg")
f = R + "/usr/libexec/sssd/krb5_child"; open(f, "w").write("new version 5.7"); os.chmod(f, 0o4750)
h = I.sha256_path(f); I.PROVEN["/usr/libexec/sssd/krb5_child"] = h; I.PKG_MODE["/usr/libexec/sssd/krb5_child"] = 0o750
I.EXC.approved = {"priv:/usr/libexec/sssd/krb5_child": "oldhash-of-5.6|0o4750|", "statoverride": I.sha256_bytes(b"")}
rep = I.Report(True); I.check_suid(rep, R); s = rep.sections[-1]
res("1 updated by its package, same privilege as approved: OK, listed as updated", s["status"] == "OK"
    and any("updated by their package" in l for l in s["lines"]))
res("1 the pin moves to the new version (accept records it)", I.EXC.items["priv:/usr/libexec/sssd/krb5_child"].startswith(h))
os.chmod(f, 0o6750)
rep = I.Report(True); I.EXC.items = {}; I.check_suid(rep, R)
res("1 same update but MORE privilege (SGID added): still FAIL", rep.sections[-1]["status"] == "FAIL")
open(f, "w").write("tampered"); os.chmod(f, 0o4750)          # (writing clears SUID: set it after)
rep = I.Report(True); I.EXC.items = {}; I.check_suid(rep, R)
res("1 content NOT proven (tampered) with the approved mode: still FAIL", rep.sections[-1]["status"] == "FAIL")

# 2. boot copies are never put back after package changes
U = os.path.join(W, "usb"); os.makedirs(U + "/reference/boot/files/boot/grub")
T = os.path.join(W, "root"); os.makedirs(T + "/boot/grub")
open(U + "/reference/boot/files/boot/grub/grub.cfg", "w").write("old: default 7.0.0-44\n")
open(T + "/boot/grub/grub.cfg", "w").write("new: default 7.0.0-48\n")
json.dump({"/boot/grub/grub.cfg": {"sha256": I.sha256_path(U + "/reference/boot/files/boot/grub/grub.cfg"), "mode": 0o600, "uid": 0, "gid": 0}},
          open(U + "/reference/boot/manifest.json", "w"))
then = {"linux-image-7.0.0-48-generic:amd64": "7.0.0-48.48", "sssd:amd64": "2.12.0-1ubuntu5.6"}
now = dict(then, **{"sssd:amd64": "2.12.0-1ubuntu5.7"})
r = I.Restorer(U, T)
res("2 no package list recorded with the boot copies: nothing put back, a note says why",
    I.plan_boot(r, T, U, ["/boot/grub/grub.cfg"], now) == [] and not r.ops and any("cannot be told" in n for n in r.notes))
json.dump(then, open(U + "/reference/boot/packages.json", "w"))
r = I.Restorer(U, T)
res("2 sssd updated since the boot copies (yesterday's case): grub.cfg NOT put back, note names the update",
    I.plan_boot(r, T, U, ["/boot/grub/grub.cfg"], now) == [] and not r.ops and any("sssd 2.12.0-1ubuntu5.6 -> 2.12.0-1ubuntu5.7" in n for n in r.notes))
r = I.Restorer(U, T)
res("2 NO package changed but grub.cfg changed: put back, and the plan says why",
    I.plan_boot(r, T, U, ["/boot/grub/grub.cfg"], then) == ["/boot/grub/grub.cfg"] and "NO package changed" in r.ops[0][1])

# 3. the check marks expected boot changes; the guided start only alarms without package changes
I.PKG_VERSIONS.clear(); I.PKG_VERSIONS.update(now); full = {}
note = I._boot_update_note(U, ["/boot/grub/grub.cfg"], full)
res("3 after updates: section says changes are EXPECTED and records how many packages changed",
    full.get("after_updates") == 1 and "are normal" in note[0])
I.PKG_VERSIONS.clear(); I.PKG_VERSIONS.update(then); full = {}
note = I._boot_update_note(U, ["/boot/grub/grub.cfg"], full)
res("3 without updates: section says suspicious", full.get("after_updates") == 0 and "suspicious" in note[0])


# Q4/Q11: UNPROVEN boot content keeps the alarm and stays repairable even after updates
I.PKG_VERSIONS.clear(); I.PKG_VERSIONS.update(now); full = {"unproven": ["/boot/initrd.img-7: /scripts/evil-hook"]}
note = I._boot_update_note(U, ["/boot/initrd.img-7"], full)
res("Q4 unproven initrd content after updates: listed as UNPROVEN, not called normal", "UNPROVEN" in note[0] and "NOT the unproven" in note[-1])
os.makedirs(U + "/reference/boot/files/boot", exist_ok=True)
open(U + "/reference/boot/files/boot/initrd.img-7", "w").write("approved initrd")
open(T + "/boot/initrd.img-7", "w").write("evil initrd")
m = json.load(open(U + "/reference/boot/manifest.json"))
m["/boot/initrd.img-7"] = {"sha256": I.sha256_path(U + "/reference/boot/files/boot/initrd.img-7"), "mode": 0o600, "uid": 0, "gid": 0}
json.dump(m, open(U + "/reference/boot/manifest.json", "w"))
r = I.Restorer(U, T)
todo = I.plan_boot(r, T, U, ["/boot/grub/grub.cfg", "/boot/initrd.img-7"], now, ["/boot/initrd.img-7: /scripts/evil-hook"])
res("Q4 after updates: initrd with unproven content IS put back, grub.cfg is NOT", todo == ["/boot/initrd.img-7"]
    and "UNPROVEN" in r.ops[0][1])
I.EXC.approved = {"initrd:initrd.img-7.0.0-44-generic:/etc/passwd": "h1"}
res("Q4 a new kernel's initrd with the same host file content counts as known", "h1" in I._approved_initrd_hashes().get("/etc/passwd", ()))

# Q5: owner set by the install script must match; a chgrp to the user's group is not explained
reset(); R = os.path.join(W, "own"); os.makedirs(R + "/etc"); os.makedirs(R + "/var/lib/dpkg/info")
open(R + "/etc/passwd", "w").write("root:x:0:0::/root:/bin/sh\nsssd:x:109:115::/:/usr/sbin/nologin\nu:x:1000:1000::/home/u:/bin/bash\n")
open(R + "/etc/group", "w").write("root:x:0:\nsssd:x:115:\nu:x:1000:\n")
script = 'chown root:sssd "${_libexecdir}/${servicename}/krb5_child"\nchmod 0750 "${_libexecdir}/${servicename}/krb5_child"\n'
names = {"/usr/libexec/sssd/krb5_child", "krb5_child"}
res("Q5 root:sssd as the script sets it: explained", I._script_owner_ok(R, "/usr/libexec/sssd/krb5_child", names, "chmod 0750 x", script, 0, 115))
res("Q5 root:u (chgrp to the user's group): NOT explained", not I._script_owner_ok(R, "/usr/libexec/sssd/krb5_child", names, "chmod 0750 x", script, 0, 1000))

# Q6: capabilities decoded and explained only by a matching setcap line
x = bytes.fromhex("0000000204000000000000000000000000000000")      # sssd_pam, from the live report: cap_dac_read_search=p
res("Q6 decode: dac_read_search, permitted only", I.decode_caps(x) == "cap_dac_read_search=p")
res("Q6 setcap text parses to the same sets", I._parse_setcap("cap_dac_read_search=p") == I._cap_sets(x))
res("Q6 a different capability set does not match", I._parse_setcap("cap_setuid+ep") != I._cap_sets(x))

# Q7: a link through a temporary or user-writable place is never 'proven'
res("Q7 hops under /tmp, /var, /home are refused places", all(a.startswith(I.LINK_HOP_NEVER) for a in ("/tmp/x/", "/var/tmp/y/", "/home/u/")))

# Q8: group password / gshadow administrators of an admin group = FAIL
reset(); R = os.path.join(W, "grp")
os.makedirs(R + "/etc"); open(R + "/etc/passwd", "w").write("root:x:0:0::/root:/bin/bash\nu:x:1000:1000::/home/u:/bin/bash\n")
open(R + "/etc/group", "w").write("root:x:0:\nsudo:$6$abc:27:u\nu:x:1000:\n"); open(R + "/etc/shadow", "w").write("root:!:1::::::\nu:!:1::::::\n")
rep = I.Report(True); I.check_accounts(rep, R)
res("Q8 a password on the sudo group = FAIL", rep.sections[-1]["status"] == "FAIL" and any("GROUP PASSWORD" in l for l in rep.sections[-1]["lines"]))
open(R + "/etc/group", "w").write("root:x:0:\nsudo:x:27:u\nu:x:1000:\n"); open(R + "/etc/gshadow", "w").write("sudo:!:mallory:u\n")
rep = I.Report(True); I.EXC.items = {}; I.check_accounts(rep, R)
res("Q8 a gshadow administrator of the sudo group = FAIL", rep.sections[-1]["status"] == "FAIL")
os.makedirs(R + "/etc/userdb"); open(R + "/etc/userdb/evil.user", "w").write('{"userName": "evil", "uid": 0}')
os.remove(R + "/etc/gshadow"); rep = I.Report(True); I.EXC.items = {}; I.check_accounts(rep, R)
res("Q8 a systemd-userdb record with uid 0 = FAIL", rep.sections[-1]["status"] == "FAIL" and any("userdb" in l for l in rep.sections[-1]["lines"]))
shutil.rmtree(W, ignore_errors=True); print(f"RESULT: {P} passed, {F} failed")
