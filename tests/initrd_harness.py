import os, sys, importlib.util, subprocess, time
spec = importlib.util.spec_from_file_location("I", sys.argv[1]); I = importlib.util.module_from_spec(spec); spec.loader.exec_module(I)
D = sys.argv[2]; orig = I.tpath
ores = I.resolve; I.resolve = lambda root, p, chain=None: os.path.join(D, "root/boot") if p == "/boot" else ores(root, p, chain)
# STAND-IN for the official check (tests the mechanics only): hash files dpkg lists under /usr, /lib, /etc
for f in set(subprocess.run("cat /var/lib/dpkg/info/*.list", shell=True, capture_output=True, text=True).stdout.split()):
    if f.startswith(("/usr/", "/lib", "/etc/")) and I.is_regular(f):
        try: I.PROVEN[os.path.realpath(f)] = I.sha256_path(f)
        except OSError: pass
t = time.time(); rep = I.Report(True); I.check_initrd(rep, "/", "/nonexistent-usb")
s = rep.sections[0]; print(f"{s['summary']}\n({time.time()-t:.0f}s)")
left = [l for l in s["lines"] if not l.startswith("      ")]
print(len(left), "items for review:"); [print("  ", l[:120]) for l in left]
