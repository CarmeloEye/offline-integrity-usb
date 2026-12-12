"""Second live run: a kernel update must not flood the report. Run: python3 -I run2_regress.py <integrity.py>"""
import gzip, importlib.util, json, os, shutil, sys, tempfile
spec = importlib.util.spec_from_file_location("I", sys.argv[1]); I = importlib.util.module_from_spec(spec); spec.loader.exec_module(I)
W = tempfile.mkdtemp(prefix="run2-"); P = F = 0
def res(n, ok):
    global P, F
    print(("PASS " if ok else "FAIL ") + n); P += bool(ok); F += (not ok)
R, U = os.path.join(W, "root"), os.path.join(W, "usb")
os.makedirs(R + "/home/u/.claude"); os.makedirs(U + "/baseline"); os.makedirs(R + "/etc")
open(R + "/home/u/.claude/CLAUDE.md", "w").write("r")
old = I.build_state(R, "/home/u")
with gzip.open(U + "/baseline/baseline.json.gz", "wt") as f:
    json.dump({"created": "2025-01-06 17:26", "files": old}, f)
for i in range(3000):                                   # "kernel update": 3000 new, proven files
    d = f"{R}/usr/src/linux-headers-7.0.0-48/dir{i % 30}"; os.makedirs(d, exist_ok=True)
    open(f"{d}/f{i}", "w").write(str(i)); I.PROVEN[f"/usr/src/linux-headers-7.0.0-48/dir{i % 30}/f{i}"] = I.sha256_bytes(str(i).encode())
open(R + "/etc/evil.conf", "w").write("x")             # one unproven change
rep = I.Report(True); I.check_baseline(rep, R, U, "/home/u")
s = rep.sections[0]; txt = "\n".join(s["lines"])
res(f"3000 proven new files are COUNTED, not listed ({len(s['lines'])} lines)", len(s["lines"]) < 40 and "3000 under /usr/src/linux-headers-7.0.0-48" in txt)
res("the one unproven change is still listed by name", "/etc/evil.conf" in txt and s["status"] == "WARN")
shutil.rmtree(W, ignore_errors=True); print(f"RESULT: {P} passed, {F} failed")
