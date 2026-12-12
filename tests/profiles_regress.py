#!/usr/bin/env python3
"""Distro profiles, codenames, the apt sources each profile produces, and the configurable Claude check.
Offline: apt-get is never run (subprocess.run is replaced after the sources file is written).
Run: python3 -I profiles_regress.py <src/integrity.py>"""
import importlib.util, json, os, shutil, sys, tempfile

SRC = os.path.abspath(sys.argv[1])
REPO = os.path.dirname(os.path.dirname(SRC))
spec = importlib.util.spec_from_file_location("integrity", SRC); I = importlib.util.module_from_spec(spec)
spec.loader.exec_module(I)
W = tempfile.mkdtemp(prefix="prof-"); PASS = FAIL = 0


def res(name, ok):
    global PASS, FAIL
    ok = bool(ok); print(("PASS " if ok else "FAIL ") + name); PASS += ok; FAIL += not ok


def use(profile_id):
    """Put profiles/<id>.json on a fake stick and load it (None = no profile.json = built-in default)."""
    usb = tempfile.mkdtemp(dir=W)
    if profile_id:
        shutil.copy(os.path.join(REPO, "profiles", profile_id + ".json"), os.path.join(usb, "profile.json"))
    I.PROFILE.clear(); I.PROFILE.update(json.loads(json.dumps(I.DEFAULT_PROFILE)))
    I.load_profile(usb)
    return usb


class Stop(Exception):
    pass


def stop(*a, **k):
    raise Stop()


def sources_of(fn, where=None):
    """Run fn with apt-get replaced; return the sources.list it wrote."""
    real = I.subprocess.run; I.subprocess.run = stop
    try:
        fn()
    except Stop:
        pass
    finally:
        I.subprocess.run = real
    found = [os.path.join(d, "sources.list") for d, _, fs in os.walk(where or W) if "sources.list" in fs]
    newest = max(found, key=os.path.getmtime)
    text = open(newest).read(); os.remove(newest)
    return text


OS = {
    "ubuntu": 'NAME="Ubuntu"\nVERSION_CODENAME=resolute\nUBUNTU_CODENAME=resolute\n',
    "debian": 'NAME="Debian GNU/Linux"\nVERSION_CODENAME=trixie\n',
    "mint": 'NAME="Linux Mint"\nVERSION_CODENAME=xia\nUBUNTU_CODENAME=noble\n',
}

# ---- every profile is valid and loads
for pid in ("ubuntu", "debian", "mint"):
    use(pid)
    res(f"{pid}: profile loads, id={I.OFFICIAL()}", I.OFFICIAL() == pid)
    res(f"{pid}: every archive url is https", all(a["url"].startswith("https://") for a in I.PROFILE["archives"]))
    res(f"{pid}: Ubuntu marked tested, others EXPERIMENTAL",
        I.PROFILE["status"].startswith("tested") if pid == "ubuntu" else I.PROFILE["status"].startswith("EXPERIMENTAL"))
use(None)
res("no profile.json = Ubuntu default", I.OFFICIAL() == "ubuntu" and I.DISTRO() == "Ubuntu")

# ---- invalid profiles are refused, never half-loaded
for name, bad in (("http url", {"id": "x", "name": "X", "keyring": "/k", "archives": [{"url": "http://a", "suites": ["{c}"]}],
                                "snapshot": []}),
                  ("unknown key", {"id": "x", "name": "X", "keyring": "/k", "archives": [], "snapshot": [], "run": "sh"}),
                  ("missing archives", {"id": "x", "name": "X", "keyring": "/k", "snapshot": []}),
                  ("not an object", [1, 2])):
    usb = tempfile.mkdtemp(dir=W); json.dump(bad, open(os.path.join(usb, "profile.json"), "w"))
    try:
        I.load_profile(usb); ok = False
    except SystemExit:
        ok = True
    res(f"invalid profile refused: {name}", ok)

# ---- codenames: Mint's archive codename is the Ubuntu base, its own repo uses the Mint codename
use("mint"); res("mint: codes = (noble, xia)", I.release_codes(OS["mint"]) == ("noble", "xia"))
use("debian"); res("debian: codes = (trixie, trixie)", I.release_codes(OS["debian"]) == ("trixie", "trixie"))
use("ubuntu"); res("ubuntu: codes = (resolute, resolute)", I.release_codes(OS["ubuntu"]) == ("resolute", "resolute"))

# ---- the sources each profile produces (target has no third-party repos)
ROOT = os.path.join(W, "root"); os.makedirs(ROOT + "/etc/apt/sources.list.d")
for pid in ("ubuntu", "debian", "mint"):
    use(pid); c, v = I.release_codes(OS[pid])
    work = tempfile.mkdtemp(dir=W)
    text = sources_of(lambda: I.apt_index(ROOT, work, ["amd64"], c, v))
    lines = [l for l in text.splitlines() if l.strip()]
    res(f"{pid}: sources only from the profile's archives ({len(lines)} lines)",
        all(any(a["url"].rstrip("/") in l for a in I.PROFILE["archives"]) for l in lines) and lines)
    res(f"{pid}: every line has signed-by with a LIVE keyring path", all("[signed-by=/usr/share/keyrings/" in l for l in lines))
    if pid == "mint":
        res("mint: Ubuntu base uses noble", any("archive.ubuntu.com/ubuntu noble main" in l for l in lines))
        res("mint: Mint repo uses xia with its own keyring and components",
            any("linuxmint-keyring.gpg] https://packages.linuxmint.com xia main upstream import backport" in l for l in lines))
    if pid == "debian":
        res("debian: security suite trixie-security", any("trixie-security" in l for l in lines))
    snap = I.Snapshots(c, ["amd64"], v)
    stext = sources_of(lambda: snap.index("20261201T000000Z"), snap.work)
    slines = [l for l in stext.splitlines() if l.strip()]
    res(f"{pid}: snapshot sources carry the stamp ({len(slines)} lines)", slines and all("20261201T000000Z" in l for l in slines))
    if pid == "debian":
        res("debian: snapshot has check-valid-until=no (old Release files expire)",
            all("check-valid-until=no" in l for l in slines))
        res("debian: snapshot includes the release suite itself (point releases)", any(" trixie main" in l for l in slines))
    shutil.rmtree(snap.work, ignore_errors=True)

# ---- ESM marker only where a profile has one
use("ubuntu"); res("ubuntu: '1.2+esm1' is an ESM version", I.esm_version("1.2+esm1"))
use("debian"); res("debian: no ESM concept", not I.esm_version("1.2+esm1"))

# ---- configurable Claude Code check
use(None)
def rules(cfg, files):
    T = tempfile.mkdtemp(dir=W); U = tempfile.mkdtemp(dir=W)
    json.dump(dict({"home": "/home/u"}, **cfg), open(U + "/config.json", "w"))
    os.makedirs(T + "/home/u")
    for rel_, txt in files.items():
        os.makedirs(os.path.dirname(T + "/home/u/" + rel_), exist_ok=True); open(T + "/home/u/" + rel_, "w").write(txt)
    rep = I.Report(True); I.check_rules(rep, T, U, "/home/u")
    return {s["name"]: s for s in rep.sections}

s = rules({"claude_check": False}, {})
res("claude_check off: Rules = OK 'not used', no hooks section",
    s["Rules file (CLAUDE.md)"]["status"] == "OK" and "Claude hooks / MCP servers / plugins" not in s)
s = rules({"claude_check": True, "claude_rules_file": False}, {".claude/settings.json": "{}"})
res("no rules file configured: missing CLAUDE.md is not a FAIL", s.get("Rules file (CLAUDE.md)", {}).get("status") != "FAIL")
res("no rules file configured: hooks/MCP still checked", "Claude hooks / MCP servers / plugins" in s)
s = rules({"claude_check": True, "claude_rules_file": True, "claude_rules_readonly": False, "claude_rules_backup": ""},
          {".claude/CLAUDE.md": "rules\n"})
d = s["Rules file (CLAUDE.md)"]
res("no backup configured: no 'backup copy missing' line", not any("ackup" in l for l in d["lines"]))
res("rules file missing while configured = FAIL", rules({"claude_rules_file": True}, {})["Rules file (CLAUDE.md)"]["status"] == "FAIL")
res("old config (no claude_ keys) = strict default: backup in Documents expected",
    I.claude_settings(None)["backup"] == "Documents/claude-preferences-backup.md")

shutil.rmtree(W, ignore_errors=True)
print(f"RESULT: {PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
