#!/usr/bin/env python3
"""Offline integrity + rules check (and restore) for an Ubuntu install, run from a live USB.

Everything read from the target (--root) is treated as attacker-controlled data. Trust comes
only from: the live USB's own Ubuntu keyring and tools, files rebuilt from verified inputs,
and states you explicitly approved (pinned by hash on the USB).

  check    verify; never writes to the target. Writes a report to the USB.
  accept   record the current state as trusted (baseline, rules reference, approvals,
           copies of boot files) - only from a complete check report of this session.
  restore  put back rules/Claude config, tampered package files, flagged boot files.
           Shows a plan, asks once, saves every old file to the USB first. Runs nothing
           from the target.
  undo     reverse a restore.
"""
import argparse, base64, bz2, calendar, http.client, difflib, errno, fnmatch, glob, gzip, hashlib, importlib.util, json, lzma, marshal, os, re
import shutil, stat, subprocess, warnings, sys, tarfile, tempfile, time, traceback, urllib.request, zlib
from concurrent.futures import ThreadPoolExecutor, as_completed

# ---- Distro profile: which signed archives prove "official" packages. profiles/<distro>.json in the repo
# is copied onto the stick as profile.json. Without one, the built-in default is Ubuntu (tested).
# Keyrings are always the LIVE system's (from the stick), never the target's.
DEFAULT_PROFILE = {
    "id": "ubuntu", "name": "Ubuntu", "status": "tested",
    "codename_key": "VERSION_CODENAME",
    "keyring": "/usr/share/keyrings/ubuntu-archive-keyring.gpg",
    "components": "main restricted universe multiverse",
    "archives": [{"url": "https://archive.ubuntu.com/ubuntu", "suites": ["{c}", "{c}-updates", "{c}-backports"]},
                 {"url": "https://security.ubuntu.com/ubuntu", "suites": ["{c}-security"]}],
    "snapshot": [{"url": "https://snapshot.ubuntu.com/ubuntu/{stamp}", "suite": "{c}-updates"},
                 {"url": "https://snapshot.ubuntu.com/ubuntu/{stamp}", "suite": "{c}-security"}],
    "official_hosts_regex": r"//([a-z]{2}\.)?(archive|security|ports|esm)\.ubuntu\.com",
    "esm_marker": "esm",
    "esm_note": "Ubuntu Pro (ESM) version: the stick does not use your Pro subscription, so it cannot fetch it",
    "phased_updates": True,
}
PROFILE = json.loads(json.dumps(DEFAULT_PROFILE))
PROFILE_KEYS = {"id", "name", "status", "codename_key", "keyring", "components", "archives", "snapshot",
                "official_hosts_regex", "esm_marker", "esm_note", "phased_updates", "live", "initramfs", "iso",
                "notes"}


def load_profile(usb):
    """profile.json on the stick (the stick is trusted) - checked, never guessed. Missing = Ubuntu default."""
    p = os.path.join(usb, "profile.json") if usb else None
    if not p or not os.path.exists(p):
        return
    d = load_json(p)
    if not isinstance(d, dict) or set(d) - PROFILE_KEYS or not {"id", "name", "keyring", "archives", "snapshot"} <= set(d):
        sys.exit(f"profile.json on the stick is not a valid distro profile: {p}")
    for a in d["archives"] + d["snapshot"]:
        if not isinstance(a, dict) or not str(a.get("url", "")).startswith("https://"):
            sys.exit("profile.json: every archive and snapshot url must be https://")
    PROFILE.clear(); PROFILE.update(json.loads(json.dumps(DEFAULT_PROFILE))); PROFILE.update(d)


def DISTRO():
    return PROFILE["name"]


def OFFICIAL():
    """The origin label of packages proven by the distro's own signed archives (e.g. 'ubuntu', 'debian')."""
    return PROFILE["id"]


def official_bases():
    return {a["url"].rstrip("/") for a in PROFILE["archives"]}


def esm_version(ver):
    m = PROFILE.get("esm_marker")
    return bool(m) and m in ver


def release_codes(os_release_text):
    """(archive codename {c}, release codename {v}) from an os-release text; Mint: {c} = UBUNTU_CODENAME."""
    get = lambda k: (re.search(rf"^{k}=\"?([^\"\n]+)\"?$", os_release_text or "", re.M) or [None, None])[1]
    return get(PROFILE.get("codename_key", "VERSION_CODENAME")), get("VERSION_CODENAME")


COMPONENTS = DEFAULT_PROFILE["components"]
MAINT_SCRIPTS = ("preinst", "postinst", "prerm", "postrm", "config", "triggers")
USRMERGE = {"/bin": "usr/bin", "/sbin": "usr/sbin", "/lib": "usr/lib", "/lib32": "usr/lib32", "/lib64": "usr/lib64",
            "/libx32": "usr/libx32"}
# /etc places where a planted file runs code or changes security; unowned files here are shown even on a first run
ETC_SECURITY = ["/etc/pam.d", "/etc/sudoers", "/etc/sudoers.d", "/etc/ld.so.preload", "/etc/ld.so.conf",
                "/etc/ld.so.conf.d", "/etc/systemd", "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly",
                "/etc/cron.weekly", "/etc/cron.monthly", "/etc/crontab", "/etc/profile", "/etc/profile.d",
                "/etc/bash.bashrc", "/etc/environment", "/etc/security", "/etc/ssh", "/etc/udev/rules.d",
                "/etc/modprobe.d", "/etc/modules-load.d", "/etc/sysctl.d", "/etc/tmpfiles.d", "/etc/initramfs-tools",
                "/etc/kernel", "/etc/grub.d", "/etc/default/grub", "/etc/default/grub.d", "/etc/xdg/autostart",
                "/etc/NetworkManager/dispatcher.d", "/etc/apt/apt.conf.d", "/etc/apt/sources.list.d",
                "/etc/binfmt.d", "/etc/environment.d", "/etc/claude-code", "/etc/fstab", "/etc/crypttab",
                "/etc/nsswitch.conf", "/etc/sudo.conf", "/etc/userdb", "/etc/gshadow", "/etc/sssd",
                "/etc/apt/trusted.gpg.d", "/etc/apt/keyrings", "/etc/polkit-1", "/etc/X11/Xsession.d", "/etc/rc.local",
                "/etc/init.d", "/etc/update-motd.d", "/etc/dpkg/dpkg.cfg.d", "/etc/gdm3"]

PROVEN = {}            # physical target path -> sha256, proven by Ubuntu signature or by rebuilding it
PROVEN_LINKS = {}      # physical target path -> symlink text, proven against the package
PKG_MODE = {}          # physical target path -> mode bits the package ships
VERIFIED_SCRIPTS = set()  # maintainer scripts proven equal to their package's
CONF_PATHS = set()     # config files of verified packages (shown, with diffs, in the package section)
FILE_PKG = {}          # physical target path -> package that ships it (verified)
PROVEN_DIRS = set()    # folders that a verified package ships
PKG_OWNER = {}         # physical target path -> (user, group) names the package ships it with
PKG_DIRMODE = {}       # physical target folder -> {(mode, user, group)} the packages ship it with
PKG_DIR_PKGS = {}      # physical target folder -> verified packages that ship it
PKG_CONFMODE = set()   # edited config files: their permissions are judged although their content is not proven
PKG_VERSIONS = {}      # "name:arch" -> installed version, from the official check of this run
SUID_REVIEW = set()    # new SUID/SGID files the SUID section shows for review (not from a verified package)
PKG_DROPPED = set()    # "name:arch" still installed but NOT verified this run (never counted as a package change)
UNVERIFIED_PKGS = {}   # package name -> version, installed but NOT verifiable this run (ESM, vendor, download error)


# ================================================================ path handling (attacker-safe)

def tpath(root, p):
    return os.path.join(root, p.lstrip("/"))


def resolve(root, path, chain=None):
    """Physical resolution inside the target: symlinks followed component by component,
    '..' applied after resolution, never above the target root. Returns a live path.
    If `chain` is a list, every symlink passed through is appended as (target path, link text)."""
    stack, todo, hops = [], list(reversed(path.split("/"))), 0
    while todo:
        part = todo.pop()
        if part in ("", "."):
            continue
        if part == "..":
            if stack:
                stack.pop()
            continue
        cand = tpath(root, "/".join(stack + [part]))
        try:
            st = os.lstat(cand)
        except OSError:
            stack.append(part); continue
        if stat.S_ISLNK(st.st_mode):
            hops += 1
            if hops > 40:
                return None
            tgt = os.readlink(cand)
            if chain is not None:
                chain.append(("/" + "/".join(stack + [part]), tgt))
            if tgt.startswith("/"):
                stack = []
            todo.extend(reversed(tgt.split("/")))
            continue
        stack.append(part)
    return tpath(root, "/".join(stack))


def tlist(root, folder, pattern):
    """Entries of a target folder whose names match `pattern` (hidden names too), listed in the folder
    as resolved INSIDE the target. (glob on tpath() would let the kernel follow an absolute symlink on
    the disk into the LIVE system and check the wrong files.) Returns (paths, links passed)."""
    chain = []
    real = resolve(root, folder, chain)
    if not real or not os.path.isdir(real) or os.path.islink(real):
        return [], chain
    try:
        names = os.listdir(real)
    except OSError:
        return [], chain
    return sorted(os.path.join(real, n) for n in names if fnmatch.fnmatchcase(n, pattern)), chain


def resolve_parent(root, path, chain=None):
    """Resolve the directory part only; the last component is NOT followed (for lstat/replace)."""
    path = path.rstrip("/")
    parent = resolve(root, os.path.dirname(path) or "/", chain)
    return None if parent is None else os.path.join(parent, os.path.basename(path))


def usrmerged(p):
    for k, v in USRMERGE.items():
        if p == k or p.startswith(k + "/"):
            return "/" + v + p[len(k):]
    return p


def rel(root, p):
    """Live path -> path as seen on the target."""
    if root == "/":
        return p
    r = os.path.relpath(p, root)
    return "/" if r == "." else "/" + r


def inside(root, p):
    rr = os.path.realpath(root)
    return os.path.commonpath([rr, os.path.realpath(p)]) == rr


def member_path(name):
    n = os.path.normpath(name)
    return None if n in (".", "/") else "/" + n.lstrip("/")


def _open_regular(p):
    """Open a REGULAR file without following a final symlink and without blocking on FIFOs/devices."""
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError(errno.EINVAL, "not a regular file", p)
    os.set_blocking(fd, True)
    return os.fdopen(fd, "rb")


def sha256_path(p):
    h = hashlib.sha256()
    with _open_regular(p) as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def read_bytes(p):
    with _open_regular(p) as f:
        return f.read()


def sha256_stream(fobj):
    h = hashlib.sha256()
    for b in iter(lambda: fobj.read(1 << 20), b""):
        h.update(b)
    return h.hexdigest()


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def is_regular(p):
    try:
        return stat.S_ISREG(os.lstat(p).st_mode)
    except OSError:
        return False


def read_target(root, p, binary=False):
    """Read a regular target file through physical resolution (never escapes the target)."""
    r = resolve(root, p)
    if not r or not is_regular(r):
        return None
    try:
        data = read_bytes(r)
    except OSError:
        return None
    return data if binary else data.decode(errors="replace")


def load_json(p, default=None):
    try:
        with (gzip.open if p.endswith(".gz") else open)(p, "rt") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def boot_id():
    try:
        return open("/proc/sys/kernel/random/boot_id").read().strip()
    except OSError:
        return None


def vcmp_newer(a, b):
    """True if version a > b (dpkg semantics, LIVE dpkg)."""
    return subprocess.run(["dpkg", "--compare-versions", a, "gt", b]).returncode == 0


def small_content(real, limit=400):
    try:
        if os.lstat(real).st_size <= limit:
            return " content=" + repr(read_bytes(real).decode())
    except (OSError, UnicodeDecodeError):
        pass
    return ""


def special_desc(st):
    kind = {stat.S_IFCHR: "char device", stat.S_IFBLK: "block device", stat.S_IFIFO: "fifo",
            stat.S_IFSOCK: "socket"}.get(stat.S_IFMT(st.st_mode), "special file")
    return f"{kind} {os.major(st.st_rdev)}:{os.minor(st.st_rdev)}" if kind.endswith("device") else kind


# ================================================================ report + approvals

STEP_WHAT = {
    "Rules": "your CLAUDE.md and Claude settings vs the approved copy",
    "Official package hashes": "every installed package's files vs its signed package (downloads; the longest step)",
    "Python bytecode": "recompiles Python files and compares them",
    "Files not from any verified package": "looks at every file no package explains",
    "Library cache": "where programs load their libraries from",
    "Accounts": "who can log in, who is an administrator",
    "initrd": "unpacks each startup image and checks every file in it",
    "Bootloader": "EFI boot programs and the boot menu",
    "Snaps": "snap packages vs the Snap Store's signatures (downloads)",
    "SUID/SGID + capabilities": "every program with special privileges",
    "Firmware": "BIOS/firmware security report (fwupd)",
    "Baseline": "fingerprints of all system files vs your last approval",
}


class Report:
    ORDER = {"FAIL": 0, "WARN": 1, "SKIP": 2, "OK": 3}

    def __init__(self, partial):
        self.sections, self.partial = [], partial

    def add(self, name, status, summary, lines=(), full=None, code=None):
        self.sections.append({"name": name, "status": status, "summary": summary, "lines": list(lines),
                              "full": full, "code": code})
        print(f"  [{status}] {name}: {summary}", flush=True)

    def guard(self, name, fn, *a):
        """A crashing check is reported as FAIL with the error, never silently missing.
        Each step is announced (number, what it does, start time) and its duration shown afterwards."""
        self.step = getattr(self, "step", 0) + 1
        t0 = time.time()
        what = STEP_WHAT.get(name, "")
        print(f"\n  >> step {self.step}/{getattr(self, 'steps', '?')}: {name}"
              + (f" - {what}" if what else "") + f"   (started {time.strftime('%H:%M')})", flush=True)
        try:
            return fn(*a)
        except Exception as e:
            self.add(name, "FAIL", f"check crashed: {type(e).__name__}: {e}", traceback.format_exc().splitlines()[-12:])
        finally:
            el = int(time.time() - t0)
            print(f"     (step {self.step} took {el // 60} min {el % 60:02d} s)", flush=True)

    def verdict(self):
        st = [s["status"] for s in self.sections]
        base = "FAIL" if "FAIL" in st else ("WARN" if "WARN" in st else "OK")
        incomplete = "SKIP" in st or self.partial or \
            any((s.get("full") or {}).get("incomplete_reasons") for s in self.sections)
        if base == "OK":
            return "INCOMPLETE" if incomplete else "OK"
        return base + (" + INCOMPLETE" if incomplete else "")

    def write(self, usb, root, args_desc):
        os.makedirs(os.path.join(usb, "reports"), mode=0o700, exist_ok=True)
        os.chmod(os.path.join(usb, "reports"), 0o700)
        stamp = time.strftime("%Y-%m-%d_%H%M%S")
        txt = os.path.join(usb, "reports", f"{stamp}.txt")
        v = self.verdict()
        with open(txt, "w") as f:
            f.write(f"Integrity check {stamp}  target={root}\nOVERALL: {v}\n")
            if self.partial:
                f.write(f"PARTIAL RUN ({args_desc}): not every check ran; this report cannot be accepted.\n")
            skipped = [f"{s['name']} ({s['summary']})" for s in self.sections if s["status"] == "SKIP"]
            if skipped:
                f.write("NOT CHECKED: " + "; ".join(skipped) + "\n")
            f.write("\n")
            for s in sorted(self.sections, key=lambda s: self.ORDER[s["status"]]):
                f.write(f"== [{s['status']}] {s['name']}: {s['summary']}\n")
                for l in s["lines"]:
                    f.write(f"   {l}\n")
                f.write("\n")
        with gzip.open(txt[:-4] + ".json.gz", "wt") as f:
            json.dump({"boot_id": boot_id(), "root": root, "complete": not self.partial, "time": time.time(),
                       "repair_events": repair_events(usb), "verdict": v, "sections": self.sections}, f, indent=1)
        with open(txt[:-4] + ".exceptions.json", "w") as f:
            json.dump(EXC.items, f, indent=1)
        return txt, v


class Exceptions:
    """Whatever cannot be proven: each is shown, then pinned by hash when you `accept`."""

    def __init__(self):
        self.approved, self.items = {}, {}

    def load(self, usb):
        self.approved = load_json(os.path.join(usb, "reference/approved.json"), {}) or {}

    def judge(self, key, digest):
        self.items[key] = digest
        a = self.approved.get(key)
        return "NEW (review)" if a is None else ("approved, unchanged" if a == digest else "CHANGED since approval")

    @staticmethod
    def pending(verdicts):
        return any(not v.startswith("approved") for v in verdicts)


EXC = Exceptions()


def text_diff(orig_bytes, new_bytes, limit=500):
    """(functional_change, diff lines). '#include'-style lines count as functional. Never silently cut."""
    try:
        a, b = orig_bytes.decode().splitlines(), new_bytes.decode().splitlines()
    except (UnicodeDecodeError, AttributeError):
        return True, ["(binary: no text diff)"]
    out = [l for l in difflib.unified_diff(a, b, lineterm="", n=0) if l[:1] in "+-" and l[:3] not in ("+++", "---")]

    def functional(l):
        s = l[1:].strip()
        if not s:
            return False
        if s.startswith(("#include", "#includedir", "@include")):
            return True
        return not s.startswith(("#", ";"))
    more = [f"... {len(out) - limit} more changed lines (full file on the target)"] if len(out) > limit else []
    return any(functional(l) for l in out), out[:limit] + more


def list_diff(old_json, new_list):
    try:
        old = set(json.loads(old_json))
    except (TypeError, ValueError):
        old = set()
    new = set(new_list)
    return [f"+ {x}" for x in sorted(new - old)] + [f"- {x}" for x in sorted(old - new)]


# ================================================================ rules + Claude config

CLAUDE_ITEMS = [".claude/CLAUDE.md", ".claude/settings.json", ".claude/settings.local.json", ".claude/hooks",
                ".claude/agents", ".claude/commands", ".claude/skills", ".claude/plugins/installed_plugins.json"]


def parse_claude_json(data):
    """~/.claude.json as {"global": {name: entry}, "projects": {path: {name: entry}}}, or None if the
    file is not strict UTF-8 JSON of the expected shape (shown as UNPARSEABLE, never silently empty)."""
    if data is None:
        return {"global": {}, "projects": {}}
    try:
        cj = json.loads(data.decode("utf-8", errors="strict") if isinstance(data, bytes) else data)
    except Exception:
        return None
    if not isinstance(cj, dict):
        return None
    g = cj.get("mcpServers") or {}
    if not isinstance(g, dict):
        return None
    out = {"global": {k: v for k, v in g.items() if isinstance(v, dict)}, "projects": {}}
    if len(out["global"]) != len(g):
        return None
    pr = cj.get("projects") or {}
    if not isinstance(pr, dict):
        return None
    for p, v in pr.items():
        if not isinstance(v, dict) or not v.get("mcpServers"):
            continue
        if not isinstance(v["mcpServers"], dict) or not all(isinstance(x, dict) for x in v["mcpServers"].values()):
            return None
        out["projects"][p] = v["mcpServers"]
    return out


def mcp_hashes(servers):
    """Hash of each MCP server entry INCLUDING env, without storing the env itself.
    Global and project servers are kept apart, so a project named 'global' cannot hide anything."""
    if servers is None:
        return {"UNPARSEABLE": True}
    h = lambda e: sha256_bytes(json.dumps(e, sort_keys=True).encode())
    return {"global": {k: h(v) for k, v in servers["global"].items()},
            "projects": {p: {k: h(x) for k, x in d.items()} for p, d in servers["projects"].items()}}


def rules_snapshot(root, home):
    snap = {"claude_md_sha256": None, "hooks": {}, "mcp": {}, "mcp_hash": {}, "plugins_sha256": None}
    md = read_target(root, f"{home}/.claude/CLAUDE.md", True)
    snap["claude_md_sha256"] = sha256_bytes(md) if md is not None else None
    for name in ("settings.json", "settings.local.json"):
        t = read_target(root, f"{home}/.claude/{name}")
        try:
            snap["hooks"][name] = json.loads(t).get("hooks") if t else None
        except Exception:                  # bad JSON, wrong shape, absurd nesting
            snap["hooks"][name] = "UNPARSEABLE"
    cjl = resolve_parent(root, f"{home}/.claude.json")
    raw = read_target(root, f"{home}/.claude.json", True)
    if raw is not None and len(raw) > 64 << 20:
        raw = b"\xff"                                   # absurdly large: treat as unparseable
    servers = parse_claude_json(raw)
    if cjl and os.path.islink(cjl):
        snap["claude_json_symlink"] = os.readlink(cjl)

    def mcp(d):  # names + what they run; env/headers are only hashed
        return {k: {x: v.get(x) for x in ("type", "command", "args", "url")} for k, v in (d or {}).items()}
    if servers is None:
        snap["mcp"] = "UNPARSEABLE"
    else:
        snap["mcp"]["global"] = mcp(servers["global"])
        snap["mcp"]["projects"] = {p: mcp(d) for p, d in servers["projects"].items()}
    snap["mcp_hash"] = mcp_hashes(servers)
    ip = read_target(root, f"{home}/.claude/plugins/installed_plugins.json", True)
    snap["plugins_sha256"] = sha256_bytes(ip) if ip is not None else None
    return snap


def home_links(root, home):
    """Symlinks at or above a watched home item (the home folder itself, ~/.claude, ~/.config, ...).
    The baseline records such a link as ONE entry and never looks below it, so everything behind it
    would silently stop being watched. [(path, link text)], each path once."""
    out, seen = [], set()
    parts = [p for p in home.split("/") if p]
    for item in [""] + HOME_ITEMS + CLAUDE_ITEMS + [".claude/plugins"]:
        comps = parts + [c for c in item.split("/") if c]
        for i in range(2, len(comps) + 1):            # from /home/<you> down; /home itself is the system's
            lp = "/" + "/".join(comps[:i])
            if lp in seen:
                continue
            seen.add(lp)
            if os.path.islink(tpath(root, lp)):
                out.append((lp, os.readlink(tpath(root, lp))))
                break
    return out


def claude_settings(usb):
    """What to check of Claude Code (config.json, written at build time). Missing keys = the original,
    strictest behaviour: rules file required, read-only, with a backup copy in ~/Documents."""
    c = load_json(os.path.join(usb, "config.json"), {}) if usb else {}
    c = c if isinstance(c, dict) else {}
    return {"check": c.get("claude_check", True), "rules_file": c.get("claude_rules_file", True),
            "readonly": c.get("claude_rules_readonly", True),
            "backup": c.get("claude_rules_backup", "Documents/claude-preferences-backup.md")}


def check_rules(rep, root, usb, home):
    cs = claude_settings(usb)
    if not cs["check"] or not cs["rules_file"]:
        links = home_links(root, home)          # symlinked home items: checked for everyone
        if links or not cs["check"]:
            rep.add("Rules file (CLAUDE.md)", "FAIL" if links else "OK",
                    "home folder links found" if links else "not used (no Claude Code rules file on this computer)",
                    [f"{lp} is a SYMLINK -> {_printable(t)}: nothing behind it would be watched any more "
                     f"(accept refuses until it is a plain folder/file)" for lp, t in links])
        if not cs["check"]:
            return
    md_real = resolve(root, f"{home}/.claude/CLAUDE.md")
    md_link = resolve_parent(root, f"{home}/.claude/CLAUDE.md")
    ref_md = os.path.join(usb, "reference/claude/.claude/CLAUDE.md")
    ref = load_json(os.path.join(usb, "reference/rules.json"))
    if not cs["rules_file"]:
        md_real = None
    elif not md_real or not is_regular(md_real):
        rep.add("Rules file (CLAUDE.md)", "FAIL", f"{home}/.claude/CLAUDE.md is missing or not a regular file"); return
    if md_real:
        _check_rules_file(rep, root, usb, home, cs, md_real, md_link, ref_md)
    _check_claude_config(rep, root, home, ref)


def _check_rules_file(rep, root, usb, home, cs, md_real, md_link, ref_md):
    lines, status = [], "OK"
    cur = read_bytes(md_real)
    structural = bool(md_link and os.path.islink(md_link))
    if structural:
        status = "FAIL"; lines.append(f"CLAUDE.md is a SYMLINK -> {os.readlink(md_link)} (accept refuses until it is a plain file)")
    for lp, txt in home_links(root, home):
        structural = True; status = "FAIL"
        lines.append(f"{lp} is a SYMLINK -> {_printable(txt)}: nothing behind it would be watched any more "
                     f"(accept refuses until it is a plain folder/file)")
    if not os.path.exists(ref_md):
        status = "WARN" if status == "OK" else status
        lines.append("No reference copy on the USB yet: run `accept` after a clean, complete check.")
    elif read_bytes(ref_md) != cur:
        status = "FAIL"; lines.append("CLAUDE.md DIFFERS from the reference copy on the USB (if you changed it on purpose,"
                                      " `accept` will show this diff again and ask you to confirm the new rules):")
        lines += text_diff(read_bytes(ref_md), cur)[1]
    if cs["backup"]:
        bk = read_target(root, f"{home}/{cs['backup']}", True)
        if bk is None:
            status = "WARN" if status == "OK" else status; lines.append(f"Backup copy ~/{cs['backup']} is missing.")
        elif bk != cur:
            status = "WARN" if status == "OK" else status; lines.append(f"CLAUDE.md differs from the backup copy ~/{cs['backup']}.")
    if cs["readonly"] and os.lstat(md_real).st_mode & 0o222:
        status = "WARN" if status == "OK" else status; lines.append("CLAUDE.md is no longer read-only.")
    ok_text = "identical to reference" + (", backup matches" if cs["backup"] else "") + (", read-only" if cs["readonly"] else "")
    rep.add("Rules file (CLAUDE.md)", status, ok_text if status == "OK" else "see details", lines,
            {"rules_changed": status == "FAIL" and not structural and os.path.exists(ref_md) and read_bytes(ref_md) != cur})


def _check_claude_config(rep, root, home, ref):
    if ref is None:
        rep.add("Claude hooks / MCP servers / plugins", "WARN", "no reference yet (run `accept`)"); return
    now, lines = rules_snapshot(root, home), []
    for key, label in (("hooks", "hooks"), ("mcp", "MCP servers"), ("mcp_hash", "MCP server settings incl. env"),
                       ("plugins_sha256", "installed plugins"), ("claude_json_symlink", "~/.claude.json symlink")):
        if now.get(key) != ref.get(key):
            was = json.dumps(ref.get(key), indent=2, sort_keys=True).splitlines()
            nw = json.dumps(now.get(key), indent=2, sort_keys=True).splitlines()
            lines += [f"{label} changed (complete diff, nothing cut):"] + \
                [f"   {l}" for l in difflib.unified_diff(was, nw, "approved", "now", lineterm="", n=2)]
    rep.add("Claude hooks / MCP servers / plugins", "WARN" if lines else "OK",
            "changed since reference" if lines else "unchanged since reference", lines)


# ================================================================ baseline

BASE_DIRS = ["/boot", "/etc", "/usr", "/root", "/opt", "/srv", "/var/spool/cron", "/var/spool/anacron",
             "/var/lib/polkit-1", "/var/lib/dpkg/info"]
HOME_ITEMS = [".claude", ".config/autostart", ".config/systemd", ".config/environment.d", ".bashrc", ".bash_aliases",
              ".profile", ".bash_profile", ".bash_login", ".bash_logout", ".zshrc", ".zprofile", ".xprofile",
              ".xsessionrc", ".pam_environment", ".ssh", ".local/bin", ".local/share/gnome-shell/extensions",
              "Documents/claude-preferences-backup.md"]
VOLATILE = re.compile(r"(^/etc/(ld\.so\.cache|adjtime|mtab|\.pwd\.lock|machine-id)$"
                      r"|^/etc/cups/(printers|subscriptions|classes)\.conf(\.O)?$"
                      r"|^/root/\.(bash_history|lesshst|viminfo|python_history)$|^/root/\.cache/"
                      r"|/\.ssh/known_hosts(\.old)?$|^/var/lib/dpkg/info/[^/]+\.list$"
                      r"|/\.claude/(\.claude\.json|\.last-cleanup|backups|cache|file-history|projects|session-env"
                      r"|sessions|shell-snapshots|state|telemetry|statsig|todos|ide|debug|paste-cache|plans"
                      r"|\.credentials\.json|history\.jsonl)(/|$))")
SENSITIVE = re.compile(r"^(/etc/(binfmt\.d|environment\.d|claude-code|pam\.d|sudoers|sudoers\.d|ld\.so\.preload|ld\.so\.conf|systemd|cron|profile\.d|udev"
                       r"|security|ssh|NetworkManager/dispatcher\.d|apt|passwd|shadow|group|gshadow|crypttab|fstab"
                       r"|environment|initramfs-tools|kernel|grub\.d|default/grub|modprobe\.d|xdg/autostart|polkit-1"
                       r"|resolv\.conf|nsswitch\.conf|sudo\.conf|userdb|sssd)|/root|/usr/local|/boot|/var/spool|/var/lib/polkit-1|/var/lib/dpkg/info|/opt|/home/)")


def walk_entries(root, home):
    out = []
    for t in list(BASE_DIRS) + [f"{home}/{x}" for x in HOME_ITEMS]:
        link = resolve_parent(root, t)
        if link and os.path.islink(link):
            out.append(rel(root, link)); continue
        real = resolve(root, t)
        if not real or not inside(root, real) or not os.path.lexists(real):
            continue
        if not os.path.isdir(real) or os.path.islink(real):
            out.append(rel(root, real)); continue
        for d, dirs, files in os.walk(real):
            rd = rel(root, d).rstrip("/")
            out += [f"{rd}/{n}" for n in dirs if os.path.islink(os.path.join(d, n))]
            out += [f"{rd}/{n}" for n in files]
    return sorted({p for p in out if not VOLATILE.search(p)})


def entry(root, p):
    real = tpath(root, p)
    try:
        st = os.lstat(real)
        if stat.S_ISLNK(st.st_mode):
            return ["l", st.st_mode & 0o7777, st.st_uid, st.st_gid, os.readlink(real)]
        if stat.S_ISREG(st.st_mode):
            return ["f", st.st_mode & 0o7777, st.st_uid, st.st_gid, sha256_path(real)]
        return ["o", st.st_mode & 0o7777, st.st_uid, st.st_gid, special_desc(st)]
    except OSError as e:
        return ["e", 0, 0, 0, str(e)]


class Progress:
    """A sign of life in long steps: at most every 15 s, one line with what is done, how far, and the time."""
    def __init__(self, what, total=None, every=15):
        self.what, self.total, self.every = what, total, every
        self.t0 = self.last = time.time(); self.n = 0

    def tick(self, k=1):
        self.n += k
        now = time.time()
        if now - self.last >= self.every:
            self.last = now
            el = int(now - self.t0)
            how = f"{self.n:,}/{self.total:,} ({self.n * 100 // max(self.total, 1)}%)" if self.total else f"{self.n:,} so far"
            print(f"      ... {self.what}: {how}, {el // 60} min {el % 60:02d} s", flush=True)


def build_state(root, home):
    paths = walk_entries(root, home)
    print(f"  hashing {len(paths):,} files ...", flush=True)
    pr, out = Progress("files hashed", len(paths)), []
    with ThreadPoolExecutor(8) as ex:
        for e in ex.map(lambda p: entry(root, p), paths, chunksize=256):
            out.append(e); pr.tick()
    return dict(zip(paths, out))


OWNER_IDS = {}         # filled once per run: the target's passwd/group (first match, duplicates refused)


def owner_ok(p, uid, gid, want=None):
    """Does this file have the owner/group its package ships it with? (unknown package owner: not judged)"""
    want = want or PKG_OWNER.get(p)
    if not want or not OWNER_IDS:
        return True
    (users, udup), (groups, gdup) = OWNER_IDS["/etc/passwd"], OWNER_IDS["/etc/group"]
    if want[0] in udup or want[1] in gdup:
        return False
    u = 0 if want[0] == "root" else users.get(want[0], -1)          # root is 0, whatever the disk's files say
    g = 0 if want[1] == "root" else groups.get(want[1], -1)
    return u == uid and g == gid


def proven_entry(p, e):
    return (e[0] == "f" and PROVEN.get(p) == e[4]) or (e[0] == "l" and PROVEN_LINKS.get(p) == e[4])


def priv_ok(p, e):
    """A privileged file is fine when its package ships it exactly so, or you approved exactly this."""
    if e[0] == "f" and PROVEN.get(p) == e[4] and PKG_MODE.get(p) == e[1] and owner_ok(p, e[2], e[3]):
        return True
    a = EXC.approved.get(f"priv:{p}")
    return bool(a) and a.startswith(f"{e[4]}|{oct(e[1])}|")


def state_digest(root, home):
    """One hash over everything accept records: the baseline state and the rules snapshot.
    accept refuses if this differs from the checked state (an undo or any edit in between)."""
    return sha256_bytes(json.dumps([build_state(root, home), rules_snapshot(root, home)], sort_keys=True).encode())


def check_baseline(rep, root, usb, home):
    base = load_json(os.path.join(usb, "baseline/baseline.json.gz"))
    now = build_state(root, home)
    digest = sha256_bytes(json.dumps([now, rules_snapshot(root, home)], sort_keys=True).encode())
    if base is None:
        rep.add("Baseline", "SKIP", "no baseline on the USB yet (first run): run `accept` after a clean, complete check",
                (), {"state_digest": digest}, code="first-run")
        return
    old = base["files"]
    added = sorted(set(now) - set(old)); removed = sorted(set(old) - set(now))
    changed = sorted(p for p in set(now) & set(old) if now[p][4] != old[p][4] or now[p][0] != old[p][0])
    meta = sorted(p for p in set(now) & set(old) if now[p][1:4] != old[p][1:4])
    # SUID/SGID that appeared: fine when its package ships it so, you approved it, or the package's verified
    # install script / statoverride sets exactly this mode and owner (shown for review in the SUID section)
    suid_new = [p for p in now if now[p][0] == "f" and now[p][1] & 0o6000 and (p not in old or not old[p][1] & 0o6000)
                and not priv_ok(p, now[p])
                and not (PROVEN.get(p) == now[p][4] and _mode_source(root, p, now[p][1], now[p][2], now[p][3]))
                and p not in SUID_REVIEW]           # shown for review (WARN) in the SUID section
    buckets = {"SUID/SGID added (not shipped so by a verified package, not approved)": suid_new,
               "security-relevant": [], "other": [], "proven (Ubuntu package or rebuilt identical)": []}
    for kind, lst in (("added", added), ("changed", changed), ("removed", removed), ("perm/owner", meta)):
        for p in lst:
            tag = f"{kind:10} {p}"
            if kind in ("added", "changed") and proven_entry(p, now[p]):
                buckets["proven (Ubuntu package or rebuilt identical)"].append(tag)
            elif SENSITIVE.search(p):
                buckets["security-relevant"].append(tag)
            else:
                buckets["other"].append(tag)
    lines = []
    for k, v in buckets.items():
        if not v:
            continue
        lines.append(f"--- {k} ({len(v)})")
        if k.startswith("proven"):          # already proven genuine: counted per folder, not listed
            per = {}
            for t in v:
                top = "/".join(t.split(None, 1)[1].split("/")[:4])
                per[top] = per.get(top, 0) + 1
            lines += [f"  {n:7} under {d}" for d, n in sorted(per.items(), key=lambda x: -x[1])[:15]]
            if len(per) > 15:
                lines.append(f"  {sum(sorted(per.values(), reverse=True)[15:]):7} elsewhere")
        else:
            lines += v
    unproven = len(buckets["security-relevant"]) + len(buckets["other"])
    status = "FAIL" if suid_new else ("WARN" if unproven else "OK")
    rep.add("Baseline", status, f"since {base['created']}: {len(added)} added, {len(changed)} changed, "
            f"{len(removed)} removed, {len(meta)} perm changes; {unproven} not proven", lines, {"state_digest": digest})


# ================================================================ official package hashes

def parse_status(root):
    pkgs, text = [], read_target(root, "/var/lib/dpkg/status") or ""
    for para in text.split("\n\n"):
        d, key = {}, None
        for line in para.splitlines():
            if line.startswith((" ", "\t")) and key:
                d[key] += "\n" + line.strip()
            elif ":" in line:
                key, _, v = line.partition(":"); d[key] = v.strip()
        if "Package" not in d:
            continue
        state = d.get("Status", "").split()[-1] if d.get("Status") else "unknown"
        if state == "not-installed":
            continue
        pkgs.append({"name": d["Package"], "ver": d.get("Version", ""), "arch": d.get("Architecture", ""),
                     "state": state, "multiarch": d.get("Multi-Arch", "")})
    return pkgs


def parse_diversions(root):
    t = read_target(root, "/var/lib/dpkg/diversions")
    if not t:
        return {}, None
    l = t.splitlines()
    return {l[i]: (l[i + 1], l[i + 2]) for i in range(0, len(l) - 2, 3)}, sha256_bytes(t.encode())


def target_sources(root):
    """[(uri, suite, components, signed_by)] for non-Ubuntu repos configured on the target."""
    out = []
    files = [x for x in [resolve(root, "/etc/apt/sources.list")] if x and is_regular(x)]
    d = resolve(root, "/etc/apt/sources.list.d")
    if d and os.path.isdir(d):
        files += [os.path.join(d, n) for n in sorted(os.listdir(d)) if is_regular(os.path.join(d, n))]
    for fp in files:
        txt = read_bytes(fp).decode(errors="replace")
        if fp.endswith(".sources"):
            for block in re.split(r"\n\s*\n", txt):
                dd = {}
                for line in block.splitlines():
                    if ":" in line and not line.lstrip().startswith("#"):
                        k, _, v = line.partition(":"); dd[k.strip()] = v.strip()
                if "deb" not in dd.get("Types", "").split() or dd.get("Enabled", "yes").lower() == "no":
                    continue
                for uri in dd.get("URIs", "").split():
                    for suite in dd.get("Suites", "").split():
                        out.append((uri.rstrip("/"), suite, dd.get("Components", ""), dd.get("Signed-By")))
        elif fp.endswith(".list"):
            for line in txt.splitlines():
                m = re.match(r"^deb\s+(\[[^\]]*\]\s+)?(\S+)\s+(\S+)\s*(.*)$", line.strip())
                if m:
                    sb = re.search(r"signed-by=([^\s\]]+)", m.group(1) or "")
                    out.append((m.group(2).rstrip("/"), m.group(3), m.group(4), sb.group(1) if sb else None))
    return [s for s in out if not re.search(PROFILE["official_hosts_regex"], s[0])]


def _paragraphs(path):
    d = {}
    with open(path, errors="replace") as f:
        for line in f:
            if line == "\n":
                if d:
                    yield d
                d = {}
            elif not line.startswith(" ") and ":" in line:
                k, _, v = line.partition(":"); d[k] = v.strip()
    if d:
        yield d


APT_CTX = {}           # apt options of this run's signed index (for apt-based downloads)
PHASED = set()         # (package, version, arch) still in Ubuntu's phased (gradual) rollout
LATEST_UNPHASED = {}   # (package, arch) -> newest Ubuntu version that is NOT in a phased rollout


def apt_download(pkg, ver, arch, want, deb):
    """Fetch a .deb the way your system does - with apt, from the repositories of this run's signed index
    (some vendors' servers refuse other HTTP clients). The file must still match the signed index hash."""
    if not APT_CTX:
        return "no apt index in this run"
    with tempfile.TemporaryDirectory(dir=APT_CTX["work"]) as d:
        r = subprocess.run(["apt-get", "download", "-q"] + APT_CTX["opts"] + [f"{pkg}:{arch}={ver}" if arch != "all" else f"{pkg}={ver}"],
                           cwd=d, capture_output=True, text=True, timeout=600)
        got = [os.path.join(d, n) for n in os.listdir(d) if n.endswith(".deb")]
        if r.returncode != 0 or len(got) != 1:
            return "apt download failed: " + ((r.stderr or r.stdout).strip().splitlines() or ["?"])[-1][:150]
        if sha256_path(got[0]) != want:
            return "HASH MISMATCH"
        shutil.move(got[0], deb)
    return None


def apt_index(root, work, arches, codename, vcodename=None):
    """Signature-checked package indexes. The distro's archives with the LIVE keyring (from the profile);
    third-party repos only after you approved repo + key. Returns idx, latest, names, warnings, repo_lines."""
    for d in ("lists/partial", "cache/archives/partial", "keys"):
        os.makedirs(f"{work}/{d}", exist_ok=True)
    lines = []
    for a in PROFILE["archives"]:
        for s in a["suites"]:
            lines.append(f"deb [signed-by={a.get('keyring', PROFILE['keyring'])}] {a['url'].rstrip('/')} "
                         f"{s.format(c=codename, v=vcodename or codename)} {a.get('components', PROFILE['components'])}")
    repo_lines = []
    for i, (uri, suite, comp, sb) in enumerate(target_sources(root)):
        key = read_target(root, sb, True) if sb and sb.startswith("/") else None
        if key is None:
            repo_lines.append(f"{uri} {suite}: no readable signed-by key - NOT verified"); continue
        v = EXC.judge(f"repo:{uri} {suite}", sha256_bytes(key))
        if not v.startswith("approved"):
            repo_lines.append(f"{uri} {suite} (key {sb}) - {v}: not contacted until you approve it with `accept`")
            continue
        kp = f"{work}/keys/k{i}" + (".asc" if key.lstrip().startswith(b"-----BEGIN") else ".gpg")
        open(kp, "wb").write(key)
        lines.append(f"deb [signed-by={kp}] {uri} {suite} {comp}".rstrip())
        repo_lines.append(f"{uri} {suite} - approved key, contacted (third-party key: weaker than Ubuntu's)")
    open(f"{work}/sources.list", "w").write("\n".join(lines) + "\n")
    open(f"{work}/status", "w").close()
    opts = ["-o", f"Dir::Etc::sourcelist={work}/sources.list", "-o", "Dir::Etc::sourceparts=-",
            "-o", f"Dir::State::Lists={work}/lists", "-o", f"Dir::State::status={work}/status",
            "-o", f"Dir::Cache={work}/cache", "-o", "Dir::Etc::trustedparts=/nonexistent",
            "-o", "Dir::Etc::trusted=/nonexistent", "-o", "Dir::Etc::preferencesparts=-",
            "-o", "APT::Sandbox::User=root", "-o", "Debug::NoLocking=1", "-o", "Acquire::GzipIndexes=false",
            "-o", "Acquire::Languages=none", "-o", f"APT::Architectures={','.join(arches)}",
            "-o", "APT::Get::AllowUnauthenticated=false", "-o", "Acquire::AllowInsecureRepositories=false",
            "-o", "Acquire::AllowDowngradeToInsecureRepositories=false"]
    r = subprocess.run(["apt-get", "update", "-q"] + opts, capture_output=True, text=True)
    APT_CTX.update(opts=opts, work=work)
    warn = [l for l in (r.stdout + r.stderr).splitlines() if l.startswith(("W:", "E:", "Err"))]
    it = subprocess.run(["apt-get", "indextargets"] + opts + ["--format", "$(FILENAME)|$(REPO_URI)",
                         "Created-By: Packages"], capture_output=True, text=True)
    lmap = {}
    for line in it.stdout.splitlines():
        if "|" in line:
            fn, uri = line.split("|", 1)
            lmap[os.path.basename(fn)] = uri.rstrip("/")
    idx, latest, names = {}, {}, set()
    for lf in glob.glob(f"{work}/lists/*_Packages"):
        base = lmap.get(os.path.basename(lf))
        if not base:
            warn.append(f"W: index {os.path.basename(lf)} could not be mapped to its repository; skipped"); continue
        ubuntu = base in official_bases()          # (name kept: "the distro's own signed archive")
        origin = OFFICIAL() if ubuntu else re.sub(r"^https?://", "", base).split("/")[0]
        for d in _paragraphs(lf):
            k = (d.get("Package"), d.get("Version"), d.get("Architecture"))
            if k not in idx or (ubuntu and idx[k][3] != OFFICIAL()):
                idx[k] = (base, d.get("Filename"), d.get("SHA256"), origin)
            if ubuntu and PROFILE.get("phased_updates") and d.get("Phased-Update-Percentage", "100").strip() != "100":
                PHASED.add(k)                    # Ubuntu's gradual rollout: apt installs it later by itself
            if ubuntu and "-backports_" not in os.path.basename(lf):   # backports are opt-in, never "missing"
                names.add(k[0])
                cur = latest.get((k[0], k[2]))
                if cur is None or (cur != k[1] and vcmp_newer(k[1], cur)):
                    latest[(k[0], k[2])] = k[1]
                if k not in PHASED:
                    cu = LATEST_UNPHASED.get((k[0], k[2]))
                    if cu is None or (cu != k[1] and vcmp_newer(k[1], cu)):
                        LATEST_UNPHASED[(k[0], k[2])] = k[1]
    return idx, latest, names, warn, repo_lines


MAX_SNAPSHOTS = 20


DPKG_NEW = set()       # (package, version) seen as the NEW version of an install/upgrade


def dpkg_history(root):
    """{(package, version): earliest 'YYYYMMDDTHHMMSSZ' it was installed}, from the target's dpkg logs.
    A HINT only (the disk could lie): it just says which archive snapshot to look in. A forged date can
    only make a lookup fail; proof still comes from the signed snapshot index and the .deb hash."""
    out = {}
    logs = resolve(root, "/var/log")
    if not logs or not os.path.isdir(logs):
        return out
    for n in sorted(os.listdir(logs)):
        if not re.fullmatch(r"dpkg\.log(\.\d+)?(\.gz)?", n):
            continue
        lp = resolve(root, f"/var/log/{n}")
        try:
            if not lp or not is_regular(lp) or os.lstat(lp).st_size > 64 << 20:
                continue
            data = read_bytes(lp)
            if n.endswith(".gz"):
                d = zlib.decompressobj(16 + zlib.MAX_WBITS)
                data = d.decompress(data, 128 << 20)        # a gzip bomb stops at 128 MB
            text = data.decode(errors="replace")
        except Exception:
            continue
        for m in re.finditer(r"^(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d) (?:install|upgrade) "
                             r"([^\s:]+)(?::\S+)? (\S+) (\S+)$", text, re.M):
            stamp = "".join(m.group(1, 2, 3)) + "T" + "".join(m.group(4, 5, 6)) + "Z"
            try:
                time.strptime(stamp, "%Y%m%dT%H%M%SZ")          # a forged, impossible date is ignored
            except ValueError:
                continue
            DPKG_NEW.add((m.group(7), m.group(9)))
            # the new version was current when installed; the old one (upgraded away from) was still
            # published shortly before. Earliest sighting wins; "older" sightings never override real ones.
            for ver, st in ((m.group(9), stamp), (m.group(8), stamp)):
                if ver == "<none>":
                    continue
                k = (m.group(7), ver)
                if k not in out or st < out[k]:
                    out[k] = st
    return out


def _stamp_minus(stamp, days):
    t = calendar.timegm(time.strptime(stamp, "%Y%m%dT%H%M%SZ"))
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(t - days * 86400))


class Snapshots:
    """Ubuntu's snapshot archive: the -updates and -security pockets as they were at a moment in time,
    with Ubuntu's original signed indexes (checked with THIS stick's key). Older versions of packages
    that have since been updated can be verified this way. At most MAX_SNAPSHOTS different moments are
    fetched per run (each ~10-20 MB); whatever is beyond that is reported, never silently skipped."""

    def __init__(self, codename, arches, vcodename=None):
        self.codename, self.arches, self.cache, self.failed, self.skipped, self.bad = codename, arches, {}, [], 0, 0
        self.vcodename = vcodename or codename
        self.work = tempfile.mkdtemp(prefix="integrity-snap-")

    def index(self, stamp):
        if stamp in self.cache:
            return self.cache[stamp]
        if len(self.cache) - self.bad >= MAX_SNAPSHOTS or self.bad >= 5:
            self.skipped += 1; return {}
        w = os.path.join(self.work, stamp)
        for d in ("lists/partial", "cache/archives/partial"):
            os.makedirs(f"{w}/{d}", exist_ok=True)
        srcs = []
        for sn in PROFILE["snapshot"]:          # e.g. Debian: debian/{stamp} and debian-security/{stamp}
            opt = " " + sn["options"] if sn.get("options") else ""
            srcs.append(f"deb [signed-by={sn.get('keyring', PROFILE['keyring'])}{opt}] {sn['url'].format(stamp=stamp)} "
                        f"{sn['suite'].format(c=self.codename, v=self.vcodename)} {sn.get('components', PROFILE['components'])}\n")
        open(f"{w}/sources.list", "w").write("".join(srcs))
        bases = {}                              # index file -> its snapshot base url (several bases possible)
        open(f"{w}/status", "w").close()
        user = "root" if os.geteuid() == 0 else os.environ.get("USER", "nobody")
        opts = ["-o", f"Dir::Etc::sourcelist={w}/sources.list", "-o", "Dir::Etc::sourceparts=-",
                "-o", f"Dir::State::Lists={w}/lists", "-o", f"Dir::State::status={w}/status",
                "-o", f"Dir::Cache={w}/cache", "-o", "Dir::Etc::trustedparts=/nonexistent",
                "-o", "Dir::Etc::trusted=/nonexistent", "-o", "Dir::Etc::preferencesparts=-",
                "-o", f"APT::Sandbox::User={user}", "-o", "Debug::NoLocking=1", "-o", "Acquire::GzipIndexes=false",
                "-o", "Acquire::Languages=none", "-o", f"APT::Architectures={','.join(self.arches)}",
                "-o", "Acquire::IndexTargets::deb::DEP-11::DefaultEnabled=false",
                "-o", "Acquire::IndexTargets::deb::CNF::DefaultEnabled=false",
                "-o", "APT::Get::AllowUnauthenticated=false", "-o", "Acquire::AllowInsecureRepositories=false",
                "-o", "Acquire::AllowDowngradeToInsecureRepositories=false"]
        try:
            r = subprocess.run(["apt-get", "update", "-q"] + opts, capture_output=True, text=True, timeout=600)
            bad = [l for l in (r.stdout + r.stderr).splitlines() if l.startswith(("W:", "E:", "Err"))]
        except (OSError, subprocess.SubprocessError) as e:
            bad = [f"E: {type(e).__name__}"]
        idx = {}
        if bad:
            self.bad += 1
            self.failed.append(f"snapshot {stamp}: " + "; ".join(bad)[:300])
        else:
            it = subprocess.run(["apt-get", "indextargets"] + opts + ["--format", "$(FILENAME)|$(REPO_URI)",
                                 "Created-By: Packages"], capture_output=True, text=True)
            for line in it.stdout.splitlines():
                if "|" in line:
                    fn, uri = line.split("|", 1); bases[os.path.basename(fn)] = uri.rstrip("/")
            for lf in glob.glob(f"{w}/lists/*_Packages"):
                base = bases.get(os.path.basename(lf))
                if not base:
                    continue
                for d in _paragraphs(lf):
                    idx[(d.get("Package"), d.get("Version"), d.get("Architecture"))] = \
                        (base, d.get("Filename"), d.get("SHA256"), OFFICIAL())
        self.cache[stamp] = idx
        shutil.rmtree(f"{w}/lists", ignore_errors=True)
        return idx

    def find(self, pkg, ver, arch, stamp):
        """Signed source of exactly this version, looked up at the install time (and one day earlier)."""
        if not stamp:
            return None
        now = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        try:                                   # a forged, impossible date never crashes the check
            hour = stamp[:11] + "0000Z"
            hour = hour if hour == stamp else _stamp_minus(hour, -1 / 24)    # rounded UP to the hour: shared snapshots
            # just after the install; a day later (snapshots can lag a fresh security update); a day earlier
            cands = (hour, _stamp_minus(hour, -1), _stamp_minus(stamp, 1))
        except ValueError:
            return None
        for st in cands:
            if st > now:
                continue
            src = self.index(st).get((pkg, ver, arch))
            if src:
                return src
        return None

    def close(self):
        shutil.rmtree(self.work, ignore_errors=True)


def deb_file_hashes(deb):
    """{package path: sha256} of the regular files (and hard links) inside a downloaded, verified .deb."""
    out = {}
    p = subprocess.Popen(["dpkg-deb", "--fsys-tarfile", deb], stdout=subprocess.PIPE)
    with tarfile.open(fileobj=p.stdout, mode="r|") as tf:
        for m in tf:
            path = member_path(m.name)
            if path is None:
                continue
            if m.isreg():
                out[path] = sha256_stream(tf.extractfile(m))
            elif m.islnk() and member_path(m.linkname) in out:
                out[path] = out[member_path(m.linkname)]
    p.wait()
    return out


ARCHIVE = {"idx": {}, "snap": None, "history": {}, "codename": None, "arches": ["amd64"]}


def old_version_hashes(root, paths, as_of=None):
    """For files (e.g. in the initrd) that match no CURRENT package file: what the same path contained in
    the OLDER versions of the package that ships it now, from signed archives (current index or snapshot).
    Returns {physical path: {sha256: "package version"}}. Only versions your dpkg log says were installed;
    with as_of (e.g. when the initrd was built) only the version that was installed at that moment."""
    snap, hist, idx = ARCHIVE["snap"], ARCHIVE["history"], ARCHIVE["idx"]
    if snap is None:
        return {}
    want = {}
    for p in paths:
        for cand in (p, usrmerged(p)):
            if cand in FILE_PKG:
                want.setdefault(FILE_PKG[cand], set()).add(cand); break
    cache, out = ARCHIVE.setdefault("oldhash", {}), {}
    for pk, phys_paths in want.items():
        inst = ARCHIVE.get("installed", {}).get(pk)
        vers = sorted(((st, (n, v) in DPKG_NEW, v) for (n, v), st in hist.items() if n == pk
                       and (as_of is None or st <= as_of) and not (inst and v != inst and vcmp_newer(v, inst))))
        for ver in ([vers[-1][2]] if as_of and vers else [v for _, _, v in vers]):
            if (pk, ver) not in cache:
                cache[(pk, ver)] = {}
                src = None
                for arch in ARCHIVE["arches"] + ["all"]:
                    src = idx.get((pk, ver, arch))
                    if src and src[3] != OFFICIAL():     # third-party repos never vouch for the distro's own files
                        src = None
                    src = src or snap.find(pk, ver, arch, hist.get((pk, ver)))
                    if src:
                        break
                if src:
                    deb = os.path.join(snap.work, "old.deb")
                    if not download_deb(*src[:3], deb):
                        cache[(pk, ver)] = {usrmerged(k): h for k, h in deb_file_hashes(deb).items()}
                    if os.path.exists(deb):
                        os.remove(deb)
            for path in phys_paths:
                h = cache[(pk, ver)].get(path)
                if h:
                    out.setdefault(path, {})[h] = f"{pk} {ver}"
    return out


def download_deb(base, filename, want, deb):
    """Download a .deb; it must match the signed index. Returns None or an error string."""
    last = None
    for attempt in range(3):
        try:
            h = hashlib.sha256()
            with urllib.request.urlopen(f"{base}/{filename}", timeout=120) as r, open(deb, "wb") as f:
                for b in iter(lambda: r.read(1 << 20), b""):
                    h.update(b); f.write(b)
            if h.hexdigest() == want:
                return None
            last = "HASH MISMATCH"
        except (OSError, http.client.HTTPException) as e:
            last = f"{type(e).__name__}: {e}"
        time.sleep(3 * (attempt + 1))
    return last


def deb_control(deb):
    """{member name: bytes} of the control archive (md5sums, conffiles, maintainer scripts)."""
    out = {}
    p = subprocess.Popen(["dpkg-deb", "--ctrl-tarfile", deb], stdout=subprocess.PIPE)
    with tarfile.open(fileobj=p.stdout, mode="r|") as tf:
        for m in tf:
            if m.isreg():
                out[os.path.basename(m.name)] = tf.extractfile(m).read()
    p.wait()
    return out


def maint_script_path(root, pkg, s):
    """Where dpkg keeps this script: <pkg>:<arch>.<s> for Multi-Arch: same packages, else <pkg>.<s>."""
    first = f"/var/lib/dpkg/info/{pkg['name']}:{pkg['arch']}.{s}" if pkg.get("multiarch") == "same" \
        else f"/var/lib/dpkg/info/{pkg['name']}.{s}"
    other = f"/var/lib/dpkg/info/{pkg['name']}.{s}" if pkg.get("multiarch") == "same" \
        else f"/var/lib/dpkg/info/{pkg['name']}:{pkg['arch']}.{s}"
    return first if read_target(root, first, True) is not None or read_target(root, other, True) is None else other


def same_link_target(root, path, a, b):
    """Do link texts a and b, placed at `path`, lead to the same place (resolved physically)?"""
    d = os.path.dirname(path)
    if ".." in a.split("/") and a != b:                 # 'dir/../..' could pass through a writable folder
        return False
    return os.path.normpath(os.path.join(d, a)) == os.path.normpath(os.path.join(d, b))


LINK_HOP_NEVER = ("/tmp/", "/var/", "/run/", "/dev/", "/home/", "/root/", "/media/", "/mnt/", "/proc/", "/sys/", "/srv/")


def plain_link_text(t):
    """A link text whose meaning cannot be changed later by someone who can write a folder it passes:
    '..' only at the start (like ../lib/x), never after a name ('w/../..' walks through folder w,
    which, if writable, can later be swapped for a link)."""
    parts = [x for x in t.split("/") if x not in ("", ".")]
    return all(x != ".." for x in parts[next((i for i, x in enumerate(parts) if x != ".."), len(parts)):])


def judge_alternative(root, path, phys, disk):
    """A package link replaced by update-alternatives (path -> /etc/alternatives/NAME -> program).
    (True, description) only if every hop is the link itself, the alternatives link, usrmerge or a
    package-proven link, and the chain ends in a PROVEN package file (or folder)."""
    chain = []
    end = resolve(root, path, chain)
    er = rel(root, end) if end else None
    hops = dict(chain)
    extra = [(lp, t) for lp, t in chain if lp not in (phys, disk)]
    ok = phys in hops and disk in hops and end is not None and all(plain_link_text(t) for _, t in chain) and \
        (er in PROVEN or (os.path.isdir(end) and not os.path.islink(end) and er in PROVEN_DIRS)) and \
        all((lp in USRMERGE and t == USRMERGE[lp]) or PROVEN_LINKS.get(lp) == t for lp, t in extra)
    return (True, f"{path} -> {disk} -> {hops[disk]}") if ok else (False, er)


def parse_conffiles(text):
    """deb-conffiles(5): one per line, optional flags first, path last. 'remove-on-upgrade' entries are
    NOT shipped by the package (dpkg removes them), so they are not the package's config files."""
    out = set()
    for l in text.splitlines():
        tok = l.split()
        if tok and tok[-1].startswith("/") and "remove-on-upgrade" not in tok[:-1]:
            out.add(tok[-1])
    return out


def verify_package(root, work, pkg, src, diversions):
    base, filename, want, origin = src
    deb = os.path.join(work, f"{pkg['name']}_{pkg['arch']}_{abs(hash(filename))}.deb")
    res = {"pkg": pkg["name"], "origin": origin, "bad": [], "missing": [], "conf_changed": [], "ok": [], "links": [],
           "modes": [], "generated": [], "err": None, "other_members": 0, "redirects": [], "scripts": [],
           "alts": [], "conffiles": [], "dirs": [], "ctrlok": [], "dirmodes": [], "confmodes": []}
    try:
        err = download_deb(base, filename, want, deb)
        if err and err != "HASH MISMATCH" and origin != OFFICIAL():   # e.g. a vendor server refusing non-apt clients
            err = apt_download(pkg["name"], pkg["ver"], pkg["arch"], want, deb)
        if err:
            if err == "HASH MISMATCH":
                res["bad"].append("(the .deb itself did not match the signed index after 3 downloads)")
            else:
                res["err"] = err
            return res
        ctrl = deb_control(deb)                       # trusted: from the signed .deb, never from the disk
        declared = {"/" + l.split(None, 1)[1].strip().lstrip("/") for l in
                    ctrl.get("md5sums", b"").decode(errors="replace").splitlines() if " " in l.strip()} \
            if "md5sums" in ctrl else None
        conffiles = parse_conffiles(ctrl.get("conffiles", b"").decode(errors="replace"))
        res["conffiles"] = sorted(conffiles)
        for s in MAINT_SCRIPTS:                       # maintainer scripts run as root on every update
            mp = maint_script_path(root, pkg, s)
            on_disk = read_target(root, mp, True)
            if s in ctrl and on_disk != ctrl[s]:
                res["bad"].append(f"ctrl:{s} (maintainer script {'missing' if on_disk is None else 'differs'})")
            elif s not in ctrl and on_disk is not None:
                res["bad"].append(f"ctrl:{s} (maintainer script on disk, but not in the package)")
            elif s in ctrl:
                res["scripts"].append(mp); res["ctrlok"].append((mp, sha256_bytes(ctrl[s])))
        if "md5sums" in ctrl:
            mp = maint_script_path(root, pkg, "md5sums")
            if read_target(root, mp, True) == ctrl["md5sums"]:
                res["ctrlok"].append((mp, sha256_bytes(ctrl["md5sums"])))
        hashes = {}
        p = subprocess.Popen(["dpkg-deb", "--fsys-tarfile", deb], stdout=subprocess.PIPE)
        with tarfile.open(fileobj=p.stdout, mode="r|") as tf:
            for m in tf:
                path = member_path(m.name)
                if path is not None and m.isdir():
                    res["dirs"].append(usrmerged(path))
                    dreal = resolve(root, path)
                    if dreal and os.path.isdir(dreal) and not os.path.islink(dreal):
                        res["dirmodes"].append((rel(root, dreal), m.mode & 0o7777, m.uname, m.gname))
                if path is None or m.isdir():
                    continue
                d = diversions.get(path)
                tgt_path = d[0] if d and d[1] != pkg["name"] else path
                chain = []
                final = resolve_parent(root, tgt_path, chain)
                if m.issym():
                    disk = os.readlink(final) if final and os.path.islink(final) else None
                    if disk == m.linkname:
                        res["links"].append((rel(root, final), m.linkname))
                    elif disk is not None and same_link_target(root, path, disk, m.linkname):
                        res["links"].append((rel(root, final), disk))      # same target, written differently
                    elif disk is not None and disk.startswith("/etc/alternatives/") and "/" not in disk[18:]:
                        res["alts"].append((path, rel(root, final), disk))  # judged once every package is known
                    elif final and os.path.lexists(final):
                        res["bad"].append(f"{path} (symlink in package -> {m.linkname}; differs on disk)")
                    else:
                        res["missing"].append(path)
                    continue
                data = None
                if m.isreg():
                    if path in conffiles:
                        data = tf.extractfile(m).read(); want_f = sha256_bytes(data)
                    else:
                        want_f = sha256_stream(tf.extractfile(m))
                    hashes[path] = want_f
                elif m.islnk():
                    want_f = hashes.get(member_path(m.linkname))
                    if want_f is None:
                        res["bad"].append(f"{path} (hard link to an unknown member)"); continue
                else:
                    res["other_members"] += 1; continue
                if not final or not os.path.lexists(final):
                    if path in conffiles:
                        res["conf_changed"].append((tgt_path, "DELETED", (True, ["(the config file was deleted)"]
                                                    + ([f"(diverted: {path} -> {tgt_path})"] if tgt_path != path else []))))
                    else:
                        res["missing"].append(path)
                    continue
                if os.path.islink(final):
                    res["bad"].append(f"{path} (replaced by a symlink -> {os.readlink(final)})"); continue
                if not is_regular(final):
                    res["bad"].append(f"{path} (not a regular file on disk: {special_desc(os.lstat(final))})"); continue
                try:
                    got = sha256_path(final)
                except OSError as e:
                    res["missing"].append(f"{path} (unreadable: {e.strerror})"); continue
                phys = rel(root, final)
                if chain:
                    res["redirects"].append((path, phys, chain))
                if got == want_f:
                    res["ok"].append((phys, got)); res["modes"].append((phys, m.mode & 0o7777, m.uname, m.gname))
                elif path in conffiles:
                    fu, dl = text_diff(data, read_bytes(final))
                    res["modes"].append((rel(root, final), m.mode & 0o7777, m.uname, m.gname))
                    res["confmodes"].append(rel(root, final))
                    res["conf_changed"].append((rel(root, final), got, (fu, ([f"(diverted: {path} -> {rel(root, final)})"]
                                                if rel(root, final) != path else []) + dl)))
                elif declared is not None and path not in declared:
                    res["generated"].append((path, got, final))
                else:
                    res["bad"].append(path)
        p.wait()
    except Exception as e:
        res["err"] = f"{type(e).__name__}: {e}"
    finally:
        if os.path.exists(deb):
            os.remove(deb)
    return res


def live_codename():
    return release_codes(open("/etc/os-release").read())


def check_official(rep, root, limit=None, only_pkgs=None):
    pkgs = parse_status(root)
    cfgonly = [p for p in pkgs if p["state"] == "config-files"]
    pkgs = [p for p in pkgs if p["state"] != "config-files"]
    PKG_VERSIONS.clear(); PKG_VERSIONS.update({f"{p['name']}:{p['arch']}": p["ver"] for p in pkgs})
    if only_pkgs:
        pkgs = [p for p in pkgs if p["name"] in only_pkgs]
    if limit:
        pkgs = pkgs[:limit]
    codes, lcodes = release_codes(read_target(root, "/etc/os-release") or ""), live_codename()
    codename, vcodename = codes
    if not codename or codes != lcodes:
        rep.add("Official package hashes", "FAIL", f"the target says release '{'/'.join(map(str, codes))}', this USB is "
                f"'{'/'.join(map(str, lcodes))}': cannot verify (rebuild the USB for that release; os-release may "
                f"also be forged)"); return
    arches = sorted({p["arch"] for p in pkgs if p["arch"] not in ("all", "")}) or ["amd64"]
    work = tempfile.mkdtemp(prefix="integrity-apt-")
    print(f"  fetching signed package indexes for {codename} ({', '.join(arches)}) ...", flush=True)
    idx, latest, ubuntu_names, warn, repo_lines = apt_index(root, work, arches, codename, vcodename)
    if not idx:
        rep.add("Official package hashes", "SKIP", "could not fetch package indexes (no internet?)", warn, code="offline")
        shutil.rmtree(work, ignore_errors=True); return
    verdicts, todo, unavailable, third, states = [], [], [], [], []
    history = dpkg_history(root)
    snap = Snapshots(codename, arches, vcodename)
    ARCHIVE.update(idx=idx, snap=snap, history=history, codename=codename, arches=arches,
                   installed={p["name"]: p["ver"] for p in pkgs})
    from_snapshot = []
    for p in pkgs:
        if p["state"] != "installed":
            states.append(f"{p['name']} {p['ver']}: dpkg state '{p['state']}' (unfinished install/removal)")
        src = idx.get((p["name"], p["ver"], p["arch"]))
        if not src and not esm_version(p["ver"]) and (p["name"], p["arch"]) in latest:
            src = snap.find(p["name"], p["ver"], p["arch"], history.get((p["name"], p["ver"])))
            if src:
                from_snapshot.append(f"{p['name']} {p['ver']} (signed snapshot {src[0].rsplit('/', 1)[-1]})")
        if not src:
            unavailable.append(p); continue
        if src[3] != OFFICIAL():
            v = EXC.judge(f"3p:{p['name']}", f"{p['ver']}|{src[3]}"); verdicts.append(v)
            clash = " - ALSO AN UBUNTU PACKAGE NAME (replaced by a third-party build)" if p["name"] in ubuntu_names else ""
            third.append(f"{p['name']} {p['ver']} from {src[3]}{clash} - {v}")
        todo.append((p, src))
    diversions, div_hash = parse_diversions(root)
    print(f"  verifying {len(todo)} packages against signed indexes ({len(unavailable)} not available) ...", flush=True)
    results, done = [], 0
    with ThreadPoolExecutor(4) as ex:
        futs = {ex.submit(verify_package, root, work, p, s, diversions): p for p, s in todo}
        for f in as_completed(futs):
            res = f.result(); res["pkgobj"] = futs[f]; results.append(res); done += 1
            if done % 100 == 0:
                print(f"    {done}/{len(todo)}", flush=True)
    for r in results:
        for phys, ln in r["links"]:
            PROVEN_LINKS[phys] = ln
    alt_lines = []
    for r in results:   # a package file reached through an unexpected symlinked folder is not proven
        for path, phys, chain in r["redirects"]:
            okc = all((lp in USRMERGE and txt == USRMERGE[lp]) or PROVEN_LINKS.get(lp) == txt for lp, txt in chain)
            if not okc:
                r["ok"] = [(ph, h) for ph, h in r["ok"] if ph != phys]
                r["bad"].append(f"{path} (reached through an unexpected symlinked folder: "
                                + ", ".join(f"{lp} -> {txt}" for lp, txt in chain) + ")")
    for r in results:
        for phys, h in r["ok"]:
            PROVEN[phys] = h; FILE_PKG[phys] = r["pkg"]
        for phys, md, un, gn in r["modes"]:
            PKG_MODE[phys] = md; PKG_OWNER[phys] = (un, gn)
        for phys, md, un, gn in r["dirmodes"]:
            PKG_DIRMODE.setdefault(phys, set()).add((md, un, gn))
            PKG_DIR_PKGS.setdefault(phys, set()).add(r["pkg"])
        PKG_CONFMODE.update(r["confmodes"])
        VERIFIED_SCRIPTS.update(r["scripts"])
        OWNER_IDS.update(_ids(root)) if not OWNER_IDS else None
        for mp, h in r["ctrlok"]:          # package records identical to the signed .deb's control files
            PROVEN[mp] = h
        if not r["err"]:
            seen = {ph for ph, _ in r["ok"]} | {c[0] for c in r["conf_changed"]}
            CONF_PATHS.update(c for c in r["conffiles"] if c in seen)
        PROVEN_DIRS.update(r["dirs"])
    # update-alternatives: the package's link was replaced by one through /etc/alternatives/NAME. Accepted
    # only if the whole chain ends in a PROVEN package file (or folder) - otherwise it is a difference.
    for r in results:
        for path, phys, disk in r["alts"]:
            ok, info = judge_alternative(root, path, phys, disk)
            if ok:
                PROVEN_LINKS[phys] = disk; alt_lines.append(info)
            else:
                r["bad"].append(f"{path} (alternatives link {disk} does not end in a proven package file: {info})")
    bad = [f"{r['pkg']} [{r['origin']}]: {x}" for r in results for x in r["bad"]]
    errs = [f"{r['pkg']}: {r['err']}" for r in results if r["err"]]
    missing = [f"{r['pkg']}: {x}" for r in results for x in r["missing"]]
    conf, conf_unapproved = [], []
    for r in results:
        for path, got, (functional, dl) in r["conf_changed"]:
            v = EXC.judge(f"conf:{path}", got); verdicts.append(v)
            conf.append(f"{path} [{r['pkg']}] - {'settings changed' if functional else 'only comments/blank lines changed'} - {v}")
            if not v.startswith("approved"):
                conf += [f"      {l}" for l in dl]; conf_unapproved.append([r["pkg"], path])
    gen = []
    for r in results:
        for path, got, real in r["generated"]:
            how = rebuild_generated(root, path, real)
            if how:
                PROVEN[rel(root, real)] = got; gen.append(f"{path} [{r['pkg']}] - PROVEN: {how}")
            else:
                v = EXC.judge(f"gen:{path}", got); verdicts.append(v)
                gen.append(f"{path} [{r['pkg']}] - could not rebuild - {v}" + small_content(real))
    unv = []
    for p in unavailable + cfgonly:
        lst = read_target(root, f"/var/lib/dpkg/info/{p['name']}.list") or \
            read_target(root, f"/var/lib/dpkg/info/{p['name']}:{p['arch']}.list") or ""
        h = hashlib.sha256(p["ver"].encode())
        for f in sorted(lst.splitlines()):
            fr = resolve_parent(root, f)
            if fr and is_regular(fr):
                h.update(f.encode() + sha256_path(fr).encode())
        for s in MAINT_SCRIPTS:
            sc = read_target(root, maint_script_path(root, p, s), True)
            if sc is not None:
                h.update(s.encode() + sha256_bytes(sc).encode())
        v = EXC.judge(f"pkg:{p['name']}", h.hexdigest()); verdicts.append(v)
        lv = latest.get((p["name"], p["arch"]))
        if p["state"] == "config-files":
            why = "removed, config files and scripts remain (sudo apt purge " + p["name"] + " removes them)"
        elif esm_version(p["ver"]):
            why = PROFILE.get("esm_note") or "extended-support version the stick cannot fetch"
        elif lv and vcmp_newer(lv, p["ver"]):
            why = f"a newer version ({lv}) is available: update it"
        else:
            why = "this version is not in any checked archive (local .deb, or a repository not approved yet)"
        unv.append(f"{p['name']} {p['ver']} - {why} - files and scripts NOT verified against any signature - {v}")
    outdated, phased_info = [], []
    for r in results:
        pk = r["pkgobj"]
        lv = latest.get((pk["name"], pk["arch"]))
        lu = LATEST_UNPHASED.get((pk["name"], pk["arch"]))
        if r["origin"] == OFFICIAL() and lu and lu != pk["ver"] and vcmp_newer(lu, pk["ver"]):
            outdated.append(f"{pk['name']} {pk['ver']} -> {lu} available (older signed version installed)")
        elif r["origin"] == OFFICIAL() and lv and lv != pk["ver"] and vcmp_newer(lv, pk["ver"]):
            if (pk["name"], lv, pk["arch"]) in PHASED or (pk["name"], lv, "all") in PHASED:
                phased_info.append(f"{pk['name']} {pk['ver']} -> {lv} (held by Ubuntu's gradual rollout: apt installs it later)")
            else:
                outdated.append(f"{pk['name']} {pk['ver']} -> {lv} available (older signed version installed)")
    perm_lines, perm_fail = [], False
    # Files (proven ones and edited config files) and folders the packages ship: mode AND owner.
    todo = [(ph, {(md, *PKG_OWNER.get(ph, (None, None)))}, False) for ph, md in sorted(PKG_MODE.items())
            if ph in PROVEN or ph in PKG_CONFMODE] + [(ph, w, True) for ph, w in sorted(PKG_DIRMODE.items())]
    for ph, wants, is_dir in todo:
        try:
            st_ = os.lstat(tpath(root, ph))
        except OSError:
            continue
        if is_dir != stat.S_ISDIR(st_.st_mode):
            continue                                   # replaced files/folders are reported by the hash checks
        mode_ = st_.st_mode & 0o7777
        # a folder only matters when it became MORE open or changed owner (tightened ones are harmless)
        if any((mode_ & ~md == 0 if is_dir else mode_ == md) and (un is None or owner_ok(ph, st_.st_uid, st_.st_gid, (un, gn)))
               for md, un, gn in wants):
            continue
        if _mode_source(root, ph, mode_, st_.st_uid, st_.st_gid) or \
                (is_dir and (_tmpfiles_source(root, ph, mode_, st_.st_uid, st_.st_gid)
                             or _dir_script_source(root, ph, mode_, st_.st_uid, st_.st_gid, wants))):
            continue                                   # set by statoverride / verified script / verified tmpfiles.d rule
        # newly writable by everyone (a sticky folder like /tmp excepted): anyone could replace what is inside
        opened = bool(mode_ & 0o002) and not all(md & 0o002 for md, _, _ in wants) and not (is_dir and mode_ & 0o1000)
        v = EXC.judge(f"perm:{ph}", f"{oct(mode_)}|{st_.st_uid}|{st_.st_gid}"); verdicts.append(v)
        if opened:
            perm_fail = True
        if not v.startswith("approved") or opened:
            ships = ", ".join(f"{oct(md)} {un or '?'}:{gn or '?'}" for md, un, gn in sorted(wants, key=str))
            perm_lines.append(f"{ph}{'/' if is_dir else ''}: mode {oct(mode_)} owner {st_.st_uid}:{st_.st_gid} - the "
                              f"package ships {ships}" + (" - WRITABLE BY EVERYONE (FAIL)" if opened else "") + f" - {v}")
    if phased_info:
        lines_phased = [f"--- information: updates still in Ubuntu's phased rollout ({len(phased_info)})"] + phased_info
    else:
        lines_phased = []
    if alt_lines:
        v = EXC.judge("alternatives", sha256_bytes("\n".join(sorted(alt_lines)).encode())); verdicts.append(v)
        alt_lines = [f"(the choice of program behind each link is pinned) - {v}"] + sorted(alt_lines)
    div_lines = []
    if diversions:
        v = EXC.judge("diversions", div_hash); verdicts.append(v)
        div_lines = [f"--- dpkg diversions ({len(diversions)}) - {v}"] + \
                    [f"   {a} -> {b[0]} (by {b[1]})" for a, b in sorted(diversions.items())]
    nfiles = sum(len(r["ok"]) for r in results)
    other = sum(r["other_members"] for r in results)
    lines = []
    for title, lst in (("FILES THAT DIFFER FROM THE SIGNED PACKAGE", bad), ("packages that could not be checked", errs),
                       ("package files missing on disk", missing), ("apt warnings", warn),
                       ("third-party repositories", repo_lines),
                       ("packages verified only with a third-party key", third),
                       ("packages in an unfinished dpkg state", states),
                       ("outdated: security/bug-fix updates missing", outdated),
                       ("config files edited after install (diff vs the package original, shown until approved)", conf),
                       ("files the package builds at install time", gen), ("packages that cannot be verified", unv),
                       ("links managed by update-alternatives (end in proven package files)", alt_lines),
                       ("older installed versions verified from Ubuntu's signed snapshot archive", from_snapshot)):
        if lst:
            lines += [f"--- {title} ({len(lst)})"] + lst
    if snap.failed or snap.skipped:
        lines += ["--- snapshot archive problems"] + snap.failed + \
                 ([f"{snap.skipped} more snapshot lookups skipped (limit {MAX_SNAPSHOTS} per run)"] if snap.skipped else [])
    lines += div_lines + lines_phased + \
        ([f"--- permissions or owner differ from the package ({len(perm_lines)})"] + perm_lines if perm_lines else [])
    if other:
        lines.append(f"--- note: {other} special package members (devices/fifos) not compared")
    status = "FAIL" if bad or perm_fail else ("WARN" if errs or missing or warn or states or outdated or
                                              Exceptions.pending(verdicts) else "OK")
    full = {"complete": not limit and not only_pkgs, "incomplete_reasons": (["download/archive errors"] if errs else [])
            # older installed versions that could not be fetched from the snapshot archive stay UNVERIFIED:
            # never approvable as if they had been checked (e.g. while Ubuntu's snapshot server is down)
            + (["snapshot archive errors: some installed versions could not be verified"] if snap.failed or snap.skipped else [])
            + (["apt warnings"] if warn else []), "bad": [], "missing": [], "conf_unapproved": conf_unapproved,
            "origins": {r["pkg"]: r["origin"] for r in results}, "versions": dict(PKG_VERSIONS)}
    # only packages whose files were verified this run count as "installed versions" (a made-up status entry
    # cannot pretend an update happened)
    okpk = {r["pkg"] for r in results if not r["err"]}
    PKG_DROPPED.clear()
    PKG_DROPPED.update(k for k in PKG_VERSIONS if k.split(":")[0] not in okpk)
    UNVERIFIED_PKGS.clear()
    UNVERIFIED_PKGS.update({p["name"]: p["ver"] for p in unavailable})
    byname = {k.split(":")[0]: v for k, v in PKG_VERSIONS.items()}
    UNVERIFIED_PKGS.update({r["pkg"]: byname.get(r["pkg"], "?") for r in results if r["err"]})
    for k in [k for k in PKG_VERSIONS if k.split(":")[0] not in okpk]:
        del PKG_VERSIONS[k]
    full["versions"] = dict(PKG_VERSIONS)
    full["unverified_installed"] = sorted(PKG_DROPPED)
    for r in results:
        for x in r["bad"]:
            if not x.startswith("(the .deb"):
                full["bad"].append([r["pkg"], x.split(" (")[0]])
        for x in r["missing"]:
            if " (" not in x:
                full["missing"].append([r["pkg"], x])
    rep.add("Official package hashes", status,
            f"{nfiles} files in {len(results)} packages match; {len(bad)} differ; "
            f"{sum(len(r['conf_changed']) for r in results)} config files edited; {len(unv)} not verifiable",
            lines, full)
    shutil.rmtree(work, ignore_errors=True)


# ================================================================ generated files: rebuild, never trust

def rebuild_generated(root, path, real):
    m = re.match(r"^/var/lib/aspell/(.+)\.rws$", path)
    if m and shutil.which("aspell") and shutil.which("precat"):
        wl = resolve(root, f"/usr/share/aspell/{m.group(1)}.cwl.gz")
        datadir = resolve(root, "/usr/lib/aspell")
        if not wl or not is_regular(wl) or rel(root, wl) not in PROVEN:
            return None
        lang = re.split(r"[-_]", m.group(1))[0]
        with tempfile.TemporaryDirectory() as t:
            out = os.path.join(t, "x.rws")
            z = subprocess.Popen(["zcat", wl], stdout=subprocess.PIPE)
            pc = subprocess.Popen(["precat"], stdin=z.stdout, stdout=subprocess.PIPE)
            z.stdout.close()
            subprocess.run(["aspell", "--per-conf=/dev/null", f"--local-data-dir={datadir}", f"--lang={lang}",
                            "create", "master", out], stdin=pc.stdout, capture_output=True)
            pc.stdout.close(); z.wait(); pc.wait()
            if os.path.exists(out) and sha256_path(out) == sha256_path(real):
                return "rebuilt from the verified word list, byte-identical"
    return None


CODE_ATTRS = ("co_code", "co_names", "co_varnames", "co_freevars", "co_cellvars", "co_name", "co_qualname",
              "co_filename", "co_firstlineno", "co_argcount", "co_posonlyargcount", "co_kwonlyargcount",
              "co_nlocals", "co_stacksize", "co_flags", "co_linetable", "co_exceptiontable")


def code_eq(a, b):
    """Compare code objects field by field, recursively (== alone ignores e.g. co_stacksize)."""
    if type(a) is not type(b):
        return False
    if hasattr(a, "co_code"):
        if any(getattr(a, k, None) != getattr(b, k, None) for k in CODE_ATTRS):
            return False
        return len(a.co_consts) == len(b.co_consts) and all(code_eq(x, y) for x, y in zip(a.co_consts, b.co_consts))
    if isinstance(a, (tuple, frozenset)):
        sa, sb = (list(a), list(b)) if isinstance(a, tuple) else (sorted(map(repr, a)), sorted(map(repr, b)))
        return len(sa) == len(sb) and all(code_eq(x, y) if isinstance(a, tuple) else x == y for x, y in zip(sa, sb))
    return a == b and repr(a) == repr(b)


def check_pycache(rep, root):
    """Every .pyc must equal what the LIVE Python compiles from a proven source file."""
    if not PROVEN:
        rep.add("Python bytecode (.pyc)", "SKIP", "needs the official check in the same run"); return
    ok, bad, verdicts, lines = 0, [], [], []
    pr_pyc = Progress("bytecode files compared")
    for top in ("/usr", "/opt"):
        base = resolve(root, top)
        if not base or not os.path.isdir(base):
            continue
        for d, dirs, files in os.walk(base):
            if os.path.basename(d) != "__pycache__":
                continue
            for n in files:
                pr_pyc.tick()
                f = os.path.join(d, n)
                frel = rel(root, f)
                st = os.lstat(f)
                if not stat.S_ISREG(st.st_mode):
                    v = EXC.judge(f"pyc:{frel}", f"special:{st.st_mode}"); verdicts.append(v)
                    lines.append(f"{frel}: not a regular file - {v}"); continue
                data = read_bytes(f)
                parts = n.split(".")
                src = os.path.join(os.path.dirname(d), parts[0] + ".py")
                srel = rel(root, src)
                if not n.endswith(".pyc") or not is_regular(src) or srel not in PROVEN:
                    v = EXC.judge(f"pyc:{frel}", sha256_bytes(data)); verdicts.append(v)
                    if not v.startswith("approved"):
                        lines.append(f"{frel}: source not proven ({srel}) - {v}")
                    continue
                if data[:4] != importlib.util.MAGIC_NUMBER:
                    v = EXC.judge(f"pyc:{frel}", sha256_bytes(data)); verdicts.append(v)
                    if not v.startswith("approved"):
                        lines.append(f"{frel}: built by another Python version, cannot compare - {v}")
                    continue
                opt = 2 if "opt-2" in parts else (1 if "opt-1" in parts else 0)
                try:
                    code = marshal.loads(data[16:])
                    # compiled through an equivalent path (e.g. .../x86_64-linux-gnu/../../share/...): same source
                    fname = code.co_filename if os.path.normpath(code.co_filename) == srel else srel
                    with warnings.catch_warnings():
                        warnings.simplefilter("ignore")
                        same = code_eq(code, compile(read_bytes(src), fname, "exec", dont_inherit=True, optimize=opt))
                except Exception:
                    same = False
                if same:
                    ok += 1; PROVEN[frel] = sha256_bytes(data)
                else:
                    bad.append(f"{frel} does NOT match its verified source {srel}")
    status = "FAIL" if bad else ("WARN" if Exceptions.pending(verdicts) else "OK")
    rep.add("Python bytecode (.pyc)", status, f"{ok} proven by recompiling; {len(bad)} differ; "
            f"{len(verdicts)} could not be compared", bad + lines)


MODULE_CACHES = re.compile(r"^/usr/lib/[^/]+/(gdk-pixbuf-2\.0/[^/]+/loaders\.cache|gio/modules/giomodule\.cache"
                           r"|gtk-[234]\.0/[^/]+/immodules\.cache)$")


def _rebuild_mime(root):
    src = resolve(root, "/usr/share/mime/packages")
    if not src or not os.path.isdir(src) or not shutil.which("update-mime-database"):
        return {}
    if any(rel(root, os.path.join(src, n)) not in PROVEN for n in os.listdir(src)):
        return {}
    out = {}
    with tempfile.TemporaryDirectory() as t:
        os.makedirs(os.path.join(t, "mime/packages"))
        for n in os.listdir(src):
            open(os.path.join(t, "mime/packages", n), "wb").write(read_bytes(os.path.join(src, n)))
        subprocess.run(["update-mime-database", os.path.join(t, "mime")], capture_output=True,
                       env={"PATH": "/usr/bin:/bin", "PKGSYSTEM_ENABLE_FSYNC": "0"})
        for d, _, fs in os.walk(os.path.join(t, "mime")):
            for n in fs:
                p = os.path.join(d, n)
                out["/usr/share/" + os.path.relpath(p, t)] = sha256_path(p)
    return out


def _rebuild_schemas(root):
    src = resolve(root, "/usr/share/glib-2.0/schemas")
    if not src or not os.path.isdir(src) or not shutil.which("glib-compile-schemas"):
        return {}
    xml = [n for n in os.listdir(src) if n.endswith((".xml", ".override"))]
    if any(rel(root, os.path.join(src, n)) not in PROVEN for n in xml):
        return {}
    with tempfile.TemporaryDirectory() as t:
        for n in xml:
            open(os.path.join(t, n), "wb").write(read_bytes(os.path.join(src, n)))
        subprocess.run(["glib-compile-schemas", t], capture_output=True)
        g = os.path.join(t, "gschemas.compiled")
        return {"/usr/share/glib-2.0/schemas/gschemas.compiled": sha256_path(g)} if os.path.exists(g) else {}


def _rebuild_depmod(root):
    out = {}
    mods = resolve(root, "/usr/lib/modules")
    if not shutil.which("depmod") or not mods or not os.path.isdir(mods):
        return out
    for kver in os.listdir(mods):
        with tempfile.TemporaryDirectory() as t:
            subprocess.run(["depmod", "-b", root, "-o", t, kver], capture_output=True)
            for d, _, fs in os.walk(t):
                for n in fs:
                    p = os.path.join(d, n)
                    rp = "/" + os.path.relpath(p, t)
                    out[rp if rp.startswith("/usr/") else "/usr" + rp] = sha256_path(p)
    return out


def _module_cache_ok(root, f):
    """Every line that is only a quoted string is a module path: all must be proven, absolute, no '..'."""
    paths = [m.group(1) for m in re.finditer(r'^\s*"([^"]*)"\s*$', read_bytes(f).decode(errors="replace"), re.M)]
    if not paths:
        return False
    for p in paths:
        if not p.startswith("/") or "/../" in p + "/" or "/./" in p + "/":
            return False
        r = resolve(root, p)
        if not r or rel(root, r) not in PROVEN:
            return False
    return True


HARDLINK_NEVER = ("/usr/local/", "/etc/", "/boot/")   # a hard link here is always shown on its own


def check_unowned(rep, root):
    """Every file and symlink under /usr and /boot (and the security-relevant parts of /etc, and
    every dpkg maintainer script) must be proven (package, rebuild) or shown and approved."""
    if not PROVEN:
        rep.add("Files not from any verified package", "SKIP", "needs the official check in the same run"); return
    rebuilt = {}
    for fn in (_rebuild_mime, _rebuild_schemas, _rebuild_depmod):
        try:
            rebuilt.update(fn(root))
        except Exception as e:
            rep.add(f"Rebuild ({fn.__name__[1:]})", "WARN", f"could not rebuild: {e}")
    by_hash = {}
    for p, h in PROVEN.items():
        by_hash.setdefault(h, set()).add(os.path.basename(p))
    walked = ("/usr/", "/boot/")
    groups, verdicts, plain_links, n = {}, [], [], {"rebuilt": 0, "grub copies": 0, "module caches": 0,
                                                     "hard links of proven files": 0}
    inodes, hard_links = {}, []

    def proven_inodes():                     # (device, inode) of every proven file that has hard links
        if not inodes:
            inodes["built"] = True
            for pp in PROVEN:
                try:
                    st_ = os.lstat(tpath(root, pp))
                except OSError:
                    continue
                if stat.S_ISREG(st_.st_mode) and st_.st_nlink > 1:
                    inodes[(st_.st_dev, st_.st_ino)] = pp
        return inodes

    def flag(p, key, digest, desc):
        v = EXC.judge(key, digest); verdicts.append(v)
        if not v.startswith("approved"):
            groups.setdefault(os.path.dirname(p), []).append(f"{p} - {desc} - {v}")

    def visit_link(p, f):
        txt = os.readlink(f)
        if PROVEN_LINKS.get(p) == txt:
            return
        chain = []
        final = resolve(root, p, chain)
        fr = rel(root, final) if final else None
        if not all(plain_link_text(t) for _, t in chain):
            flag(p, f"link:{p}", txt, "symlink whose path walks back ('..') through another folder: "
                 + " ; ".join(f"{_printable(a)} -> {_printable(b)}" for a, b in chain)); return
        # a hop in a place that is different at runtime (tmpfs /tmp, /run) or writable by users (/var/tmp,
        # /home, ...) means the running system may follow it somewhere else entirely
        if any(a.startswith(LINK_HOP_NEVER) or a.split("/")[1:2] in (["tmp"], ["run"], ["dev"], ["home"])
               for a, _ in chain[1:]):
            flag(p, f"link:{p}", txt, "symlink that passes through a link in a temporary or user-writable place: "
                 + " ; ".join(f"{_printable(a)} -> {_printable(b)}" for a, b in chain)); return
        if fr and (fr in PROVEN or (os.path.isdir(final) and fr.startswith(walked)) or fr == "/usr" or fr == "/boot"):
            plain_links.append(f"{p} -> {txt}")      # resolves to something proven/walked: listed as one pinned set
        else:
            flag(p, f"link:{p}", txt, f"symlink -> {txt} (target {fr or 'missing'} not proven)")

    pr_un = Progress("files looked at")

    def visit_file(p, f, n_):
        pr_un.tick()
        st = os.lstat(f)
        if not stat.S_ISREG(st.st_mode):
            flag(p, f"special:{p}", f"{st.st_mode}|{st.st_rdev}", special_desc(st)); return
        if p in PROVEN or p in CONF_PATHS:
            return
        if n_.endswith(".pyc") and os.path.basename(os.path.dirname(p)) == "__pycache__" and p.startswith(("/usr/", "/opt/")):
            return                                   # .pyc under /usr and /opt: judged by the bytecode check
        src_ = proven_inodes().get((st.st_dev, st.st_ino)) if st.st_nlink > 1 else None
        if src_ and not p.startswith(HARDLINK_NEVER) and not any(p == e or p.startswith(e + "/") for e in ETC_SECURITY):
            hard_links.append(f"{p} = hard link of {src_}")    # e.g. CUPS backend-available/usb -> backend/usb
            n["hard links of proven files"] += 1; return
        h = sha256_path(f)
        if rebuilt.get(p) == h:
            PROVEN[p] = h; n["rebuilt"] += 1; return
        if p.startswith("/boot/grub/") and n_ in by_hash.get(h, ()):
            n["grub copies"] += 1; return
        if MODULE_CACHES.match(p) and _module_cache_ok(root, f):
            n["module caches"] += 1; return
        flag(p, f"unowned:{p}", h, "not from a verified package" + small_content(f, 200))

    tops = ["/usr", "/boot"] + ETC_SECURITY
    for top in tops:
        tl = resolve_parent(root, top)
        if not tl or not os.path.lexists(tl):
            continue
        if os.path.islink(tl):
            visit_link(top, tl); continue
        if not os.path.isdir(tl):
            visit_file(top, tl, os.path.basename(tl)); continue
        for d, dirs, files in os.walk(tl):
            r = rel(root, d).rstrip("/")
            if r == "/boot/efi" or r.startswith("/boot/efi/"):
                dirs[:] = []; continue
            for x in [x for x in dirs if os.path.islink(os.path.join(d, x))]:
                visit_link(f"{r}/{x}", os.path.join(d, x))
            for x in files:
                f, p = os.path.join(d, x), f"{r}/{x}"
                if d == tl and r == "/boot" and x.startswith("initrd.img-") and is_regular(f):
                    continue          # regular images directly in /boot: the initrd check handles them
                if os.path.islink(f):
                    visit_link(p, f)
                else:
                    visit_file(p, f, x)
    info = resolve(root, "/var/lib/dpkg/info")
    if info and os.path.isdir(info):
        for x in sorted(os.listdir(info)):
            p = f"/var/lib/dpkg/info/{x}"
            if x.rsplit(".", 1)[-1] in MAINT_SCRIPTS and p not in VERIFIED_SCRIPTS:
                f = os.path.join(info, x)
                if is_regular(f):
                    flag(p, f"script:{p}", sha256_path(f), "maintainer script not verified against a package")
    rc = resolve_parent(root, "/etc/resolv.conf")
    if rc and os.path.lexists(rc):
        dig = "link:" + os.readlink(rc) if os.path.islink(rc) else ("file:" + sha256_path(rc) if is_regular(rc) else "special")
        if dig != "link:../run/systemd/resolve/stub-resolv.conf":
            flag("/etc/resolv.conf", "resolv.conf", dig, f"not the standard systemd-resolved link ({dig[:80]})")
    lines = []
    if plain_links:
        v = EXC.judge("links", json.dumps(sorted(plain_links))); verdicts.append(v)
        lines.append(f"--- symlinks not shipped by a package that point to proven files/folders ({len(plain_links)}) - {v}")
        if v.startswith("NEW"):
            lines += [f"  {x}" for x in sorted(plain_links)]
        elif v.startswith("CHANGED"):
            lines += [f"  {x}" for x in list_diff(EXC.approved.get("links"), plain_links)]
    if hard_links:
        v = EXC.judge("hardlinks", json.dumps(sorted(hard_links))); verdicts.append(v)
        lines.append(f"--- hard links of proven files at other places ({len(hard_links)}) - {v}")
        if v.startswith("NEW"):
            lines += [f"  {x}" for x in sorted(hard_links)]
        elif v.startswith("CHANGED"):
            lines += [f"  {x}" for x in list_diff(EXC.approved.get("hardlinks"), hard_links)]
    for g in sorted(groups):
        lines.append(f"--- {g} ({len(groups[g])})"); lines += [f"  {x}" for x in groups[g]]
    pending = sum(len(v) for v in groups.values())
    rep.add("Files not from any verified package", "WARN" if Exceptions.pending(verdicts) else "OK",
            f"{pending} unproven items need review; " + ", ".join(f"{v} {k}" for k, v in n.items()), lines)


LDCACHE_LINE = re.compile(r"^\t\S+ \([^()\n]*\)(?:, OS ABI: [^=\n]*)? => (/\S+)$")


def ldcache_entries(cache):
    """(library paths, odd lines) of an ld.so.cache, as ldconfig -p prints it. ldconfig does not escape
    anything, so a path with a space, a newline or '..' would be read wrongly by a loose parser
    (ld.so opens the WHOLE string): every line must have the exact normal shape, and every path must
    be plain (absolute, normalized). Anything else is returned as odd - never silently skipped."""
    r = subprocess.run(["ldconfig", "-p", "-C", cache], capture_output=True, text=True, errors="replace")
    return parse_ldconfig(r.stdout)


def parse_ldconfig(out):
    lines = out.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    paths, odd = set(), []
    for n, l in enumerate(lines):
        if (n == 0 and re.fullmatch(r"\d+ libs found in cache `[^`]*'", l)) or \
                (n == len(lines) - 1 and l.startswith("Cache generated by: ")):
            continue
        m = LDCACHE_LINE.match(l)
        if m and os.path.normpath(m.group(1)) == m.group(1):
            paths.add(m.group(1))
        else:
            odd.append(l)
    return sorted(paths), odd


ADMIN_GROUPS = ("root", "sudo", "adm", "shadow", "disk", "lxd", "docker", "libvirt", "wheel", "admin", "systemd-journal")


def check_accounts(rep, root):
    """Who can log in and who is an administrator, from the disk's passwd/group/shadow. Password hashes
    are never read into the report: only whether a password is set. A second uid/gid 0, a duplicate
    name or id, a password hash inside passwd or an empty password = FAIL. Everything else is pinned
    as one list when you accept; any later change is shown line by line."""
    pw, gr = read_target(root, "/etc/passwd"), read_target(root, "/etc/group")
    if pw is None or gr is None:
        rep.add("Accounts (passwd / group / shadow)", "FAIL", "/etc/passwd or /etc/group is missing or not a plain file"); return
    sh = {}
    for line in (read_target(root, "/etc/shadow") or "").splitlines():
        f = line.split(":")
        if len(f) > 1:
            sh.setdefault(f[0], f[1])
    bad, items, seen_n, seen_u, primary = [], [], set(), {}, []
    for line in pw.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        f = line.split(":")
        if len(f) != 7 or not f[2].isdigit() or not f[3].isdigit():
            bad.append(f"passwd: malformed line {_printable(line[:120])!r}"); continue
        name, pwf, uid, gid, home, shell = f[0], f[1], int(f[2]), int(f[3]), f[5], f[6]
        if name in seen_n:
            bad.append(f"passwd: the name {_printable(name)} appears more than once")
        if uid in seen_u:
            bad.append(f"passwd: uid {uid} is shared by {_printable(seen_u[uid])} and {_printable(name)}")
        seen_n.add(name); seen_u.setdefault(uid, name)
        if uid == 0 and name != "root":
            bad.append(f"passwd: {_printable(name)} has uid 0 (a second root account)")
        if pwf not in ("x", "*", "!", "!*", ""):
            bad.append(f"passwd: {_printable(name)} has a password hash inside /etc/passwd (normally 'x')")
        spw = sh.get(name, None)
        if pwf == "" or (pwf == "x" and spw == ""):
            bad.append(f"{_printable(name)}: EMPTY password (anyone can log in as this account)")
        state = "no shadow entry" if pwf == "x" and spw is None else \
            ("locked" if (spw if pwf == "x" else pwf)[:1] in ("!", "*") else "password set")
        login = not shell.endswith(("/nologin", "/false", "/sync")) and shell != ""
        primary.append((name, gid))
        items.append(f"user {_printable(name)} uid={uid} gid={gid} home={_printable(home)} shell={_printable(shell)} "
                     f"{state}" + (" CAN LOG IN" if login and state == "password set" else ""))
    seen_g, seen_gid, gid_names = set(), {}, {}
    for line in gr.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        f = line.split(":")
        if len(f) != 4 or not f[2].isdigit():
            bad.append(f"group: malformed line {_printable(line[:120])!r}"); continue
        name, gid, members = f[0], int(f[2]), f[3]
        if name in seen_g:
            bad.append(f"group: the name {_printable(name)} appears more than once")
        if gid in seen_gid:
            bad.append(f"group: gid {gid} is shared by {_printable(seen_gid[gid])} and {_printable(name)}")
        seen_g.add(name); seen_gid.setdefault(gid, name)
        if gid == 0 and name != "root":
            bad.append(f"group: {_printable(name)} has gid 0 (a second root group)")
        if f[1] not in ("x", "!", "*", "!*", ""):
            bad.append(f"group: {_printable(name)} has a GROUP PASSWORD in /etc/group (anyone who knows it can join with newgrp)")
        items.append(f"group {_printable(name)} gid={gid}" + (f" members={_printable(members)}" if members else ""))
        if name in ADMIN_GROUPS and members:
            items.append(f"ADMIN group {_printable(name)}: {_printable(members)}")
        gid_names[gid] = name
    for line in (read_target(root, "/etc/gshadow") or "").splitlines():   # group passwords and group administrators
        f = line.split(":")
        if len(f) < 4 or not f[0]:
            continue
        if f[1] not in ("x", "!", "*", "!*", ""):
            bad.append(f"gshadow: group {_printable(f[0])} has a GROUP PASSWORD (anyone who knows it can join with newgrp)")
        if f[2]:
            items.append(f"gshadow group {_printable(f[0])} administrators={_printable(f[2])}")
            if f[0] in ADMIN_GROUPS:
                bad.append(f"gshadow: {_printable(f[2])} may add members to the admin group {_printable(f[0])}")
        if f[3]:
            items.append(f"gshadow group {_printable(f[0])} members={_printable(f[3])}")
            if f[0] in ADMIN_GROUPS:
                items.append(f"ADMIN group {_printable(f[0])} (gshadow): {_printable(f[3])}")
    for uname, ugid in primary:                      # an admin group as a user's PRIMARY group is membership too
        if gid_names.get(ugid) in ADMIN_GROUPS and ugid != 0 or (ugid == 0 and uname != "root"):
            items.append(f"ADMIN group {_printable(gid_names.get(ugid, str(ugid)))} (primary group of {_printable(uname)})")
    udbs = [(d, resolve(root, d)) for d in ("/etc/userdb", "/usr/local/lib/userdb", "/usr/lib/userdb")]
    for udir, udb in udbs:                            # systemd-userdb records (nsswitch 'systemd' reads them)
      for n in (sorted(os.listdir(udb)) if udb and os.path.isdir(udb) and not os.path.islink(udb) else []):
        fp = os.path.join(udb, n)
        rec = None
        try:
            rec = json.loads(read_bytes(fp)) if is_regular(fp) and n.endswith((".user", ".group")) else None
        except Exception:
            pass
        uid_ = rec.get("uid") if isinstance(rec, dict) else None
        items.append(f"userdb {udir}/{_printable(n)}" + (f" uid={uid_}" if uid_ is not None else "")
                     + (" (link -> " + _printable(os.readlink(fp)) + ")" if os.path.islink(fp) else ""))
        if uid_ == 0 or (isinstance(rec, dict) and rec.get("gid") == 0):
            bad.append(f"userdb: {_printable(n)} defines an account with id 0 (a second root)")
        if n.endswith(".membership") and n.split(":")[-1].rsplit(".", 1)[0] in ADMIN_GROUPS:
            items.append(f"ADMIN group {_printable(n.split(':')[-1].rsplit('.', 1)[0])} (userdb): {_printable(n.split(':')[0])}")
    v = EXC.judge("accounts", json.dumps(sorted(items)))
    lines = [f"FAIL: {b}" for b in bad]
    if v.startswith("NEW"):
        lines.append("--- accounts and groups (first review: check every 'CAN LOG IN' user and every ADMIN group)")
        lines += [f"  {x}" for x in sorted(items, key=lambda x: (not x.startswith(("ADMIN", "user")), x))]
    elif v.startswith("CHANGED"):
        lines.append("--- CHANGED since approval (+ added, - removed)")
        lines += [f"  {x}" for x in list_diff(EXC.approved.get("accounts"), items)]
    users = sum(1 for x in items if x.startswith("user "))
    logins = sum(1 for x in items if x.endswith("CAN LOG IN"))
    rep.add("Accounts (passwd / group / shadow)", "FAIL" if bad else ("OK" if v.startswith("approved") else "WARN"),
            f"{users} accounts, {logins} can log in with a password - {v}", lines)


def check_ldcache(rep, root):
    cache = resolve(root, "/etc/ld.so.cache")
    lines, verdicts = [], []
    pre = read_target(root, "/etc/ld.so.preload")
    if pre and pre.strip():
        lines.append(f"/etc/ld.so.preload is NOT empty (forces libraries into every program): {pre.strip()[:300]}")
    if not cache or not is_regular(cache):
        rep.add("Library cache (ld.so.cache)", "FAIL" if lines else "SKIP", "not found", lines); return
    if not PROVEN:
        rep.add("Library cache (ld.so.cache)", "FAIL" if lines else "SKIP", "needs the official check in the same run", lines); return
    entries, odd = ldcache_entries(cache)
    if odd:      # ld.so would open a different file than any plain reading of this entry suggests
        lines.append(f"--- ENTRIES WITH AN ABNORMAL PATH ({len(odd)}): spaces, '..', '//' or broken lines "
                     "(ld.so loads exactly this text, so it can lead outside the proven libraries)")
        lines += [f"  {_printable(x.lstrip(chr(9)))}" for x in odd]
    if not entries:
        rep.add("Library cache (ld.so.cache)", "FAIL" if odd else "WARN", "could not be read with ldconfig", lines); return
    good = 0
    for lib in entries:
        real = resolve(root, lib)
        phys = rel(root, real) if real else None
        if phys in PROVEN:
            good += 1; continue
        v = EXC.judge(f"lib:{lib}", sha256_path(real) if real and is_regular(real) else "missing"); verdicts.append(v)
        lines.append(f"{lib} -> {phys or 'MISSING'} - not from a verified package - {v}")
    status = "FAIL" if (pre and pre.strip()) or odd else ("WARN" if Exceptions.pending(verdicts) else "OK")
    rep.add("Library cache (ld.so.cache)", status, f"{good}/{len(entries)} entries point to proven libraries", lines)


# ================================================================ initrd: parsed exactly like the kernel does

CPIO_MAGIC = (b"070701", b"070702")
HEX8 = re.compile(rb"[0-9A-Fa-f]{8}")
NONZERO = re.compile(rb"[^\x00]")
INITRD_MAX_ENTRIES = 1_000_000
CHUNK = 64 << 20


def _zstd_frame_len(buf, pos):
    """Exact length of the zstd frame at `pos`, from its headers alone (RFC 8878 sections 3.1.1-3.1.1.2).
    Needed for the fallback decoder: whatever follows the frame is the next stream, as the kernel sees it."""
    end = len(buf)
    if bytes(buf[pos:pos + 4]) != b"\x28\xb5\x2f\xfd":
        raise ValueError(f"not a zstd frame at offset {pos}")
    if pos + 5 > end:
        raise ValueError(f"truncated zstd frame header at offset {pos}")
    fhd = buf[pos + 4]
    fcs_flag, single, reserved, checksum, dict_flag = fhd >> 6, (fhd >> 5) & 1, (fhd >> 3) & 1, (fhd >> 2) & 1, fhd & 3
    if reserved:
        raise ValueError(f"zstd frame at offset {pos} sets a reserved bit: cannot verify")
    p = pos + 5 + (0 if single else 1) + (0, 1, 2, 4)[dict_flag] + ((1 if single else 0), 2, 4, 8)[fcs_flag]
    while True:
        if p + 3 > end:
            raise ValueError(f"truncated zstd frame at offset {pos}")
        bh = buf[p] | buf[p + 1] << 8 | buf[p + 2] << 16
        last, btype, bsize = bh & 1, (bh >> 1) & 3, bh >> 3
        if btype == 3:
            raise ValueError(f"zstd block with reserved type in frame at offset {pos}: cannot verify")
        p += 3 + (1 if btype == 1 else bsize)                    # RLE block: one byte, repeated
        if p > end:
            raise ValueError(f"truncated zstd frame at offset {pos}")
        if last:
            break
    p += 4 if checksum else 0
    if p > end:
        raise ValueError(f"truncated zstd frame at offset {pos}")
    return p - pos


def _zstd_cli(buf, pos, budget):
    """Fallback for Python < 3.14 (no compression.zstd): the LIVE system's zstd program decodes exactly one
    frame (its length from the headers), output read in chunks and cut off at the budget. Never the target's."""
    n = _zstd_frame_len(buf, pos)
    exe = next((x for x in ("/usr/bin/zstd", "/bin/zstd") if os.path.isfile(x) and os.access(x, os.X_OK)), None)
    if not exe:
        raise ValueError(f"zstd stream at offset {pos}, but this live system has no zstd decoder "
                         f"(Python < 3.14 and no zstd program): cannot verify")
    with tempfile.TemporaryFile() as f:
        f.write(bytes(buf[pos:pos + n])); f.seek(0)
        pr = subprocess.Popen([exe, "-d", "-c", "-q", "--no-progress"], stdin=f, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL)
        out, done = bytearray(), False
        try:
            while True:
                chunk = pr.stdout.read(1 << 20)
                if not chunk:
                    done = True; break
                out.extend(chunk)
                if len(out) > budget[0]:
                    raise ValueError(f"stream at offset {pos} decompresses to more than the allowed size: cannot verify")
        finally:
            if not done:                            # over budget or an error: stop the decoder now
                pr.kill()
            pr.stdout.close(); rc = pr.wait(timeout=120)
        if rc != 0:
            raise ValueError(f"zstd stream at offset {pos} is corrupt or unsupported (zstd exit {rc}): cannot verify")
    budget[0] -= len(out)
    return bytes(out), n


def _decompress_one(buf, pos, budget):
    """Decompress one stream in bounded chunks; `budget` = [bytes still allowed for this image].
    A decompression bomb becomes 'cannot verify' instead of exhausting the live system's RAM."""
    m = bytes(buf[pos:pos + 6])
    if m[:2] == b"\x1f\x8b":
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elif m == b"\xfd7zXZ\x00":
        d = lzma.LZMADecompressor(lzma.FORMAT_XZ)
    elif m[:3] == b"\x5d\x00\x00":
        d = lzma.LZMADecompressor(lzma.FORMAT_ALONE)
    elif m[:3] == b"BZh":
        d = bz2.BZ2Decompressor()
    elif m[:4] == b"\x28\xb5\x2f\xfd":
        try:
            from compression import zstd            # Python 3.14+ (Ubuntu 26.04 live)
        except ImportError:
            return _zstd_cli(buf, pos, budget)      # older Python (Debian 13, Mint 22): the live zstd program
        d = zstd.ZstdDecompressor()
    else:
        raise ValueError(f"unknown or unsupported data at offset {pos} (bytes {m.hex()}): cannot verify")
    data, out = bytes(buf[pos:]), bytearray()

    def take(o):
        out.extend(o)
        if len(out) > budget[0]:
            raise ValueError(f"stream at offset {pos} decompresses to more than the allowed size: cannot verify")
    if isinstance(d, type(zlib.decompressobj())):
        inp = data
        while not d.eof:
            o = d.decompress(inp, CHUNK); take(o)
            inp = d.unconsumed_tail
            if not o and not inp:
                break
    else:
        take(d.decompress(data, CHUNK))
        while not d.eof and not d.needs_input:
            take(d.decompress(b"", CHUNK))
    if not d.eof:
        raise ValueError(f"truncated compressed stream at offset {pos}")
    budget[0] -= len(out)
    return bytes(out), len(data) - len(d.unused_data)


def _parse_cpio(b, pos, entries, archive):
    """Strict newc parser: anything the kernel might read differently is refused (= cannot verify)."""
    while True:
        h = b[pos:pos + 110]
        if len(h) != 110 or h[:6] not in CPIO_MAGIC:
            raise ValueError(f"bad or truncated cpio header inside archive {archive}")
        raw = [h[6 + 8 * i:14 + 8 * i] for i in range(13)]
        if not all(HEX8.fullmatch(x) for x in raw):
            raise ValueError(f"malformed cpio header field inside archive {archive}")
        ino, mode, uid, gid, nlink, mtime, fsize, maj, mnr, rmaj, rmin, nsize, chk = [int(x, 16) for x in raw]
        if not 1 <= nsize <= 4096:
            raise ValueError(f"cpio name size {nsize} out of range inside archive {archive}")
        nm = b[pos + 110:pos + 110 + nsize]
        if len(nm) != nsize or nm[-1] != 0 or 0 in nm[:-1]:
            raise ValueError(f"cpio name not a single NUL-terminated string inside archive {archive}")
        name = nm[:-1].decode(errors="surrogateescape")
        pos = (pos + 110 + nsize + 3) & ~3
        body = b[pos:pos + fsize]
        if len(body) != fsize:
            raise ValueError(f"truncated cpio entry {name!r} in archive {archive}")
        pos = (pos + fsize + 3) & ~3
        if name == "TRAILER!!!":
            return pos
        if len(entries) >= INITRD_MAX_ENTRIES:
            raise ValueError("more than a million entries: cannot verify")
        entries.append({"name": name, "mode": mode, "nlink": nlink, "key": (archive, maj, mnr, ino, stat.S_IFMT(mode)),
                        "body": body, "rdev": (rmaj, rmin)})


def parse_initrd(data):
    """Return the list of cpio entries the kernel would unpack (all archives, all compressed streams)."""
    entries, counter = [], [0]
    budget = [min(2 << 30, max(256 << 20, 12 * len(data)))]

    def run(buf, top):
        p = 0
        while p < len(buf):
            if buf[p] == 0:
                m = NONZERO.search(buf, p)
                p = m.start() if m else len(buf); continue
            if buf[p:p + 6] in CPIO_MAGIC:
                if top and p & 3:
                    raise ValueError(f"cpio header at unaligned offset {p}")
                counter[0] += 1
                p = _parse_cpio(buf, p, entries, counter[0]); continue
            if not top:
                raise ValueError("unexpected data inside a decompressed archive")
            out, used = _decompress_one(buf, p, budget)
            run(out, False)
            p += used
    run(bytes(data), True)
    return entries


def _initrd_name(raw):
    """The path the kernel creates for a cpio name (relative to the initramfs root), or None if odd."""
    n = raw
    while n.startswith(("./", "/")):
        n = n[2:] if n.startswith("./") else n[1:]
    if n in ("", "."):
        return "/"
    if ".." in n.split("/") or "\x00" in n:
        return None
    return os.path.normpath("/" + n)


def initrd_view(entries):
    """Final names -> (type, content/target) following the kernel's rules, plus anything ambiguous.
    Hard links follow init/initramfs.c: same archive, same dev+inode and FILE TYPE (not permissions);
    the shared inode ends with the last non-empty body and the last member's mode."""
    seen, ambiguous, groups = {}, [], {}
    for e in entries:
        name = _initrd_name(e["name"])
        if name is None:
            ambiguous.append(f"{e['name']!r}: name contains '..' or is malformed"); continue
        if name == "/" and not stat.S_ISDIR(e["mode"]):
            ambiguous.append(f"{e['name']!r}: a non-folder entry for the initramfs root"); continue
        if name in seen and not (stat.S_ISDIR(e["mode"]) and stat.S_ISDIR(seen[name]["mode"])):
            ambiguous.append(f"{name}: appears more than once (later archives overwrite earlier ones)")
        seen[name] = e
        if not stat.S_ISDIR(e["mode"]) and not stat.S_ISLNK(e["mode"]) and e["nlink"] >= 2:
            groups.setdefault(e["key"], []).append(name)
    # An entry below a symlink or a file: the kernel would follow / fail differently than a plain folder.
    for name in list(seen):
        anc = os.path.dirname(name)
        while anc != "/":
            if anc in seen and not stat.S_ISDIR(seen[anc]["mode"]):
                ambiguous.append(f"{name}: inside {anc}, which is not a folder in the initrd"); del seen[name]; break
            anc = os.path.dirname(anc)
    content, gmode = {}, {}
    for key, names in groups.items():
        names = [n for n in names if n in seen and seen[n]["key"] == key]
        if not names:
            continue
        bodies = [seen[n]["body"] for n in names if seen[n]["body"]]
        perms = {seen[n]["mode"] & 0o7777 for n in names}
        if len(set(bodies)) > 1:
            ambiguous.append(f"hard-link group {', '.join(names)}: members carry different contents")
        if len(perms) > 1:
            ambiguous.append(f"hard-link group {', '.join(names)}: members carry different permissions")
        for n_ in names:
            content[n_] = bodies[-1] if bodies else b""
            gmode[n_] = seen[names[-1]]["mode"] & 0o7777
    groups = {k: [n for n in v if n in seen and seen[n]["key"] == k] for k, v in groups.items()}
    view = {}
    for name, e in seen.items():
        t = stat.S_IFMT(e["mode"])
        if t == stat.S_IFREG:
            view[name] = ("f", content.get(name, e["body"]), gmode.get(name, e["mode"] & 0o7777))
        elif t == stat.S_IFLNK:
            view[name] = ("l", e["body"].decode(errors="surrogateescape"), 0)
        elif t == stat.S_IFDIR:
            view[name] = ("d", None, e["mode"] & 0o7777)
        else:
            view[name] = ("s", f"{t:o} {e['rdev'][0]}:{e['rdev'][1]}", e["mode"] & 0o7777)
    link_groups = {n_: tuple(sorted(ns)) for ns in groups.values() for n_ in ns}
    return view, ambiguous, link_groups


def _materialize(view, t):
    """Write the view under t WITHOUT ever following a symlink: every folder is opened with
    O_NOFOLLOW relative to its parent, files are created with O_EXCL, links are only created,
    never used. Whatever cannot be created this way is simply left out (it then cannot be rebuilt)."""
    os.chmod(t, 0o700)
    top = os.open(t, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name, (kind, val, mode) in sorted(view.items()):
            parts = [x for x in name.split("/") if x]
            if not parts:
                continue
            fd = os.dup(top)
            try:
                for comp in parts[:-1]:
                    try:
                        os.mkdir(comp, 0o700, dir_fd=fd)
                    except FileExistsError:
                        pass
                    nfd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                    os.close(fd); fd = nfd
                last = parts[-1]
                if kind == "d":
                    try:
                        os.mkdir(last, 0o700, dir_fd=fd)
                    except FileExistsError:
                        pass
                elif kind == "f":
                    ffd = os.open(last, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
                    with os.fdopen(ffd, "wb") as f:
                        f.write(val)
                elif kind == "l":
                    os.symlink(val, last, dir_fd=fd)
            except (OSError, ValueError):
                pass
            finally:
                os.close(fd)
    finally:
        os.close(top)


def _inside_t(t, p):
    rt = os.path.realpath(t)
    return os.path.commonpath([rt, os.path.realpath(p)]) == rt


def _view_resolve(view, path):
    """Resolve a path inside the initrd view (symlinks as the booted initramfs would see them)."""
    stack, todo, hops = [], list(reversed(path.split("/"))), 0
    while todo:
        part = todo.pop()
        if part in ("", "."):
            continue
        if part == "..":
            if stack:
                stack.pop()
            continue
        cur = "/" + "/".join(stack + [part])
        ent = view.get(cur)
        if ent and ent[0] == "l":
            hops += 1
            if hops > 40:
                return None
            if ent[1].startswith("/"):
                stack = []
            todo.extend(reversed(ent[1].split("/")))
            continue
        stack.append(part)
    return "/" + "/".join(stack)


def _initrd_rebuilds(root, t):
    proven = set()
    for mods in glob.glob(os.path.join(t, "usr/lib/modules/*")) + glob.glob(os.path.join(t, "lib/modules/*")):
        if os.path.islink(mods) or not os.path.isdir(mods) or not shutil.which("depmod") or not _inside_t(t, mods):
            continue
        kver = os.path.basename(mods)
        with tempfile.TemporaryDirectory() as w:
            os.makedirs(os.path.join(w, "lib/modules"))
            shutil.copytree(mods, os.path.join(w, "lib/modules", kver), symlinks=True)
            out = os.path.join(w, "out")              # depmod writes ONLY here; nothing it did not write counts
            os.makedirs(out)
            r = subprocess.run(["depmod", "-b", w, "-o", out, kver], capture_output=True)
            if r.returncode != 0:
                continue                              # failed rebuild proves nothing
            for f in glob.glob(os.path.join(mods, "modules.*")):
                g = os.path.join(out, "lib/modules", kver, os.path.basename(f))
                if not os.path.exists(g):
                    g = os.path.join(out, "usr/lib/modules", kver, os.path.basename(f))
                if is_regular(f) and is_regular(g) and sha256_path(g) == sha256_path(f):
                    proven.add("/" + os.path.relpath(f, t))
    mc = os.path.join(t, "kernel/x86/microcode")
    amd = os.path.join(mc, "AuthenticAMD.bin")
    files, _ = tlist(root, "/usr/lib/firmware/amd-ucode", "*.bin")
    if is_regular(amd) and _inside_t(t, amd) and files and all(rel(root, f) in PROVEN for f in files):
        h = hashlib.sha256()
        for f in files:
            h.update(read_bytes(f))
        got = sha256_path(amd)
        # all families concatenated (initramfs-tools, dracut generic) or just this CPU's family file
        # (dracut host-only: e.g. microcode_amd_fam17h.bin) - each a proven package file
        if h.hexdigest() == got or any(PROVEN.get(rel(root, f)) == got for f in files):
            proven.add("/kernel/x86/microcode/AuthenticAMD.bin")
    intel = os.path.join(mc, "GenuineIntel.bin")
    ucode = resolve(root, "/usr/lib/firmware/intel-ucode") or tpath(root, "/nonexistent")
    if is_regular(intel) and _inside_t(t, intel) and shutil.which("iucode_tool") and os.path.isdir(ucode) and \
            all(rel(root, os.path.join(ucode, n)) in PROVEN for n in os.listdir(ucode)):
        with tempfile.TemporaryDirectory() as w:
            subprocess.run(["iucode_tool", "-q", "--ignore-broken", "-tb", "--overwrite", f"--write-earlyfw={w}/x.cpio",
                            ucode] + [f for f in tlist(root, "/usr/share/misc", "intel-microcode*")[0]
                                      if rel(root, f) in PROVEN], capture_output=True)
            if os.path.exists(f"{w}/x.cpio"):
                v, _, _ = initrd_view(parse_initrd(read_bytes(f"{w}/x.cpio")))
                g = v.get("/kernel/x86/microcode/GenuineIntel.bin")
                if g and g[0] == "f" and sha256_bytes(g[1]) == sha256_path(intel):
                    proven.add("/kernel/x86/microcode/GenuineIntel.bin")
    return proven


def _proven_target(root, p):
    """Resolve p on the target, but only through usrmerge links or symlinks proven against their
    package. Anything else (a planted /init or /conf symlink, ...) gives None."""
    chain = []
    tp = resolve(root, p, chain)
    if tp is None:
        return None
    ok = all((lp in USRMERGE and txt == USRMERGE[lp]) or PROVEN_LINKS.get(lp) == txt for lp, txt in chain)
    return tp if ok else None


_DRACUT = {}
# where dracut installs its (renamed) module scripts inside the initrd
DRACUT_DIRS = {"/", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib/dracut", "/usr/lib/systemd/system-generators"}


def _dracut_stems(fn):
    """dracut installs its module scripts renamed: parse-crypt.sh -> hooks/.../30-parse-crypt.sh,
    dracut-cmdline.sh -> /usr/bin/dracut-cmdline, crypt-lib.sh -> /usr/lib/dracut-crypt-lib.sh."""
    st = re.sub(r"^\d+-", "", fn)
    st = st[:-3] if st.endswith(".sh") else st
    return {st, st.removeprefix("dracut-")}


def _dracut_index():
    """hash -> name stems of the PROVEN files in dracut's own module folder (built once per run)."""
    if not _DRACUT.get("built"):
        for p, h in PROVEN.items():
            if p.startswith("/usr/lib/dracut/modules.d/"):
                _DRACUT.setdefault("idx", {}).setdefault(h, set()).update(_dracut_stems(os.path.basename(p)))
        _DRACUT["built"] = True
    return _DRACUT.get("idx", {})


def _initrd_accept(root, t, name, h, rebuilt, by_hash, base, view=None):
    """Why an initrd file is acceptable, or None. Copies of your own config files must be
    unchanged copies of the baselined file at the same path (udev rules move to /usr/lib)."""
    fn = os.path.basename(name)
    cands = [name]
    if name.startswith("/usr/lib/udev/rules.d/"):
        cands.append("/etc/udev/rules.d/" + fn)
    for c in cands:
        if PROVEN.get(c) == h or PROVEN.get(usrmerged(c)) == h:
            return "same path as package"
        tp = _proven_target(root, c)
        if tp and PROVEN.get(rel(root, tp)) == h:
            return "same path as package"
    if fn in by_hash.get(h, ()):
        return "same name as package"
    if os.path.dirname(name) in DRACUT_DIRS or name.startswith("/var/lib/dracut/hooks/"):
        if _dracut_stems(fn) & _dracut_index().get(h, set()):
            return "dracut module file"
    if name in rebuilt:
        return "rebuilt"
    for c in cands:
        tp = _proven_target(root, c)
        tphys = rel(root, tp) if tp else None
        if tphys and not VOLATILE.search(tphys) and (base.get(tphys) or [None] * 5)[4] == h \
                and is_regular(tp) and sha256_path(tp) == h:
            return "baselined copy"
    for c in cands:      # a config file copied from your disk as it is NOW: judged there (Accounts/Baseline/Unowned)
        tp = _proven_target(root, c)
        tphys = rel(root, tp) if tp else None
        if tphys and tphys.startswith("/etc/") and not VOLATILE.search(tphys) and is_regular(tp) and sha256_path(tp) == h:
            return "copy of your disk's current file"
    if name.endswith("/etc/ld.so.cache") and view is not None:
        f = os.path.join(t, name.lstrip("/"))
        if not is_regular(f) or not _inside_t(t, f):
            return None
        libs, odd = ldcache_entries(f)
        if odd:
            return None

        def lib_ok(l):
            r = _view_resolve(view, l)
            ent = view.get(r) if r else None
            return bool(ent) and ent[0] == "f" and sha256_bytes(ent[1]) in by_hash
        if libs and all(lib_ok(l) for l in libs):
            return "lib cache"
    return None


def check_initrd(rep, root, usb):
    """The initrd asks for your disk passphrase and sits on unencrypted /boot. It is parsed here
    exactly as the kernel unpacks it (every archive and compressed stream). Each file must be the
    proven package file at the same path (or with the same name), rebuilt identical, an unchanged
    copy of a baselined file, part of a hard-link group with such a file - or shown and pinned."""
    boot = resolve(root, "/boot")
    if not PROVEN:
        rep.add("initrd", "SKIP", "needs the official check in the same run"); return
    status, summary, lines, flagged = "OK", [], [], []
    imgs = []
    # Every /boot/initrd.img-* name is looked at. A symlink, folder or device there is never normal
    # (GRUB follows symlinks): it is shown, pinned, and a symlink's target inside /boot is checked too.
    for de in sorted(os.scandir(boot), key=lambda d: d.name) if boot and os.path.isdir(boot) else []:
        if not de.name.startswith("initrd.img-"):
            continue
        p, prel = de.path, f"/boot/{de.name}"
        if de.is_symlink():
            txt = os.readlink(p)
            if "/" in txt or txt in (".", ".."):
                # GRUB resolves a link inside the /boot PARTITION, this check inside the root filesystem:
                # only a plain name in the same folder means the same file to both. Never approvable.
                status = "FAIL"; flagged.append(prel)
                lines.append(f"{de.name}: is a SYMLINK -> {_printable(txt)}: GRUB would read a different file than "
                             f"the one checked here (only a plain file name is safe)")
                continue
            v = EXC.judge(f"initrd-nonregular:{prel}", "symlink -> " + txt)
            tgt = resolve(root, prel)
            if not v.startswith("approved"):
                status = "WARN"; flagged.append(prel)
                lines.append(f"{de.name}: is a SYMLINK -> {txt} (GRUB boots its target) - {v}")
            if tgt and is_regular(tgt) and os.path.dirname(rel(root, tgt)) == "/boot":
                imgs.append((de.name + " (via symlink)", tgt, prel))
            elif not v.startswith("approved"):
                lines.append("      target is not a regular file directly in /boot: not checked")
        elif de.is_file(follow_symlinks=False):
            imgs.append((de.name, p, prel))
        else:
            st = os.lstat(p)
            v = EXC.judge(f"initrd-nonregular:{prel}", special_desc(st) if not stat.S_ISDIR(st.st_mode) else "folder")
            if not v.startswith("approved"):
                status = "WARN"; flagged.append(prel)
                lines.append(f"{de.name}: is not a regular file ({'folder' if stat.S_ISDIR(st.st_mode) else special_desc(st)}) - {v}")
    if not imgs and not flagged:
        rep.add("initrd", "SKIP", "no initrd found"); return
    base = (load_json(os.path.join(usb, "baseline/baseline.json.gz"), {}) or {}).get("files", {})
    by_hash = {}
    for p, h in PROVEN.items():
        by_hash.setdefault(h, set()).add(os.path.basename(p))
    unproven = []
    for name, img, imgrel in imgs:
        print(f"      ... checking {name}", flush=True)
        try:
            st_, sm_ = _check_one_initrd(root, name, img, imgrel, base, by_hash, lines, flagged, unproven)
        except Exception as e:        # never let one odd image hide the others or block restore
            st_, sm_ = "WARN", f"{name}: check failed"
            flagged.append(imgrel); unproven.append(f"{imgrel}: the image could not be checked ({type(e).__name__})")
            lines.append(f"{name}: CANNOT BE VERIFIED (check failed: {type(e).__name__}: {e})")
        if st_ != "OK":
            status = "WARN"
        summary.append(sm_)
    full = {"flagged": sorted(set(flagged)), "unproven": sorted(set(unproven))}
    lines = _boot_update_note(usb, flagged, full) + lines
    rep.add("initrd (asks for your disk passphrase)", status, "; ".join(summary) or "see details", lines, full)


def _approved_initrd_hashes():
    """fname -> hashes approved for it in ANY initrd: a new kernel's initrd carries the same host files
    (passwd copies, crypttab, ...) as the approved one; identical content there is known, not new."""
    out = {}
    for k, v in EXC.approved.items():
        if k.startswith("initrd:") and k.count(":") >= 2:
            out.setdefault(k.split(":", 2)[2], set()).add(v)
    return out


def _check_one_initrd(root, name, img, imgrel, base, by_hash, lines, flagged, unproven=None):
    status = "OK"
    try:
        view, ambiguous, link_groups = initrd_view(parse_initrd(read_bytes(img)))
    except Exception as e:
        v = EXC.judge(f"initrd-unparsable:{imgrel}", sha256_path(img))
        flagged.append(imgrel)
        if unproven is not None and not v.startswith("approved"):   # updates never produce an unreadable image
            unproven.append(f"{imgrel}: the image cannot be read by the check ({str(e)[:80]})")
        lines.append(f"{name}: CANNOT BE VERIFIED: {e} - {v}")
        return "WARN", f"{name}: cannot be verified"
    for a in ambiguous:
        status = "WARN"; lines.append(f"{name}: AMBIGUOUS STRUCTURE: {a}")
    if ambiguous:
        flagged.append(imgrel)
        if unproven is not None:                     # updates never produce an ambiguous image
            unproven.append(f"{imgrel}: AMBIGUOUS structure (the kernel may see other files than the check)")
    if True:
        with tempfile.TemporaryDirectory() as t:
            _materialize(view, t)
            rebuilt = _initrd_rebuilds(root, t)
            n = {"same path as package": 0, "same name as package": 0, "dracut module file": 0, "rebuilt": 0,
                 "baselined copy": 0, "copy of your disk's current file": 0, "lib cache": 0,
                 "hard link of an accepted file": 0, "same as approved in another initrd": 0}
            accepted, pending = set(), []
            pr_in = Progress(f"{name}: files checked", sum(1 for v in view.values() if v[0] == "f"))
            for fname, (kind, val, mode) in sorted(view.items()):
                if kind != "f":
                    continue
                pr_in.tick()
                h = sha256_bytes(val)
                why = _initrd_accept(root, t, fname, h, rebuilt, by_hash, base, view)
                if why:
                    n[why] += 1; accepted.add(fname)
                else:
                    pending.append((fname, h, val))
            stale = []
            if pending:                      # genuine files from OLDER package versions = a stale initrd, not tampering
                built = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(os.lstat(img).st_mtime))
                old = old_version_hashes(root, [f for f, _, _ in pending], as_of=built)
                keep = []
                for fname, h, val in pending:
                    who = old.get(usrmerged(fname), {}).get(h) or old.get(fname, {}).get(h)
                    if who:
                        sv = EXC.judge(f"initrd-stale:{name}:{fname}", f"{h}|{who}")
                        stale.append(f"      {fname} = {who} - {sv}"); accepted.add(fname)
                    else:
                        keep.append((fname, h, val))
                pending = keep
            n["older package version"] = len(stale)
            if stale:
                status = "WARN"
                kver = name.split("initrd.img-", 1)[-1].split(" ")[0]
                flagged.append(imgrel)
                lines.append(f"{name}: {len(stale)} files are GENUINE but OLDER package versions - stale, or possibly DOWNGRADED on purpose (verified against "
                             f"Ubuntu's signed archive): this initrd was built before later updates and still runs "
                             f"the old code. Rebuild it:  sudo update-initramfs -u -k {kver}")
                lines += stale                         # every one: accept pins all of them
            for fname, h, val in pending:
                grp = link_groups.get(fname, ())
                if any(x in accepted for x in grp):      # kernel-level hard link (same archive, nlink>=2)
                    n["hard link of an accepted file"] += 1; continue
                v = EXC.judge(f"initrd:{name}:{fname}", h)
                if v.startswith("approved"):
                    continue
                known = h in _approved_initrd_hashes().get(fname, ())
                if known:              # identical content was approved for another initrd (e.g. a new kernel's)
                    n["same as approved in another initrd"] += 1; continue
                status = "WARN"; flagged.append(imgrel)
                if unproven is not None:
                    unproven.append(f"{imgrel}: {fname}")
                lines.append(f"{name}: {fname} - {v}  <- UNPROVEN: no package, rebuild, copy of your disk or approval explains it")
                try:
                    txt = val.decode().splitlines()
                    lines += [f"      | {l}" for l in txt]
                except UnicodeDecodeError:
                    lines.append(f"      (binary, {len(val)} bytes)")
            others = sorted(f"{k} -> {v[1]}" if v[0] == "l" else f"{k} [{v[1]}]" for k, v in view.items() if v[0] in "ls")
            v = EXC.judge(f"initrd-links:{name}", json.dumps(others))
            if not v.startswith("approved"):
                status = "WARN"; flagged.append(imgrel)
                lines.append(f"{name}: symlinks and device nodes ({len(others)}) - {v}")
                lines += [f"      {x}" for x in (others if v.startswith("NEW") else
                                                  list_diff(EXC.approved.get(f"initrd-links:{name}"), others))]
            total = sum(1 for k in view.values() if k[0] == "f")
            return status, (f"{name}: {total} files = " + " + ".join(f"{v} {k}" for k, v in n.items())
                            + f" + {total - sum(n.values())} pinned/flagged")


def _esp_files(root):
    """Every regular file on the EFI partition: hidden names and the partition's root included."""
    top = resolve(root, "/boot/efi")
    out = []
    if top and os.path.isdir(top) and not os.path.islink(top):
        for d, dirs, fs in os.walk(top):
            dirs[:] = [x for x in dirs if not os.path.islink(os.path.join(d, x))]
            out += [os.path.join(d, n) for n in fs if is_regular(os.path.join(d, n))]
    return sorted(out)


def _boot_update_note(usb, flagged, full):
    """Changed boot files right after package updates are expected (kernel, initrd rebuild): say so,
    and mark it, so the guided start does not sound the alarm and restore never puts back old copies."""
    if not flagged or not usb:
        return []
    unp = full.get("unproven") or []
    head = ([f"UNPROVEN BOOT CONTENT ({len(unp)}): no package, rebuild or earlier approval explains it - an update "
             f"never produces this:"] + [f"   {_printable(x)}" for x in unp]) if unp else []
    ch = boot_pkg_changes(usb, PKG_VERSIONS)
    if ch is None:
        full["after_updates"] = None
        return head + ["note: it cannot be told whether packages changed since your approval of the boot files "
                "(approve once with this version of the tool); look at the differences below"]
    full["after_updates"] = len(ch)
    if not ch:
        return head + ["NO package changed since your approval of the boot files, yet they changed: suspicious"]
    return head + [f"note: {len(ch)} verified packages changed since your approval of the boot files (e.g. "
                   f"{'; '.join(ch[:3])}), so a rewritten grub.cfg and rebuilt initrds are normal"
                   + (" - but NOT the unproven content above." if unp else
                      ". Check that the grub.cfg differences only name kernel versions, then approve.")]


def check_bootloader(rep, root, usb=None):
    efis = _esp_files(root)
    if not efis:
        rep.add("Bootloader (EFI + grub.cfg)", "SKIP", "EFI partition not mounted or empty"); return
    if not PROVEN:
        rep.add("Bootloader (EFI + grub.cfg)", "SKIP", "needs the official check in the same run"); return
    known = {h: p for p, h in PROVEN.items()
             if p.startswith(("/usr/lib/shim/", "/usr/lib/grub/", "/usr/lib/fwupd/", "/usr/libexec/fwupd/"))}
    lines, verdicts, good, flagged, unproven = [], [], 0, [], []
    for e in sorted(efis):
        h = sha256_path(e)
        if h in known:
            good += 1; lines.append(f"{rel(root, e)} == {known[h]} (proven from Ubuntu package)"); continue
        v = EXC.judge(f"efi:{rel(root, e)}", h); verdicts.append(v)
        if not v.startswith("approved"):
            flagged.append(rel(root, e)); unproven.append(rel(root, e))
        lines.append(f"{rel(root, e)}: not identical to any proven shim/grub/fwupd file - {v}" + small_content(e, 600))
    linked = []
    for cfg in ("/boot/grub/grub.cfg", "/boot/grub/grubenv", "/boot/grub/custom.cfg"):
        # GRUB resolves symlinks inside the /boot partition, read_target inside the root filesystem: a
        # symlink on the way means GRUB may read another file than the one checked. Never approvable.
        hop = next((c for c in ("/boot/grub", cfg) if os.path.islink(tpath(root, c))), None)
        if hop:
            linked.append(hop); flagged.append(cfg)
            lines.append(f"{cfg}: {hop} is a SYMLINK -> {_printable(os.readlink(tpath(root, hop)))}: GRUB would read a "
                         f"different file than the one checked here")
            continue
        if os.path.lexists(tpath(root, cfg)) and not is_regular(tpath(root, cfg)):
            linked.append(cfg); flagged.append(cfg)
            lines.append(f"{cfg}: is not a regular file"); continue
        t = read_target(root, cfg)
        if t is None:
            continue
        v = EXC.judge(f"bootcfg:{cfg}", sha256_bytes(t.encode())); verdicts.append(v)
        lines.append(f"{cfg} - {v}")
        if not v.startswith("approved"):
            flagged.append(cfg)
            refc = os.path.join(usb, "reference/boot/files", cfg.lstrip("/")) if usb else None
            if refc and is_regular(refc):
                lines += [f"      {l}" for l in difflib.unified_diff(read_bytes(refc).decode(errors="replace").splitlines(),
                                                                       t.splitlines(), "approved", "now", lineterm="", n=1)]
            else:
                lines += [f"      | {l}" for l in t.splitlines()]          # new: the whole file, nothing cut
    rep.add("Bootloader (EFI + grub.cfg)", "FAIL" if linked else ("WARN" if Exceptions.pending(verdicts) else "OK"),
            f"{good}/{len(efis)} EFI files proven",
            _boot_update_note(usb, flagged, full := {"flagged": flagged, "unproven": unproven}) + lines, full)


# ================================================================ snaps, SUID / capabilities

def check_snaps(rep, root):
    snaps, chain = tlist(root, "/var/lib/snapd/snaps", "*.snap")
    if chain:          # the installed system would mount snaps from wherever this leads: not checkable here
        rep.add("Snaps", "FAIL", "the snaps folder on the disk is reached through a symlink",
                [f"SYMLINK {_printable(a)} -> {_printable(b)}" for a, b in chain]
                + ["The snaps there cannot be checked reliably; a normal Ubuntu has a plain folder here."]); return
    if not snaps:
        rep.add("Snaps", "SKIP", "no snaps found", code="no-snaps"); return
    if not shutil.which("snap"):
        rep.add("Snaps", "SKIP", "`snap` is not available on this live system"); return
    bad, ok, err = [], 0, []
    for s in snaps:
        fn = os.path.basename(s)
        if not is_regular(s):
            bad.append(f"{fn}: is not a regular file"); continue
        h = hashlib.sha3_384()
        with _open_regular(s) as f:
            for b in iter(lambda: f.read(1 << 20), b""):
                h.update(b)
        dig = base64.urlsafe_b64encode(h.digest()).decode().rstrip("=")
        m = re.match(r"^(.+)_(x?\d+)\.snap$", fn)
        try:
            r = subprocess.run(["snap", "known", "--remote", "snap-revision", f"snap-sha3-384={dig}"],
                               capture_output=True, text=True, timeout=90)
            rev = re.search(r"^snap-revision:\s*(\S+)", r.stdout, re.M)
            sid = re.search(r"^snap-id:\s*(\S+)", r.stdout, re.M)
            if r.returncode != 0 and "not found" not in (r.stderr + r.stdout).lower():
                err.append(f"{fn}: store query failed: {r.stderr.strip()[:160]}"); continue
            if not rev or not sid:
                bad.append(f"{fn}: NOT KNOWN to the Snap Store (its hash has no signed record)"); continue
            if not m or rev.group(1) != m.group(2):
                bad.append(f"{fn}: the store says this file is revision {rev.group(1)}"); continue
            dcl = subprocess.run(["snap", "known", "--remote", "snap-declaration", f"snap-id={sid.group(1)}",
                                  "series=16"], capture_output=True, text=True, timeout=90)
        except subprocess.TimeoutExpired:
            err.append(f"{fn}: store query timed out"); continue
        sname = re.search(r"^snap-name:\s*(\S+)", dcl.stdout, re.M)
        if not sname:
            err.append(f"{fn}: could not fetch the snap's signed declaration"); continue
        if sname.group(1) != m.group(1):
            bad.append(f"{fn}: this file belongs to snap '{sname.group(1)}', not '{m.group(1)}'"); continue
        ok += 1
    rep.add("Snaps", "FAIL" if bad else ("WARN" if err else "OK"),
            f"{ok}/{len(snaps)} snap files match a signed Snap Store record for that snap and revision", bad + err,
            {"incomplete": bool(err), "incomplete_reasons": ["snap store errors"] if err else []})


_STATOVR = {}


def _statoverride_lines(root):
    """The dpkg-statoverride list on the disk (attacker-writable): pinned as a whole. It may explain
    permissions only while it is unchanged since you approved it, or on the very first review (when it
    is shown to you in full). A new or changed list explains nothing: those SUID bits stay FAIL."""
    if "lines" not in _STATOVR:
        raw = read_target(root, "/var/lib/dpkg/statoverride", True) or b""
        key, digest = "statoverride", sha256_bytes(raw)
        prev = EXC.approved.get(key)
        v = EXC.judge(key, digest)
        _STATOVR["verdict"] = v
        _STATOVR["usable"] = v.startswith("approved") or prev is None
        _STATOVR["lines"] = raw.decode(errors="replace").splitlines()
    return _STATOVR["lines"] if _STATOVR["usable"] else []


def _mode_source(root, path, mode, uid=None, gid=None):
    """Who legitimately set these permission bits after install, or None (then it stays FAIL):
    - a dpkg-statoverride entry for exactly this path, mode, owner and group (list pinned, see above);
    - ONE command line in the package's verified install script (chmod / set_perms / dpkg-statoverride)
      that names exactly this mode and this file."""
    want = f"{mode:o}".lstrip("0")
    alts = {path, "/" + path.lstrip("/").removeprefix("usr/")}
    ids = _ids(root) if uid is not None else None
    for line in _statoverride_lines(root):
        f = line.split()
        if len(f) != 4 or f[3] not in alts or f[2].lstrip("0") != want:
            continue
        if ids is not None:
            users, groups = ids["/etc/passwd"][0], ids["/etc/group"][0]
            u = int(f[0][1:]) if f[0].startswith("#") else users.get(f[0])
            g = int(f[1][1:]) if f[1].startswith("#") else groups.get(f[1])
            if u != uid or g != gid:
                continue
        return f"dpkg-statoverride ({line.strip()})" + ("" if _STATOVR["verdict"].startswith("approved")
                                                       else " - the statoverride list itself is shown for review")
    pkg = FILE_PKG.get(path)
    if pkg:
        names = alts | {os.path.basename(path)}
        for cand in (f"/var/lib/dpkg/info/{pkg}.postinst", f"/var/lib/dpkg/info/{pkg}:amd64.postinst"):
            if cand not in VERIFIED_SCRIPTS:
                continue
            for line in (read_target(root, cand) or "").splitlines():
                code = line.split("#", 1)[0]
                if not re.search(r"\b(chmod|set_perms|dpkg-statoverride)\b", code) or \
                        not re.search(rf"(?<![0-9]){'0?' + want}(?![0-9])", code):
                    continue
                if any(re.search(rf"(^|[\s/\"'=]){re.escape(n.lstrip('/') if n == os.path.basename(path) else n)}($|[\s\"';])",
                                 code) for n in names):
                    if uid is not None and not _script_owner_ok(root, path, names, code, read_target(root, cand) or "", uid, gid):
                        continue            # the mode is explained, but not this owner/group
                    return f"the verified install script of {pkg} ({cand}: {code.strip()[:80]})"
    return None


def _unverified_owner(root, path):
    """'name version' of an installed package that could NOT be verified this run and lists this file."""
    for name, ver in UNVERIFIED_PKGS.items():
        for lf in (f"/var/lib/dpkg/info/{name}.list", f"/var/lib/dpkg/info/{name}:amd64.list"):
            txt = read_target(root, lf) or ""
            if path in txt.splitlines() or "/" + path.lstrip("/").removeprefix("usr/") in txt.splitlines():
                return f"{name} {ver}"
    return None


_TMPFILES = {}


def _tmpfiles_source(root, path, mode, uid, gid):
    """A folder's mode and owner exactly as a systemd-tmpfiles rule in a PROVEN package file says
    (/usr/lib/tmpfiles.d/*.conf, content verified against Ubuntu's signature), or None."""
    if "rules" not in _TMPFILES:
        rules = {}
        d = resolve(root, "/usr/lib/tmpfiles.d")
        for n in (sorted(os.listdir(d)) if d and os.path.isdir(d) and not os.path.islink(d) else []):
            f = os.path.join(d, n)
            if not n.endswith(".conf") or not is_regular(f) or PROVEN.get(rel(root, f)) != sha256_path(f):
                continue                               # only rule files Ubuntu's signature proves
            for line in read_bytes(f).decode(errors="replace").splitlines():
                t = line.split()
                if len(t) >= 5 and t[0].rstrip("!+-=") in ("d", "D", "z", "Z", "e", "v", "q", "Q") and t[1].startswith("/"):
                    rules.setdefault(t[1].rstrip("/"), []).append((t[2], t[3], t[4], n))
        _TMPFILES["rules"] = rules
    ids = _ids(root)
    users, groups = ids["/etc/passwd"][0], ids["/etc/group"][0]
    res = lambda tbl, x: 0 if x in ("-", "root") else (int(x) if x.isdigit() else tbl.get(x, -1))
    for md, u, g, n in _TMPFILES["rules"].get(path.rstrip("/"), []):
        want = "755" if md == "-" else md.lstrip("~").lstrip("0")      # '-' = tmpfiles' default 0755
        if want != f"{mode:o}".lstrip("0"):
            continue
        if res(users, u) == uid and res(groups, g) == gid:
            return f"the verified systemd-tmpfiles rule {n}"
    return None


def _dir_script_source(root, path, mode, uid, gid, wants):
    """A folder whose owner (and mode, if the line sets one) a VERIFIED install script of a package that
    ships it sets, on a line naming exactly this folder (simple VAR=value lines expanded), or None.
    Without a mode on such a line, the mode must be the package's own."""
    ids = _ids(root)
    users, groups = ids["/etc/passwd"][0], ids["/etc/group"][0]
    res = lambda tbl, x: 0 if x == "root" else (int(x) if x.isdigit() else tbl.get(x, -1))
    for pkg in sorted(PKG_DIR_PKGS.get(path, ())):
        for cand in (f"/var/lib/dpkg/info/{pkg}.postinst", f"/var/lib/dpkg/info/{pkg}:amd64.postinst"):
            if cand not in VERIFIED_SCRIPTS:
                continue
            txt = read_target(root, cand) or ""
            assigned = dict(re.findall(r"^\s*([A-Za-z_]\w*)=([^\s;]+)\s*$", txt, re.M))
            set_mode = set_own = None
            for raw in txt.splitlines():
                code = re.sub(r"\$\{?(\w+)\}?", lambda x: assigned.get(x.group(1), x.group(0)), raw.split("#")[0])
                code = code.replace('"', "").replace("'", "")
                if not re.search(rf"(^|\s){re.escape(path)}/?(\s|$|;)", code):
                    continue
                mm = re.search(r"\b(?:chmod|-m)\s+(0?[0-7]{3,4})\b", code)
                if mm:
                    set_mode = mm.group(1).lstrip("0")
                mo = re.search(r"\bchown\s+(?:-\S+\s+)*([\w.-]+)[:.]([\w.-]+)", code) or \
                    re.search(r"\binstall\b.*\s-o\s+(\S+).*\s-g\s+(\S+)", code)
                if mo:
                    set_own = (mo.group(1), mo.group(2))
                mg = re.search(r"\bchgrp\s+(?:-\S+\s+)*([\w.-]+)", code)
                if mg:
                    set_own = (set_own[0] if set_own else "root", mg.group(1))
            if not set_own or res(users, set_own[0]) != uid or res(groups, set_own[1]) != gid:
                continue
            if (set_mode or "") == f"{mode:o}".lstrip("0") or (set_mode is None and any(mode == md for md, _, _ in wants)):
                return f"the verified install script of {pkg}"
    return None


def _owner_source(root, path, uid, gid):
    """Does a verified install script of the owning package chown/chgrp this file to exactly uid:gid?"""
    pkg = FILE_PKG.get(path)
    names = {path, "/" + path.lstrip("/").removeprefix("usr/"), os.path.basename(path)}
    for cand in ((f"/var/lib/dpkg/info/{pkg}.postinst", f"/var/lib/dpkg/info/{pkg}:amd64.postinst") if pkg else ()):
        if cand in VERIFIED_SCRIPTS:
            script = read_target(root, cand) or ""
            if re.search(r"\b(chown|chgrp)\b", script) and _script_owner_ok(root, path, names, "", script, uid, gid):
                return True
    return False


def _name_hits(code, path, names):
    return any(re.search(rf"(^|[\s/\"'=(]){re.escape(n.lstrip('/') if n == os.path.basename(path) else n)}($|[\s\"';)])", code)
               for n in names)


def _script_owner_ok(root, path, names, mode_line, script, uid, gid):
    """Owner/group of a file whose mode a verified install script sets: the package's own owner, or what
    the same script sets (set_perms/dpkg-statoverride user group mode file, or chown/chgrp lines naming the
    file). Names are resolved with the disk's passwd/group (root is always 0)."""
    ids = _ids(root)
    users, groups = ids["/etc/passwd"][0], ids["/etc/group"][0]
    uof = lambda x: 0 if x == "root" else (int(x) if x.isdigit() else users.get(x))
    gof = lambda x: 0 if x == "root" else (int(x) if x.isdigit() else groups.get(x))
    tok = mode_line.split()
    for i, t in enumerate(tok):                        # set_perms / statoverride: ... USER GROUP MODE FILE
        if re.fullmatch(r"0?[0-7]{3,4}", t) and i >= 2 and t.lstrip("0") and tok[i - 2] not in ("chmod",):
            if re.search(r"\b(set_perms|dpkg-statoverride)\b", mode_line):
                return uof(tok[i - 2]) == uid and gof(tok[i - 1]) == gid
    want_u = want_g = None
    for line in script.splitlines():
        code = line.split("#", 1)[0]
        m = re.search(r"\b(chown|chgrp)\b((?:\s+-\S+)*)\s+(\S+)", code)
        if not m or not _name_hits(code, path, names):
            continue
        spec = m.group(3).strip("\"'")
        if m.group(1) == "chgrp":
            want_g = gof(spec)
        else:
            u, _, g = spec.replace(".", ":").partition(":")
            want_u = uof(u) if u else want_u
            want_g = gof(g) if g else want_g
    pkg = PKG_OWNER.get(path)
    if want_u is None and pkg:
        want_u = uof(pkg[0])
    if want_g is None and pkg:
        want_g = gof(pkg[1])
    return want_u == uid and want_g == gid


CAP_NAMES = ["chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid", "setpcap",
             "linux_immutable", "net_bind_service", "net_broadcast", "net_admin", "net_raw", "ipc_lock", "ipc_owner",
             "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct", "sys_admin", "sys_boot", "sys_nice",
             "sys_resource", "sys_time", "sys_tty_config", "mknod", "lease", "audit_write", "audit_control", "setfcap",
             "mac_override", "mac_admin", "syslog", "wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf",
             "checkpoint_restore"]


def _cap_sets(xattr):
    """security.capability xattr -> (permitted names, inheritable names, effective flag), or None."""
    if not xattr or len(xattr) < 12:
        return None
    w = [int.from_bytes(xattr[i:i + 4], "little") for i in range(0, min(len(xattr), 20) - 3, 4)]
    perm, inh = w[1] | ((w[3] << 32) if len(w) > 3 else 0), w[2] | ((w[4] << 32) if len(w) > 4 else 0)
    names = lambda bits: frozenset(CAP_NAMES[i] if i < len(CAP_NAMES) else f"cap{i}" for i in range(64) if bits >> i & 1)
    return names(perm), names(inh), bool(w[0] & 1)


def decode_caps(xattr):
    c = _cap_sets(xattr)
    if not c:
        return f"(unreadable: {xattr.hex()})"
    perm, inh, eff = c
    return ",".join(f"cap_{x}" for x in sorted(perm)) + ("=ep" if eff else "=p") + \
        (f" inheritable:{','.join(sorted(inh))}" if inh else "")


def _parse_setcap(text):
    """'cap_a,cap_b=ep' or 'cap_a+ep' (setcap syntax) -> (permitted, inheritable, effective)."""
    perm, inh, eff = set(), set(), False
    for clause in text.split():
        m = re.fullmatch(r"([a-z_,0-9]*)([=+])([eip]*)", clause.strip("\"'"))
        if not m:
            return None
        caps = {c[4:] if c.startswith("cap_") else c for c in m.group(1).split(",") if c}
        if "p" in m.group(3):
            perm |= caps
        if "i" in m.group(3):
            inh |= caps
        if "e" in m.group(3):
            eff = True
    return frozenset(perm), frozenset(inh), eff


def _cap_source(root, path, xattr):
    """A setcap line in the owning package's VERIFIED install script that names this file and grants
    exactly these capabilities, or None."""
    want = _cap_sets(xattr)
    pkg = FILE_PKG.get(path)
    if not want or not pkg:
        return None
    names = {path, "/" + path.lstrip("/").removeprefix("usr/"), os.path.basename(path)}
    for cand in (f"/var/lib/dpkg/info/{pkg}.postinst", f"/var/lib/dpkg/info/{pkg}:amd64.postinst"):
        if cand not in VERIFIED_SCRIPTS:
            continue
        script = (read_target(root, cand) or "").splitlines()
        assigned = {}                                   # simple VAR=value lines (one level, for $VAR / ${VAR})
        for line in script:
            a = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$", line.split("#", 1)[0])
            if a:
                assigned[a.group(1)] = a.group(2).strip()
        for line in script:
            code = line.split("#", 1)[0]
            m = re.search(r"\bsetcap\s+(?:-\S+\s+)*(\"[^\"]*\"|'[^']*'|\S+)", code)
            if not m:
                continue
            named = re.sub(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", lambda x: assigned.get(x.group(1), x.group(0)), code)
            if not _name_hits(named, path, names):
                continue
            spec = m.group(1).strip("\"'")
            if spec == "-":                             # setcap - FILE < CAPSFILE: the text comes from a package file
                f = re.search(r"<\s*(\S+)", code)
                cf = f.group(1).strip("\"'") if f else None
                real = resolve(root, cf) if cf and cf.startswith("/") else None
                if not real or not is_regular(real) or PROVEN.get(rel(root, real)) != sha256_path(real):
                    continue                            # caps file not proven: explains nothing
                spec = read_bytes(real).decode(errors="replace").strip()
            if _parse_setcap(spec) == want:
                return f"the verified install script of {pkg} ({cand}: {code.strip()[:80]})"
    return None


def check_suid(rep, root):
    """SUID/SGID and file capabilities anywhere on the target's root fs and /boot."""
    if not PROVEN:
        rep.add("SUID/SGID + capabilities", "SKIP", "needs the official check in the same run"); return
    found, ok, fail, updated = [], 0, False, []
    SUID_REVIEW.clear()
    pr_suid = Progress("files scanned for special privileges")
    so_lines = _statoverride_lines(root)               # judged every run (pinned as a whole)
    so_v = _STATOVR.get("verdict", "")
    for top in ("/", "/boot"):
        base = resolve(root, top)
        if not base or not os.path.isdir(base):
            continue
        dev = os.lstat(base).st_dev
        for d, dirs, files in os.walk(base):
            keep = []
            for x in dirs:
                try:
                    if os.lstat(os.path.join(d, x)).st_dev == dev:
                        keep.append(x)
                except OSError:
                    pass
            dirs[:] = keep
            for n in files:
                pr_suid.tick()
                p = os.path.join(d, n)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                try:
                    cap = os.getxattr(p, "security.capability", follow_symlinks=False)
                except OSError:
                    cap = None
                if not (st.st_mode & 0o6000 or cap):
                    continue
                r = rel(root, p)
                mode = st.st_mode & 0o7777
                h = sha256_path(p)
                if not cap and PROVEN.get(r) == h and PKG_MODE.get(r) == mode and owner_ok(r, st.st_uid, st.st_gid):
                    ok += 1; continue
                capdesc = decode_caps(cap) if cap else ""
                own = f"{st.st_uid}:{st.st_gid}"
                key, val = f"priv:{r}", f"{h}|{oct(mode)}|{cap.hex() if cap else ''}|{own}"
                old = EXC.approved.get(key)
                pkg_owner = owner_ok(r, st.st_uid, st.st_gid) or bool(_mode_source(root, r, mode, st.st_uid, st.st_gid)) \
                    or _owner_source(root, r, st.st_uid, st.st_gid)
                if old and old.count("|") == 2 and old == val.rsplit("|", 1)[0] and pkg_owner:
                    old = val                  # pin from before owners were recorded: same file, owner explained
                    EXC.approved[key] = val
                v = EXC.judge(key, val)
                if v.startswith("approved"):
                    continue
                # Updated by its package (the new file is proven by Ubuntu's signature) with exactly the mode,
                # capabilities and owner you approved: a normal update, not a change of privilege. The pin moves.
                if old and PROVEN.get(r) == h and (old.split("|", 1)[1:] == val.split("|", 1)[1:] or
                                                   (old.count("|") == 2 and old.split("|", 1)[1:] == val.split("|", 1)[1].rsplit("|", 1)[:1]
                                                    and pkg_owner)):
                    ok += 1; updated.append(r); continue
                # Approved before, same mode/capabilities/owner, new content from a package that could not be
                # verified this run: say exactly that (WARN), instead of a FAIL nobody can ever approve.
                upkg = _unverified_owner(root, r) if old and PROVEN.get(r) != h else None
                if upkg and old.split("|", 1)[1:] == val.split("|", 1)[1:]:
                    found.append(f"{r} mode={oct(mode)} uid={st.st_uid}: CHANGED, NOT VERIFIABLE - its package {upkg} "
                                 f"could not be verified this run (ESM, vendor repository or download error). Same "
                                 f"permissions and owner as approved. If you did not update {upkg.split()[0]}, treat it as "
                                 f"tampering - {v}")
                    continue
                why = []
                if st.st_mode & 0o6000:
                    if PROVEN.get(r) == h:
                        src = _mode_source(root, r, mode, st.st_uid, st.st_gid)
                        if src:
                            why.append(f"SUID/SGID bits {oct(mode)} set after install by {src}")
                        else:
                            why.append(f"SUID/SGID bits {oct(mode)} differ from what its package ships, and nothing "
                                       f"verified sets them"); fail = True
                    else:
                        why.append("NEW SUID/SGID program from software that could not be verified - approve ONLY if "
                                   "YOU installed it (e.g. a browser sandbox or VM helper from its maker)"
                                   if v.startswith("NEW") else "SUID/SGID file not from a verified package")
                        if v.startswith("NEW"):
                            SUID_REVIEW.add(r)
                if cap:
                    src = _cap_source(root, r, cap) if PROVEN.get(r) == h else None
                    if src and pkg_owner:
                        why.append(f"file capabilities {capdesc} set after install by {src}")
                    elif PROVEN.get(r) == h:
                        why.append(f"file capabilities {capdesc} that nothing verified grants (its package does "
                                   f"not set them)"); fail = True
                    else:
                        why.append(f"file capabilities {capdesc}")
                if not pkg_owner and PROVEN.get(r) == h:
                    why.append(f"owner {own} is not what its package sets"); fail = True
                if v.startswith("CHANGED"):
                    fail = True
                found.append(f"{r} mode={oct(mode)} uid={st.st_uid}: {'; '.join(why)} - {v}")
    if not so_v.startswith("approved"):                # show the list it relies on, in full
        found += [f"--- dpkg-statoverride list on your disk ({len(_STATOVR.get('lines', []))} lines) - {so_v}"] + \
            [f"  {_printable(l)}" for l in _STATOVR.get("lines", [])]
    del so_lines
    if updated:
        found.append(f"--- updated by their package, same permissions and capabilities as approved ({len(updated)}): fine")
        found += [f"  {x}" for x in sorted(updated)]
    real = [x for x in found if not x.startswith(("--- updated", "  "))]
    rep.add("SUID/SGID + capabilities", "FAIL" if fail else ("WARN" if real else "OK"),
            f"{ok} proven; {len([x for x in found if not x.startswith(('---', '  '))])} need review", found)


# ================================================================ commands: check / accept

def _fwupd_json(*args):
    out = subprocess.run(["fwupdmgr", *args, "--json", "--no-unreported-check", "--no-remote-check",
                          "--no-metadata-check", "--no-security-fix"], capture_output=True, text=True, timeout=180)
    return json.loads(out.stdout)


def _fwupd_refresh():
    """Fetch the vendors' firmware list from LVFS (signed; fwupd checks the signature). True, or why not."""
    try:
        r = subprocess.run(["fwupdmgr", "refresh", "--force", "--no-unreported-check", "--no-remote-check",
                            "--no-metadata-check"], capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.SubprocessError) as e:
        return f"{type(e).__name__}"
    return True if r.returncode == 0 else ((r.stderr or r.stdout).strip().splitlines() or ["refresh failed"])[-1][:200]


def _fwupd_updates():
    """([lines], note): firmware updates the vendors published for THIS hardware (incl. the Secure Boot
    revocation list, dbx), with urgency and the security issues they fix."""
    try:
        d = _fwupd_json("get-updates")
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        return [], f"{type(e).__name__}"
    if d.get("Error"):
        msg = d["Error"].get("Message", "")
        return ([], None) if "no updat" in msg.lower() or "no upgrades" in msg.lower() else ([], msg[:200])
    out = []
    for dev in d.get("Devices", []):
        rel = (dev.get("Releases") or [{}])[0]
        issues = ", ".join(rel.get("Issues", [])[:6]) if rel.get("Issues") else ""
        out.append(f"   {dev.get('Name')}: {dev.get('Version')} -> {rel.get('Version', '?')} (urgency: {rel.get('Urgency', '?')})"
                   + (f" fixes {issues}" if issues else ""))
    return out, None


def _fw_last(v):
    """The last real value of a pinned firmware item (None for a plain 'missing')."""
    if v is None or v == "missing":
        return None
    return v[len("missing|last="):] if v.startswith("missing|last=") else v


def check_firmware(rep, root):
    """Firmware protections (fwupd's Host Security ID report) and firmware versions, read by the LIVE
    system from the hardware. Pinned at accept; a protection that was passing and now is not = FAIL.
    Attributes about the running (live) Linux are left out: they describe the stick, not your machine."""
    name = "Firmware (fwupd security report)"
    if not shutil.which("fwupdmgr"):
        rep.add(name, "SKIP", "fwupd is not available on this live system: firmware not checked", code="no-fwupd"); return
    online = _fwupd_refresh()
    try:
        sec = _fwupd_json("security")
        devs = _fwupd_json("get-devices", "--no-authenticate")
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        # fwupd is there but failed: NOT the harmless "no fwupd" case - accept refuses this one
        rep.add(name, "SKIP", f"fwupd did not answer ({type(e).__name__}): firmware not checked", code="fwupd-error"); return
    status, lines, info, n = "OK", [], [], 0
    pinned = {k: v for k, v in EXC.approved.items() if k.startswith(FW_PREFIXES)}
    # (an item approved as gone is pinned as "missing|last=<its last real value>": when it comes back,
    #  it is judged against that value, so approving its absence never lowers the bar for its return)
    if sec.get("Error") or not sec.get("SecurityAttributes"):
        bad = any(k.startswith("firmware-hsi:") for k in pinned)
        status = "FAIL" if bad else "WARN"
        lines.append("fwupd's security report is EMPTY or an error" + (" although protections were approved before" if bad else "")
                     + f": {str(sec.get('Error', {}).get('Message', ''))[:120]}")
    upd, upd_note = _fwupd_updates() if online is True else ([], online)
    if upd:
        status = "WARN"
        lines += [f"--- FIRMWARE UPDATES AVAILABLE ({len(upd)}) from the vendors via LVFS (install with: "
                  f"fwupdmgr update, on your normal system)"] + upd
    elif upd_note:
        status = "WARN"; lines.append(f"Could not check for firmware updates: {upd_note}")
    # The firmware's measured fingerprint (TPM PCR0, read by fwupd): pinned with the version. The SAME
    # version with a DIFFERENT measurement means the firmware code changed without an update = FAIL.
    for d in sorted(devs.get("Devices", []), key=lambda x: (x.get("Plugin", ""), x.get("Name", ""), x.get("DeviceId", ""))):
        if "internal" not in (d.get("Flags") or []) or not d.get("Checksums") or not d.get("Version"):
            continue
        key = f"firmware-measure:{d.get('Plugin')}:{d.get('Name')}:{(d.get('DeviceId') or '')[:12]}"
        val = f"{d['Version']}|{','.join(sorted(d['Checksums']))}"
        old = _fw_last(EXC.approved.get(key))
        v = EXC.judge(key, val); n += 1
        if v.startswith("approved"):
            continue
        if v.startswith("CHANGED") and old and val != old and old.split("|", 1)[0] == str(d["Version"]) and _is_system_fw(d):
            status = "FAIL"
            lines.append(f"{d.get('Name')}: MEASURED FIRMWARE CHANGED WITHOUT A VERSION CHANGE (version {d['Version']}, "
                         f"measurement was {old.split('|', 1)[1][:24]}..., now {','.join(sorted(d['Checksums']))[:24]}...) - {v}")
        else:
            status = status if status == "FAIL" else "WARN"
            lines.append(f"{d.get('Name')}: measured fingerprint (TPM PCR0) at version {d['Version']} - {v}")
    for at in sorted(sec.get("SecurityAttributes", []), key=lambda x: x.get("AppstreamId", "")):
        if "runtime-issue" in (at.get("Flags") or []):
            continue
        aid, res, good = at.get("AppstreamId", "?"), at.get("HsiResult", "?"), at.get("HsiResultSuccess")
        key = f"firmware-hsi:{aid}"
        old = _fw_last(EXC.approved.get(key))
        v = EXC.judge(key, res); n += 1
        if good and res != good:
            info.append(f"   {at.get('Name', aid)}: {res} (recommended: {good})")
        if v.startswith("approved"):
            continue
        if v.startswith("CHANGED") and good and old == good and res != good:
            status = "FAIL"; lines.append(f"{at.get('Name', aid)}: WEAKENED {old} -> {res} - {v}")
        else:
            status = status if status == "FAIL" else "WARN"
            lines.append(f"{at.get('Name', aid)}: {res}" + (f" (was {old})" if old else "") + f" - {v}")
    for d in sorted(devs.get("Devices", []), key=lambda x: (x.get("Plugin", ""), x.get("Name", ""), x.get("DeviceId", ""))):
        if "internal" not in (d.get("Flags") or []) or not d.get("Version"):
            continue
        key = f"firmware-version:{d.get('Plugin')}:{d.get('Name')}:{(d.get('DeviceId') or '')[:12]}"
        old = _fw_last(EXC.approved.get(key))
        v = EXC.judge(key, str(d["Version"])); n += 1
        if not v.startswith("approved"):
            status = status if status == "FAIL" else "WARN"
            lines.append(f"{d.get('Name')} ({d.get('Plugin')}): version {d['Version']}" + (f" (was {old})" if old else "")
                         + f" - {v}" + ("   <- Secure Boot keys" if d.get("Plugin") in ("uefi_pk", "uefi_kek", "uefi_db") else ""))
    # approved items that fwupd does not report any more: never silently dropped
    for k in sorted(set(pinned) - set(EXC.items)):
        last = _fw_last(pinned[k])
        if EXC.judge(k, "missing" + (f"|last={last}" if last else "")).startswith("approved"):
            continue                                   # you already approved that it is gone
        severe = k.startswith("firmware-hsi:") or (k.startswith("firmware-measure:") and ":System Firmware:" in k)
        status = status if status == "FAIL" else "WARN"
        lines.append(f"NO LONGER REPORTED: {k.split(':', 1)[1]} (approved: {pinned[k][:60]})"
                     + ("  <- a firmware protection/measurement can no longer be confirmed: approve only if YOU "
                        "changed BIOS settings or updated the firmware" if severe else ""))
    if info:
        lines += ["--- protections not at the recommended setting (information; fix in BIOS setup or ask the maker):"] + info
    rep.add(name, status, f"{n} firmware items compared with the approved state", lines)


FW_PREFIXES = ("firmware-measure:", "firmware-hsi:", "firmware-version:")


def _is_system_fw(d):
    """The PCR0 'same version, different measurement' rule is for the BIOS itself; other measured
    items (e.g. the Secure Boot revocation list) change with ordinary updates and only WARN."""
    return d.get("Plugin") == "uefi_capsule" and d.get("Name") == "System Firmware"


ALL_CHECKS = ["rules", "official", "pyc", "unowned", "ldcache", "accounts", "initrd", "boot", "snaps", "suid", "firmware", "baseline"]


def _close_archive():
    if ARCHIVE.get("snap"):
        ARCHIVE["snap"].close(); ARCHIVE["snap"] = None


def cmd_check(a):
    cfg = load_json(os.path.join(a.usb, "config.json"), {})
    home = cfg["home"]
    only = set(a.only.split(",")) if a.only else None
    partial = bool(only or a.limit or a.packages)
    want = lambda k: only is None or k in only
    rep = Report(partial)
    rep.steps = sum(1 for k in ALL_CHECKS if want(k))
    EXC.load(a.usb)
    print(f"Checking {a.root} (read-only)\n", flush=True)
    if want("rules"):
        rep.guard("Rules", check_rules, rep, a.root, a.usb, home)
    if want("official"):
        rep.guard("Official package hashes", check_official, rep, a.root, a.limit,
                  set(a.packages.split(",")) if a.packages else None)
    for k, name, fn, extra in (("pyc", "Python bytecode", check_pycache, ()),
                               ("unowned", "Files not from any verified package", check_unowned, ()),
                               ("ldcache", "Library cache", check_ldcache, ()),
                               ("accounts", "Accounts", check_accounts, ()),
                               ("initrd", "initrd", check_initrd, (a.usb,)),
                               ("boot", "Bootloader", check_bootloader, (a.usb,)),
                               ("snaps", "Snaps", check_snaps, ()),
                               ("suid", "SUID/SGID + capabilities", check_suid, ()),
                               ("firmware", "Firmware", check_firmware, ())):
        if want(k):
            rep.guard(name, fn, rep, a.root, *extra)
    if want("baseline"):
        rep.guard("Baseline", check_baseline, rep, a.root, a.usb, home)
    _close_archive()
    txt, verdict = rep.write(a.usb, a.root, " ".join(sys.argv[2:]))
    print(f"\nOVERALL: {verdict}\nFull report: {txt}")
    if not partial and not verdict.startswith("FAIL"):
        print("Read the report. If every NEW/CHANGED item is something you expect, record it with:  integrity accept")
    return 0 if verdict == "OK" else 1


def repair_events(usb):
    """How many restores and undos ever ran with this stick: a counter on the stick, never the clock
    (a clock set ahead must not decide which repair is 'the last' or whether one ran after a check)."""
    d = load_json(os.path.join(usb, "restore-backups", "events.json"), {}) or {}
    n = d.get("n", 0) if isinstance(d, dict) else 0
    return n if isinstance(n, int) and n >= 0 else 0


def bump_repair_events(usb):
    """Count one more restore/undo (before it changes anything). Returns the new number."""
    base = os.path.join(usb, "restore-backups")
    os.makedirs(base, mode=0o700, exist_ok=True)
    n = repair_events(usb) + 1
    tmp = os.path.join(base, f".events.{os.getpid()}")
    with open(tmp, "w") as f:
        json.dump({"n": n}, f); f.flush(); os.fsync(f.fileno())
    os.replace(tmp, os.path.join(base, "events.json"))
    return n


def last_repair(usb):
    """The most recent restore: highest sequence number recorded in its manifest (older ones, from
    before the counter existed, come first, by name). None if there is none."""
    base = os.path.join(usb, "restore-backups")
    runs = []
    for n in (os.listdir(base) if os.path.isdir(base) else []):
        d = os.path.join(base, n)
        if os.path.isdir(d) and not os.path.islink(d):
            m = load_json(os.path.join(d, "manifest.json"), {}) or {}
            seq = m.get("seq", -1) if isinstance(m, dict) and isinstance(m.get("seq", -1), int) else -1
            runs.append((seq, n))
    return max(runs)[1] if runs else None


def latest_report(usb, explicit=None):
    """The report to act on. --report names it exactly (the guided start passes the one its own check
    wrote). Otherwise the newest by name - but never one stamped in the future (a forged clock)."""
    if explicit:
        p = os.path.realpath(explicit)
        if os.path.dirname(p) != os.path.realpath(os.path.join(usb, "reports")) or not p.endswith(".json.gz"):
            sys.exit(f"--report must be a report of this stick: {explicit}")
        return p, load_json(p)
    now = time.strftime("%Y-%m-%d_%H%M%S", time.localtime(time.time() + 600))   # same clock as the names
    reps = sorted(r for r in glob.glob(os.path.join(usb, "reports/*.json.gz")) if os.path.basename(r) <= now + ".json.gz")
    return (reps[-1], load_json(reps[-1])) if reps else (None, None)


def _printable(text):
    """Text from the disk (file names, link targets) shown in a plan: control characters are escaped so
    nothing can start a new line, fake a PLAN-HASH line or hide text with terminal codes."""
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in str(text))


def approval_summary(rpt):
    """The approval in plain words: first what needs YOUR judgement, then one line per routine group.
    Counted from the report's own lines; the full list follows unchanged."""
    secs = [x for x in (rpt or {}).get("sections", []) if x["status"] in ("WARN", "FAIL")]
    pend = lambda sec: [l for l in sec["lines"] if re.search(r"NEW \(review\)|CHANGED since approval|UNPROVEN", l)]
    att, routine = [], []
    for sec in secs:
        name, lines = sec["name"], pend(sec)
        if name.startswith("Official"):
            third = [l for l in lines if " from " in l and "NOT verified" not in l and "the package ships" not in l]
            unver = [l for l in lines if "NOT verified against any signature" in l]
            perms = [l for l in lines if "the package ships" in l]
            if unver:
                att.append(f"{len(unver)} installed packages could NOT be verified (removed leftovers, Ubuntu Pro, ...): "
                           + "; ".join(l.split(" - ")[0] for l in unver[:6]) + (" ..." if len(unver) > 6 else ""))
            if third:
                routine.append(f"{len(third)} programs from other makers, each verified with its maker's key: "
                               + ", ".join(sorted({l.split()[0] for l in third})[:8]) + (" ..." if len(third) > 8 else ""))
            if perms:
                routine.append(f"{len(perms)} folders/files whose owner or permissions the system set after install "
                               f"(printing, sssd, apt, logs, ...)")
        elif name.startswith("Files not from"):
            mine = [l for l in lines if "/usr/local/" in l]
            boot = [l for l in lines if l.strip().startswith("/boot/")]
            svc = [l for l in lines if "/etc/systemd/system/" in l and not "snap-" in l and "snap." not in l]
            snaps = [l for l in lines if "/etc/systemd/system/" in l and ("snap-" in l or "snap." in l)]
            rest = [l for l in lines if l not in mine + boot + svc + snaps]
            if mine:
                att.append(f"{len(mine)} of YOUR OWN programs in /usr/local are new or changed: "
                           + "; ".join(l.split()[0] for l in mine[:6]) + " - approve only if you made these changes")
            if svc:
                att.append(f"{len(svc)} system services (/etc/systemd/system) new or changed: "
                           + "; ".join(l.split()[0].rsplit("/", 1)[-1] for l in svc[:6]))
            if snaps:
                routine.append(f"{len(snaps)} snap mount units (installed or updated snaps)")
            if boot:
                routine.append(f"{len(boot)} items in /boot (boot menu rewritten by updates, kernel links, ...)")
            if rest:
                routine.append(f"{len(rest)} other files no package explains (e.g. /etc/fstab, leftovers of removed "
                               f"kernels) - see the list")
        elif name.startswith("initrd"):
            unp = [l for l in lines if "UNPROVEN" in l and not l.startswith("UNPROVEN BOOT CONTENT")]
            if unp:
                att.append(f"{len(unp)} files inside the startup images (initrd) that nothing explains: "
                           + "; ".join(l.split(" - ")[0] for l in unp[:4]) + " - expected only if your keyboard "
                           "setup or passwords changed")
            elif lines:
                routine.append(f"{len(lines)} startup-image (initrd) items")
        elif lines or sec["lines"]:
            routine.append(f"{name}: {sec['summary']}")
    if any('Unattended-Upgrade "0"' in l for sec in secs for l in sec["lines"]):
        att.insert(0, "Automatic SECURITY UPDATES are switched OFF on this computer (APT::Periodic::Unattended-Upgrade "
                      "\"0\"): switch them back on unless YOU turned them off on purpose")
    out = ["=== IN SHORT ==="]
    if att:
        out += ["NEEDS YOUR JUDGEMENT (approve only if each of these is something you did):"] + [f"  ! {x}" for x in att]
    if routine:
        out += ["Routine after updates and settings (expected, shown in full below):"] + [f"  - {x}" for x in routine]
    return out


def plan_gate(a, lines, question):
    """Show a plan and get ONE confirmation for exactly that plan.
    --plan-only: print the plan and its hash, change nothing (the guided start uses this to show you the
    plan in a YES/NO dialog). --expect-plan HASH: you already said YES to the plan with that hash; it is
    recomputed now and must be identical, otherwise nothing is done. Otherwise: ask on the terminal."""
    lines = [_printable(l) for l in lines]
    h = sha256_bytes("\n".join(lines).encode())[:16]
    if a.plan_only:
        print("\n".join(lines)); print(f"PLAN-HASH: {h}"); sys.exit(0)
    print("\n".join(lines))
    if a.expect_plan:
        if a.expect_plan != h:
            sys.exit("The plan is not the one you approved (something changed in between). Nothing changed.")
        return
    if input(f"{question} Type YES: ").strip() != "YES":
        sys.exit("Nothing changed.")


def cmd_accept(a):
    cfg = load_json(os.path.join(a.usb, "config.json"), {})
    home = cfg["home"]
    path, rpt = latest_report(a.usb, a.report)
    problems, rules_only_fail = [], False
    if not rpt or not isinstance(rpt, dict):
        problems.append("there is no check report")
    else:
        secs = rpt.get("sections", [])
        if rpt.get("boot_id") != boot_id():
            problems.append("the latest report is from an earlier session")
        if not rpt.get("complete"):
            problems.append("the latest report is from a partial run (--only/--limit/--packages)")
        if time.time() - rpt.get("time", 0) > 6 * 3600:
            problems.append("the latest report is older than 6 hours")
        for s in secs:
            if s["status"] == "SKIP" and s.get("code") not in ("first-run", "no-snaps", "no-fwupd"):   # not fwupd-error
                problems.append(f"'{s['name']}' did not run ({s['summary']})")
            full = s.get("full") or {}
            if full.get("incomplete_reasons"):
                problems.append(f"'{s['name']}' was incomplete ({', '.join(full['incomplete_reasons'])})")
            if full.get("incomplete"):
                problems.append(f"'{s['name']}' was incomplete")
        fails = [s for s in secs if s["status"] == "FAIL"]
        rules_only_fail = bool(fails) and all(s["name"].startswith("Rules file") and (s.get("full") or {}).get("rules_changed")
                                              for s in fails)
        if fails and not rules_only_fail:
            problems.append("the latest report has FAIL results: fix or restore first")
        rb = os.path.join(a.usb, "restore-backups")
        if isinstance(rpt.get("repair_events"), int):
            if repair_events(a.usb) != rpt["repair_events"]:
                problems.append("a restore or undo ran after that check")
        elif os.path.isdir(rb) and any(os.path.getmtime(os.path.join(rb, x)) > rpt.get("time", 0) for x in os.listdir(rb)):
            problems.append("a restore or undo ran after that check")
        bsec = next((s for s in secs if s["name"] == "Baseline"), None)
        want = ((bsec or {}).get("full") or {}).get("state_digest")
        if not want:
            problems.append("the report has no record of the checked state (run a full check)")
        elif state_digest(a.root, home) != want:
            problems.append("files changed since that check (an undo, or any edit): run `integrity check` again")
    mdl = resolve_parent(a.root, f"{home}/.claude/CLAUDE.md")
    mdr = resolve(a.root, f"{home}/.claude/CLAUDE.md")
    if claude_settings(a.usb)["rules_file"] and (not mdl or os.path.islink(mdl) or not mdr or not is_regular(mdr)):
        problems.append("~/.claude/CLAUDE.md is a symlink or not a plain file: make it a plain file first")
    for lp, txt in home_links(a.root, home):
        problems.append(f"{lp} is a symlink (-> {_printable(txt)}): make it a plain folder/file first")
    if problems and not a.force:
        sys.exit("Cannot accept:\n  - " + "\n  - ".join(problems) + "\nRun a full `integrity check` (online) first.")
    plan = []
    if rules_only_fail:
        sec = next(s for s in rpt["sections"] if s["name"].startswith("Rules file"))
        plan += ["YOUR RULES FILE CLAUDE.md CHANGED since the last accept. Only approve if YOU made this change:"] + \
                ["   " + l for l in sec["lines"]] + [""]
        if not a.plan_only and not a.expect_plan:
            print("\n".join(_printable(l) for l in plan))
            if input("Is this change yours and intended? Type NEW RULES to accept it: ").strip() != "NEW RULES":
                sys.exit("Not accepted.")
    exc = load_json(path[:-8] + ".exceptions.json", {}) if path else {}
    kept = []
    if any(s["name"].startswith("Firmware") and s["status"] == "SKIP" for s in (rpt or {}).get("sections", [])):
        old_appr = load_json(os.path.join(a.usb, "reference/approved.json"), {}) or {}
        kept = [k for k in old_appr if k.startswith(FW_PREFIXES) and k not in exc]
        for k in kept:
            exc[k] = old_appr[k]                   # not re-checked this time: keep, never drop
    kinds = {}
    for k in exc:
        kinds[k.split(":")[0]] = kinds.get(k.split(":")[0], 0) + 1
    plan += [f"Report: {os.path.basename(path or '')}",
             f"This approves {len(exc)} items exactly as they are now (pinned by hash): "
             + ", ".join(f"{v} {k}" for k, v in sorted(kinds.items())),
             "It also records the baseline, your Claude config and copies of /boot + EFI files on this stick."]
    if kept:
        plan.append(f"{len(kept)} firmware approvals are KEPT unchanged (the firmware check did not run this time).")
    plan += [""] + approval_summary(rpt) + ["", "=== EVERYTHING THIS APPROVES, IN FULL (the same text as the report) ==="]
    for sec_ in (rpt or {}).get("sections", []):
        if sec_["status"] in ("WARN", "FAIL"):
            plan += ["", f"--- [{sec_['status']}] {sec_['name']}: {sec_['summary']}"] + [f"  {l}" for l in sec_["lines"]]
    plan.append("")
    plan += [
             f"(approval list fingerprint {sha256_bytes(json.dumps(exc, sort_keys=True).encode())[:16]})"]
    plan_gate(a, plan, "Accept this as your trusted state?")
    refd = os.path.join(a.usb, "reference")
    os.makedirs(refd, mode=0o700, exist_ok=True); os.chmod(refd, 0o700)
    os.makedirs(os.path.join(a.usb, "baseline"), exist_ok=True)
    # Everything is written to a staging folder first; only when ALL of it succeeded is it swapped in.
    stage = os.path.join(a.usb, "reference.new")
    shutil.rmtree(stage, ignore_errors=True); os.makedirs(stage, mode=0o700)
    try:
        state = build_state(a.root, home)
        with gzip.open(os.path.join(stage, "baseline.json.gz"), "wt") as f:
            json.dump({"created": time.strftime("%Y-%m-%d %H:%M"), "files": state}, f)
        with open(os.path.join(stage, "rules.json"), "w") as f:
            json.dump(rules_snapshot(a.root, home), f, indent=1)
        save_claude_reference(a.root, home, os.path.join(stage, "claude"),
                              required=(".claude/CLAUDE.md",) if claude_settings(a.usb)["rules_file"] else ())
        save_boot_reference(a.root, os.path.join(stage, "boot"))
        offr = next((s for s in ((rpt or {}).get("sections") or []) if s.get("name", "").startswith("Official")), None)
        vers = ((offr or {}).get("full") or {}).get("versions")
        if vers:          # the package state these boot copies belong to (restore compares with it)
            with open(os.path.join(stage, "boot", "packages.json"), "w") as f:
                json.dump(vers, f, indent=1)
        with open(os.path.join(stage, "approved.json"), "w") as f:
            json.dump(exc, f, indent=1)
    except Exception as e:
        shutil.rmtree(stage, ignore_errors=True)
        sys.exit(f"Accept stopped before changing anything on the stick: {type(e).__name__}: {e}")
    _commit_reference(a.usb, stage)
    print(f"Accepted: baseline of {len(state)} files, rules reference, {len(exc)} approvals, boot copies.")


def _commit_reference(usb, stage):
    refd, old = os.path.join(usb, "reference"), os.path.join(usb, "reference.old")
    shutil.rmtree(old, ignore_errors=True); os.makedirs(old, mode=0o700)
    for name in ("claude", "boot"):
        if os.path.exists(os.path.join(refd, name)):
            os.replace(os.path.join(refd, name), os.path.join(old, name))
        os.replace(os.path.join(stage, name), os.path.join(refd, name))
    for name in ("rules.json", "approved.json"):
        os.replace(os.path.join(stage, name), os.path.join(refd, name))
    bp = os.path.join(usb, "baseline/baseline.json.gz")
    if os.path.exists(bp):
        os.replace(bp, os.path.join(usb, f"baseline/previous-{time.strftime('%Y-%m-%d_%H%M%S')}.json.gz"))
    os.replace(os.path.join(stage, "baseline.json.gz"), bp)
    shutil.rmtree(stage, ignore_errors=True); shutil.rmtree(old, ignore_errors=True)


COPY_CAP = 1 << 30


def _copy_regular_or_link(src, dst, *a, **k):
    """Copy a file or symlink to the stick, streaming, never following links. Huge or sparse files
    (a classic way to exhaust RAM or fill the stick) are refused with an error, never half-copied."""
    st = os.lstat(src)
    if stat.S_ISLNK(st.st_mode):
        os.symlink(os.readlink(src), dst)
    elif stat.S_ISREG(st.st_mode):
        with _open_regular(src) as fi:
            fst = os.fstat(fi.fileno())
            if fst.st_size > COPY_CAP:
                raise OSError(errno.EFBIG, f"{fst.st_size} bytes: too large to copy", src)
            if fst.st_size > (1 << 20) and fst.st_blocks * 512 < fst.st_size // 2:
                raise OSError(errno.EFBIG, "sparse file: refused", src)
            if fst.st_size + (64 << 20) > shutil.disk_usage(os.path.dirname(dst)).free:
                raise OSError(errno.ENOSPC, "not enough room on the stick", src)
            try:
                with open(dst, "wb") as fo:
                    shutil.copyfileobj(fi, fo, 1 << 20)
            except BaseException:
                if os.path.lexists(dst):
                    os.unlink(dst)
                raise
        shutil.copystat(src, dst, follow_symlinks=False)
    # device nodes, fifos, sockets are never copied


def save_claude_reference(root, home, dst, required=()):
    """Copy the Claude config into dst (a NEW folder). A symlinked item, or a required item that is
    missing, stops the copy with an error: an approved copy is never silently thinner than before."""
    if os.path.exists(dst):
        shutil.rmtree(dst)
    os.makedirs(dst, mode=0o700)
    present = []
    for it in CLAUDE_ITEMS:
        link = resolve_parent(root, f"{home}/{it}")
        real = resolve(root, f"{home}/{it}")
        if link and os.path.islink(link):
            raise OSError(errno.ELOOP, f"~/{it} is a symlink -> {os.readlink(link)}: make it a plain file/folder first")
        if not link or not real or not inside(root, real) or not os.path.lexists(real):
            if it in required:
                raise OSError(errno.ENOENT, f"~/{it} is missing")
            continue
        out = os.path.join(dst, it)
        if os.path.isdir(real):
            shutil.copytree(real, out, symlinks=True, copy_function=_copy_regular_or_link); present.append(it)
        elif is_regular(real):
            os.makedirs(os.path.dirname(out), exist_ok=True); _copy_regular_or_link(real, out); present.append(it)
        elif it in required:
            raise OSError(errno.EINVAL, f"~/{it} is not a plain file")
    with open(os.path.join(dst, ".items"), "w") as f:
        f.write("\n".join(present))


def save_boot_reference(root, dst):
    if os.path.exists(dst):
        shutil.rmtree(dst)
    files = [p for p in tlist(root, "/boot", "initrd.img-*")[0] + tlist(root, "/boot/grub", "grub.cfg")[0]
             + _esp_files(root) if is_regular(p)]
    manifest = {}
    for p in files:
        r = rel(root, p)
        out = os.path.join(dst, "files", r.lstrip("/"))
        os.makedirs(os.path.dirname(out), exist_ok=True)
        _copy_regular_or_link(p, out)
        st = os.lstat(p)
        manifest[r] = {"sha256": sha256_path(out), "mode": st.st_mode & 0o7777, "uid": st.st_uid, "gid": st.st_gid}
    os.makedirs(dst, exist_ok=True)
    with open(os.path.join(dst, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=1)


# ================================================================ restore / undo

class Unsafe(Exception):
    pass


def _atomic_write(final, data, mode, uid, gid, notes):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(final), prefix=".integrity-")   # fresh name: no planted link
    try:
        os.write(fd, data)
        try:
            os.fchown(fd, uid, gid)
        except PermissionError:
            notes.append(f"could not set owner of {final} (not root)")
        os.fchmod(fd, mode)                   # after chown, which clears setuid bits
        os.close(fd); fd = None
        os.replace(tmp, final)                # replaces a symlink itself, never its target
    except BaseException:
        if fd is not None:
            os.close(fd)
        if os.path.lexists(tmp):
            os.unlink(tmp)
        raise


class Restorer:
    """Writes never follow a symlink, never leave the target, and every old file is saved first."""

    def __init__(self, usb, root):
        self.root, self.usb = root, usb
        self.stamp = time.strftime("%Y-%m-%d_%H%M%S")
        self.dir = os.path.join(usb, "restore-backups", self.stamp)
        self.manifest, self.ops, self.notes, self.saved = [], [], [], set()
        self.claude_owner = (0, 0)

    def target(self, path, nolinks=False):
        """Physical location for a target path: parent resolved inside the target, last part not followed.
        nolinks: refuse if any folder on the way is a symlink (except the standard /bin->usr/bin style links)."""
        if nolinks:
            cur = ""
            for part in [x for x in path.split("/") if x][:-1]:
                cur += "/" + part
                lp = tpath(self.root, cur)
                if os.path.islink(lp) and not (cur in USRMERGE and os.readlink(lp) == USRMERGE[cur]):
                    raise Unsafe(f"{path}: folder {cur} is a symlink -> {os.readlink(lp)}; not touched, fix manually")
        final = resolve_parent(self.root, path)
        parent = os.path.dirname(final) if final else None
        if not final or not inside(self.root, parent):
            raise Unsafe(f"{path}: resolves outside the target")
        if os.path.islink(parent) or not os.path.isdir(parent):
            raise Unsafe(f"{path}: parent is not a real directory")
        return final

    def backup(self, final):
        if final in self.saved:                # keep the ORIGINAL version only
            return
        e = {"path": final, "existed": os.path.lexists(final)}
        if e["existed"]:
            st = os.lstat(final)
            e.update(mode=st.st_mode & 0o7777, uid=st.st_uid, gid=st.st_gid, link=stat.S_ISLNK(st.st_mode))
            if stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
                dst = os.path.join(self.dir, "files", final.lstrip("/"))
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                _copy_regular_or_link(final, dst)
                e["copy"] = dst
            elif not stat.S_ISDIR(st.st_mode):
                e["special"] = special_desc(st)   # never read; recorded only
        self.saved.add(final)
        self.manifest.append(e)
        self.save_manifest()

    def created_dir(self, path):
        self.manifest.append({"path": path, "existed": False, "dir": True})
        self.save_manifest()

    def save_manifest(self):
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        with open(os.path.join(self.dir, "manifest.json"), "w") as f:
            json.dump({"root": self.root, "seq": getattr(self, "seq", -1), "entries": self.manifest}, f, indent=1)

    def write(self, final, data, mode, uid, gid):
        self.backup(final)
        _atomic_write(final, data, mode, uid, gid, self.notes)
        for e in self.manifest:
            if e["path"] == final:
                e["written"] = sha256_bytes(data)
        self.save_manifest()

    def remove(self, final):
        self.backup(final)
        if os.path.islink(final) or (os.path.lexists(final) and not os.path.isdir(final)):
            os.unlink(final)


def _path_state(p):
    """What is at p now, for 'changed since the repair?': file hash, link text, folder, or absent."""
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        return ["absent"]
    except OSError as e:
        return ["unreadable", e.errno]
    if stat.S_ISLNK(st.st_mode):
        return ["link", os.readlink(p)]
    if stat.S_ISREG(st.st_mode):
        return ["file", sha256_path(p)]
    if stat.S_ISDIR(st.st_mode):
        return ["dir"]
    return ["special", st.st_mode]


def plan_claude(r, root, home, usb):
    ref = os.path.join(usb, "reference/claude")
    rules = load_json(os.path.join(usb, "reference/rules.json"), {}) or {}
    if not os.path.isdir(ref):
        r.notes.append("No Claude reference on the USB yet (run `accept` after a clean check)."); return
    try:
        present = open(os.path.join(ref, ".items")).read().split()
    except OSError:
        r.notes.append("The Claude reference on the USB is incomplete (no item list): Claude config not restored. "
                       "Run a check and `accept` again."); return
    hreal, hlink = resolve(root, home), resolve_parent(root, home)
    if not hreal or not inside(root, hreal) or (hlink and os.path.islink(hlink)) or not os.path.isdir(hreal):
        r.notes.append(f"{home} is a symlink or missing: Claude config not restored. Fix it manually."); return
    st = os.lstat(hreal)
    r.claude_owner = (st.st_uid, st.st_gid)

    def comps_ok(path):     # no symlinked directory between home and the item
        cur = hreal
        for part in path.split("/")[:-1]:
            cur = os.path.join(cur, part)
            if os.path.islink(cur):
                r.notes.append(f"{rel(root, cur)} is a symlink -> {os.readlink(cur)}; {path} not restored, fix manually")
                return False
        return True

    def add(desc, op):
        r.ops.append(("claude", desc, op))

    def ref_entries(src):    # (src path, kind, link text) for files and symlinks in a reference folder
        out = []
        for d, dirs, fs in os.walk(src):
            for x in fs + [x for x in dirs if os.path.islink(os.path.join(d, x))]:
                p = os.path.join(d, x)
                out.append((p, "l" if os.path.islink(p) else "f", os.readlink(p) if os.path.islink(p) else None))
        return out

    def through_link(b):    # is any folder between the home and b a symlink (removed by this plan)?
        cur = os.path.dirname(b)
        while cur.startswith(hreal + "/"):
            if os.path.islink(cur):
                return True
            cur = os.path.dirname(cur)
        return False

    def sync(src_p, kind, ltxt, b):
        if kind == "l":
            if through_link(b) or not (os.path.islink(b) and os.readlink(b) == ltxt):
                if os.path.lexists(b):
                    add(f"{rel(root, b)}: remove (differs from reference)", ("remove", b, None))
                add(f"{rel(root, b)}: recreate symlink -> {ltxt}", ("link", b, ltxt))
        elif through_link(b) or os.path.islink(b) or not is_regular(b) or sha256_path(src_p) != sha256_path(b):
            if os.path.lexists(b) and not is_regular(b):
                add(f"{rel(root, b)}: remove (not a regular file)", ("remove", b, None))
            add(f"{rel(root, b)}: restore from USB reference", ("put", b, src_p))

    for it in CLAUDE_ITEMS:
        if not comps_ok(it):
            continue
        src, tgt = os.path.join(ref, it), os.path.join(hreal, it)
        if os.path.islink(tgt) and not os.path.islink(src):
            add(f"{rel(root, tgt)}: unlink symlink -> {os.readlink(tgt)} (its target is not touched)", ("remove", tgt, None))
            if it in present and os.path.isdir(src):
                for p, kind, ltxt in ref_entries(src):
                    b = os.path.join(tgt, os.path.relpath(p, src))
                    add(f"{rel(root, b)}: restore from USB reference", ("link", b, ltxt) if kind == "l" else ("put", b, p))
            elif it in present:
                add(f"{rel(root, tgt)}: restore from USB reference", ("put", tgt, src))
            continue
        if it not in present:
            if os.path.lexists(tgt) and not os.path.isdir(tgt):
                add(f"{rel(root, tgt)}: remove (not in approved reference)", ("remove", tgt, None))
            elif os.path.isdir(tgt):
                for d, dirs, fs in os.walk(tgt):
                    for x in fs + [x for x in dirs if os.path.islink(os.path.join(d, x))]:
                        add(f"{rel(root, os.path.join(d, x))}: remove (not in approved reference)",
                            ("remove", os.path.join(d, x), None))
            continue
        if os.path.isdir(src) and not os.path.islink(src):
            entries = ref_entries(src)
            known = {os.path.join(tgt, os.path.relpath(p, src)) for p, _, _ in entries}
            if os.path.isdir(tgt):
                for d, dirs, fs in os.walk(tgt):
                    for x in fs + [x for x in dirs if os.path.islink(os.path.join(d, x))]:
                        p = os.path.join(d, x)
                        if p not in known:
                            add(f"{rel(root, p)}: remove (not in approved reference)", ("remove", p, None))
            for p, kind, ltxt in entries:
                sync(p, kind, ltxt, os.path.join(tgt, os.path.relpath(p, src)))
        else:
            sync(src, "l" if os.path.islink(src) else "f", os.readlink(src) if os.path.islink(src) else None, tgt)
    refmd = os.path.join(ref, ".claude/CLAUDE.md")
    bkrel = claude_settings(usb)["backup"]
    bk = os.path.join(hreal, bkrel) if bkrel else None
    if bk and is_regular(refmd) and comps_ok(bkrel):
        sync(refmd, "f", None, bk)
    cjp = os.path.join(hreal, ".claude.json")
    if os.path.islink(cjp):
        r.notes.append(f"{rel(root, cjp)} is a symlink -> {os.readlink(cjp)}: MCP servers NOT cleaned. "
                       "Replace it with a plain file by hand, then check again.")
    elif os.path.lexists(cjp) and not is_regular(cjp):
        r.notes.append(f"{rel(root, cjp)} is not a plain file: MCP servers NOT cleaned, fix by hand.")
    elif is_regular(cjp):
        raw = read_bytes(cjp) if os.lstat(cjp).st_size <= 64 << 20 else None
        servers = parse_claude_json(raw) if raw is not None else None
        want = rules.get("mcp_hash", {})
        if servers is None:
            r.notes.append(f"{rel(root, cjp)} cannot be parsed (not strict UTF-8 JSON of the usual shape): "
                           "MCP servers NOT cleaned. Fix or remove it by hand, then check again.")
        else:
            now = mcp_hashes(servers)
            for name, h in now["global"].items():
                if (want.get("global") or {}).get(name) != h:
                    add(f"{rel(root, cjp)}: remove global MCP server '{name}': new or changed",
                        ("mcp_del", cjp, ("global", None, name)))
            for proj, srv in now["projects"].items():
                for name, h in srv.items():
                    if ((want.get("projects") or {}).get(proj) or {}).get(name) != h:
                        add(f"{rel(root, cjp)}: remove MCP server '{name}' (project {proj}): new or changed",
                            ("mcp_del", cjp, ("project", proj, name)))


def _make_dirs(r, d):
    """Create missing folders (inside the target) owned by the home's owner, recorded for undo."""
    missing = []
    while not os.path.isdir(d):
        if os.path.lexists(d):
            raise Unsafe(f"{d}: exists and is not a folder")
        missing.append(d); d = os.path.dirname(d)
    for m in reversed(missing):
        if not inside(r.root, os.path.dirname(m)) or os.path.islink(os.path.dirname(m)):
            raise Unsafe(f"{m}: outside the target")
        os.mkdir(m, 0o755)
        os.chmod(m, 0o755)                   # the tool runs with umask 077
        try:
            os.chown(m, *r.claude_owner)
        except PermissionError:
            r.notes.append(f"could not set owner of {m} (not root)")
        r.created_dir(m)


def run_claude_op(r, op, tgt, arg):
    uid, gid = r.claude_owner
    if not inside(r.root, os.path.dirname(tgt)):
        raise Unsafe(f"{tgt}: outside the target")
    _make_dirs(r, os.path.dirname(tgt))
    final = r.target(rel(r.root, tgt), nolinks=True)
    if op == "remove":
        r.remove(final)
    elif op == "link":
        r.backup(final)
        if os.path.lexists(final) and not os.path.isdir(final):
            os.unlink(final)
        os.symlink(arg, final)
        try:
            os.lchown(final, uid, gid)
        except PermissionError:
            pass
    elif op == "put":
        mode = 0o444 if final.endswith("/.claude/CLAUDE.md") and claude_settings(r.usb)["readonly"] \
            else (os.lstat(arg).st_mode & 0o777)   # approved mode
        r.write(final, read_bytes(arg), mode, uid, gid)
    elif op == "mcp_del":
        scope, proj, name = arg
        if not is_regular(final) or os.lstat(final).st_size > 64 << 20:
            raise Unsafe(f"{final}: no longer a plain file of sane size")
        cj = json.loads(read_bytes(final).decode("utf-8", errors="strict"))
        (cj["mcpServers"] if scope == "global" else cj["projects"][proj]["mcpServers"]).pop(name, None)
        st = os.lstat(final)
        r.write(final, json.dumps(cj, indent=2).encode(), st.st_mode & 0o777, st.st_uid, st.st_gid)


def _ids(root):
    """name -> id from the target's passwd/group: FIRST match (like glibc); duplicated names are ambiguous."""
    out = {}
    for src in ("/etc/passwd", "/etc/group"):
        ids, dup = {}, set()
        for line in (read_target(root, src) or "").splitlines():
            f = line.split(":")
            if len(f) > 3 and f[2].isdigit():
                if f[0] in ids:
                    dup.add(f[0])
                else:
                    ids[f[0]] = int(f[2])
        out[src] = (ids, dup)
    return out


def _owner_for(ids, notes, path, uname, gname, uid, gid):
    def pick(table, name, num):
        ids_, dup = table
        if name == "root":
            return 0
        if name in dup:
            notes.append(f"{path}: name '{name}' appears more than once on the target; used the package's number {num}")
            return num
        v = ids_.get(name)
        return v if v is not None and v < 1000 else num
    return pick(ids["/etc/passwd"], uname, uid), pick(ids["/etc/group"], gname, gid)


def restore_packages(r, root, wanted_by_pkg, origins):
    pkgs = {p["name"]: p for p in parse_status(root)}
    codes = release_codes(read_target(root, "/etc/os-release") or "")
    if not codes[0] or codes != live_codename():
        return [], [f"{n}: target release differs from this USB" for n in wanted_by_pkg]
    arches = sorted({p["arch"] for p in pkgs.values() if p["arch"] not in ("all", "")}) or ["amd64"]
    work = tempfile.mkdtemp(prefix="integrity-restore-")
    EXC.load(r.usb)
    idx = apt_index(root, work, arches, codes[0], codes[1])[0]
    diversions, dh = parse_diversions(root)
    if diversions and EXC.approved.get("diversions") != dh:
        r.notes.append("dpkg diversions are not approved: files are written to their package path, not a diverted one")
        diversions = {}
    ids = _ids(root)
    fixed, failed = [], []
    for name, paths in wanted_by_pkg.items():
        try:
            p = pkgs.get(name)
            src = idx.get((name, p["ver"], p["arch"])) if p else None
            if not src and p and not esm_version(p["ver"]):
                hist = dpkg_history(root)
                snap = Snapshots(codes[0], arches, codes[1])
                try:
                    src = snap.find(name, p["ver"], p["arch"], hist.get((name, p["ver"])))
                finally:
                    snap.close()
            if not src:
                failed += [f"{name}: {x} (installed version not downloadable)" for x in paths]; continue
            deb = os.path.join(work, "x.deb")
            err = download_deb(*src[:3], deb)
            if err and err != "HASH MISMATCH" and src[3] != OFFICIAL():
                err = apt_download(name, p["ver"], p["arch"], src[2], deb)
            if err:
                failed += [f"{name}: {x} ({err})" for x in paths]; continue
            left = set(paths)
            ctrl = deb_control(deb)
            for x in [x for x in left if x.startswith("ctrl:")]:
                s = x[5:]
                try:
                    final = r.target(maint_script_path(root, p, s), nolinks=True)
                    if s in ctrl:
                        r.write(final, ctrl[s], 0o644 if s == "triggers" else 0o755, 0, 0)
                    else:
                        r.remove(final)
                    fixed.append(f"{name}: maintainer script {s}")
                except Exception as e:
                    failed.append(f"{name}: {e}")
                left.discard(x)
            need, links = set(left), {}
            pr = subprocess.Popen(["dpkg-deb", "--fsys-tarfile", deb], stdout=subprocess.PIPE)
            with tarfile.open(fileobj=pr.stdout, mode="r|") as tf:      # pass 1: which members back the hard links
                for m in tf:
                    path = member_path(m.name)
                    if m.islnk() and path in left:
                        links[path] = member_path(m.linkname); need.add(links[path])
            pr.wait()
            cache = {}
            pr = subprocess.Popen(["dpkg-deb", "--fsys-tarfile", deb], stdout=subprocess.PIPE)
            with tarfile.open(fileobj=pr.stdout, mode="r|") as tf:      # pass 2: contents
                for m in tf:
                    path = member_path(m.name)
                    if path not in need:
                        continue
                    if m.isreg():
                        uid, gid = _owner_for(ids, r.notes, path, m.uname, m.gname, m.uid, m.gid)
                        cache[path] = (tf.extractfile(m).read(), m.mode & 0o7777, uid, gid)
                    elif m.issym() and path in left:
                        try:
                            final = r.target(usrmerged(path), nolinks=True)
                            r.backup(final)
                            if os.path.lexists(final) and not os.path.isdir(final):
                                os.unlink(final)
                            os.symlink(m.linkname, final)
                            fixed.append(f"{name}: {path} (symlink)")
                        except (Unsafe, OSError) as e:
                            failed.append(f"{name}: {e}")
                        left.discard(path)
            pr.wait()
            for path in list(left):
                data = cache.get(links.get(path, path))
                if data is None:
                    continue
                content, mode, uid, gid = data
                if mode & 0o6000 and uid != 0:
                    failed.append(f"{name}: {path} (setuid/setgid file for a non-root owner: not restored)")
                    left.discard(path); continue
                d = diversions.get(path)
                try:
                    final = r.target(usrmerged(d[0] if d and d[1] != name else path), nolinks=True)
                    r.write(final, content, mode, uid, gid)
                    fixed.append(f"{name}: {path}")
                except Exception as e:
                    failed.append(f"{name}: {e}")
                left.discard(path)
            failed += [f"{name}: {x} (not found in the package)" for x in left]
            os.remove(deb)
        except Exception as e:              # one package can never stop the others
            failed += [f"{name}: {x} (stopped: {type(e).__name__}: {e})" for x in paths]
    shutil.rmtree(work, ignore_errors=True)
    return fixed, failed


def boot_pkg_changes(usb, versions_now, dropped=None):
    """Packages installed, updated or removed since the approved boot copies were taken, or None when
    that cannot be told (copies from before this was recorded, or no package list in this check).
    After ANY package change, grub.cfg and the initrds are expected to change (kernel updates,
    initrd rebuilds): an old copy must then never be put back - it can undo a kernel update."""
    then = load_json(os.path.join(usb, "reference/boot/packages.json"))
    if not isinstance(then, dict) or not versions_now:
        return None
    dropped = PKG_DROPPED if dropped is None else set(dropped)
    # still installed but not verifiable now: that is no evidence of an update (a forged version looks like this)
    return sorted(f"{k.split(':')[0]} {then.get(k, '(new)')} -> {versions_now.get(k, '(removed)')}"
                  for k in set(then) | set(versions_now) if then.get(k) != versions_now.get(k) and k not in dropped)


def plan_boot(r, root, usb, flagged, versions_now=None, unproven=(), dropped=()):
    man = load_json(os.path.join(usb, "reference/boot/manifest.json"))
    if not flagged:
        return []
    if not man:
        r.notes.append("Boot files are flagged, but there are no approved boot copies on the USB (run `accept` once)."); return []
    changes = boot_pkg_changes(usb, versions_now, dropped)
    if changes is None:
        r.notes.append("Boot files changed, but it cannot be told whether packages were updated since their approved copies "
                       "were taken (approve once with this version of the tool): NOT put back. Look at the differences "
                       "in the report.")
        return []
    bad = {x.split(": ", 1)[0] for x in unproven}       # images / EFI files with content nothing explains
    if changes:
        r.notes.append(f"{len(changes)} packages changed since the approved boot copies were taken (e.g. "
                       f"{'; '.join(changes[:3])}): grub.cfg and initrds are rewritten by updates, so those are NOT "
                       f"put back unless they contain UNPROVEN content.")
        flagged = [p for p in flagged if p in bad]
        if not flagged:
            return []
    todo = []
    for p in sorted(set(flagged)):
        if p not in man:
            r.notes.append(f"{p} is flagged but has no approved copy (e.g. a newer kernel): not touched"); continue
        cur = resolve_parent(root, p)
        curh = sha256_path(cur) if cur and is_regular(cur) else None
        if curh != man[p]["sha256"]:
            todo.append(p)
            why = ("contains UNPROVEN content" + (" (the approved copy may be older than your updates: afterwards run "
                   "sudo update-initramfs -u on your system)" if changes and "initrd" in p else "")) if p in bad else \
                "changed although NO package changed since your approval"
            r.ops.append(("boot", f"{p}: {why} - put back the approved copy from the USB", None))
    return todo


def restore_boot(r, root, usb, todo):
    man = load_json(os.path.join(usb, "reference/boot/manifest.json"))
    done, failed = [], []
    for p in todo:
        m = man[p]
        src = os.path.join(usb, "reference/boot/files", p.lstrip("/"))
        if sha256_path(src) != m["sha256"]:
            failed.append(f"{p}: the copy on the USB does not match its recorded hash"); continue
        try:
            r.write(r.target(p, nolinks=True), read_bytes(src), m["mode"], m["uid"], m["gid"])
            done.append(p)
        except Exception as e:
            failed.append(f"{p}: {e}")
    return done, failed


def cmd_restore(a):
    cfg = load_json(os.path.join(a.usb, "config.json"), {})
    home = cfg["home"]
    path, report = latest_report(a.usb, a.report)
    if not report or not isinstance(report, dict):
        sys.exit("No check report found. Run `integrity check` first.")
    if report.get("boot_id") != boot_id() and not a.force:
        sys.exit("The latest report is from an earlier session. Run `integrity check` again first.")
    if not a.plan_only and not os.access(a.root, os.W_OK):
        sys.exit(f"{a.root} is mounted read-only. Use the wrapper:  sudo bash integrity restore")
    secs = {x["name"]: x for x in report["sections"]}
    r = Restorer(a.usb, a.root)
    try:
        plan_claude(r, a.root, home, a.usb)
    except Exception as e:          # a bad Claude item must never block package and boot repair
        r.ops = [o for o in r.ops if o[0] != "claude"]
        r.notes.append(f"Claude config could not be planned ({type(e).__name__}: {e}): not restored, fix by hand.")
    off = next((x for n, x in secs.items() if n.startswith("Official")), None)
    full = (off or {}).get("full") or {}
    origins = full.get("origins", {})
    wanted = {}
    for pkg, p in full.get("bad", []) + full.get("missing", []):
        wanted.setdefault(pkg, []).append(p)
    if a.configs:
        for pkg, p in full.get("conf_unapproved", []):
            wanted.setdefault(pkg, []).append(p)
    elif full.get("conf_unapproved"):
        r.notes.append(f"{len(full['conf_unapproved'])} unapproved config edits/deletions are NOT reset "
                       f"(add --configs to reset them to the package defaults).")
    for pkg, ps in wanted.items():
        src = f"{DISTRO()}'s signed package" if origins.get(pkg, OFFICIAL()) == OFFICIAL() else f"the signed package from {origins[pkg]}"
        for p in ps:
            r.ops.append(("pkg", f"{p}: replace with the file from {src} {pkg}", None))
    flagged, unproven = [], []
    for n, x in secs.items():
        if n.startswith(("initrd", "Bootloader")):
            flagged += (x.get("full") or {}).get("flagged", [])
            unproven += (x.get("full") or {}).get("unproven", [])
    boot_todo = plan_boot(r, a.root, a.usb, flagged, (off or {}).get("full", {}).get("versions"), unproven,
                          (off or {}).get("full", {}).get("unverified_installed", []))
    # which FAIL results does this plan address, and which not (those need manual attention)?
    kinds = {k for k, _, _ in r.ops}
    covers = lambda name: (name.startswith(("Rules", "Claude")) and "claude" in kinds) or \
        (name.startswith("Official") and "pkg" in kinds) or (name.startswith(("initrd", "Bootloader")) and "boot" in kinds)
    fails = [n for n, x in secs.items() if x["status"] == "FAIL"]
    not_fixed = [n for n in fails if not covers(n)]
    claude_warn_only = "claude" in kinds and not any(n.startswith(("Rules", "Claude")) for n in fails)
    plan = ["RESTORE PLAN (old versions are saved to the USB first; undo with `integrity undo`):"] + \
        [f"  [{kind}] {desc}" for kind, desc, _ in r.ops] + [f"  note: {n}" for n in r.notes] + \
        (["  note: the [claude] items only undo Claude changes the report shows as WARN (for example a plugin "
          "update or a setting you changed): if YOU made them, answer NO and approve them instead."]
         if claude_warn_only else []) + \
        ([f"  NOT REPAIRED by this plan (needs manual attention, see the report): {', '.join(not_fixed)}"]
         if not_fixed and r.ops else [])
    if not r.ops:
        print("\n".join(plan))
        if fails:
            print(f"  Nothing restore can repair, but the report has FAIL results in: {', '.join(fails)}."
                  "\n  These need manual attention (see the report).")
            return 1
        print("  Nothing to restore."); return 0
    plan_gate(a, plan, "Apply this plan?")
    r.seq = bump_repair_events(a.usb)            # counted before anything changes: accept then refuses the old check
    results = []
    for kind, desc, arg in r.ops:
        if kind == "claude":
            try:
                run_claude_op(r, *arg)
                results.append(f"restored {desc}")
            except Exception as e:
                results.append(f"FAILED {desc}: {type(e).__name__}: {e}")
    if wanted:
        try:
            fixed, failed = restore_packages(r, a.root, wanted, origins)
            results += [f"restored {x}" for x in fixed] + [f"FAILED {x}" for x in failed]
        except Exception as e:
            results.append(f"FAILED package restore stopped: {type(e).__name__}: {e}")
    if boot_todo:
        try:
            done, failed = restore_boot(r, a.root, a.usb, boot_todo)
            results += [f"restored {x}" for x in done] + [f"FAILED {x}" for x in failed]
        except Exception as e:
            results.append(f"FAILED boot restore stopped: {type(e).__name__}: {e}")
    for e in r.manifest:                        # what the repair left at each path (undo compares with it)
        try:
            e["after"] = _path_state(e["path"])
        except Exception:
            pass
    r.save_manifest()
    print("\n".join(["", "DONE:"] + [f"  {_printable(x)}" for x in results + r.notes]))
    print(f"\nOld versions saved in {r.dir}\nUndo:  sudo bash {a.usb}/integrity undo {r.stamp}"
          f"\nNow run `integrity check` again to confirm.")
    return 1 if any(x.startswith("FAILED") for x in results) else 0


def cmd_undo(a):
    base = os.path.join(a.usb, "restore-backups")
    stamp = a.stamp or last_repair(a.usb)
    if a.stamp and (a.stamp in (".", "..") or "/" in a.stamp or not os.path.isdir(os.path.join(base, a.stamp))):
        sys.exit(f"No such restore: {a.stamp}")
    if not stamp:
        sys.exit("No restore to undo.")
    if not a.stamp and glob.glob(os.path.join(base, stamp, "undone-*.json")):
        sys.exit(f"The last repair ({stamp}) was already undone. Nothing to undo.")
    data = load_json(os.path.join(base, stamp, "manifest.json"), {}) or {}
    man = data.get("entries", [])
    old_root = data.get("root")
    if old_root != a.root:
        if not old_root or not all(e["path"] == old_root or e["path"].startswith(old_root + "/") for e in man):
            sys.exit(f"That restore was made with the target at {old_root}, not {a.root}.")
        for e in man:          # same disk, mounted at a different place then: map the paths
            e["path"] = a.root + e["path"][len(old_root):]
    plan = [f"Undo restore {stamp}. These go back to exactly how they were BEFORE that restore -",
            "including any tampered files the restore had replaced:"]
    def since(e):          # changed after the repair (e.g. by an update)? then undo overwrites that newer version
        try:
            if isinstance(e.get("after"), list):    # files, links, removals and folders alike
                return _path_state(e["path"]) != e["after"]
            return e.get("written") and is_regular(e["path"]) and sha256_path(e["path"]) != e["written"]
        except OSError:
            return False
    plan += [f"   {rel(a.root, e['path'])}" + (" (created folder: removed if empty)" if e.get("dir") else
                                               "" if e["existed"] else " (created by restore: removed)")
             + ("   <- CHANGED since the repair (e.g. by an update): undo puts back the OLD version" if since(e) else "")
             for e in man]
    plan_gate(a, plan, "Undo this restore?")
    seq = bump_repair_events(a.usb)
    notes, failed, undone = [], [], []

    def clear(p):
        """Make room at p: unlink a file/symlink; remove a directory only if restore left it empty."""
        if os.path.islink(p) or (os.path.lexists(p) and not os.path.isdir(p)):
            os.unlink(p)
        elif os.path.isdir(p):
            os.rmdir(p)          # raises if not empty: then we report instead of deleting anything
    for e in reversed(man):      # every entry is attempted; failures are listed, never silently dropped
        p = e["path"]
        try:
            parent = os.path.dirname(p)
            if not inside(a.root, parent) or os.path.islink(parent) or not os.path.isdir(parent):
                raise Unsafe("its folder is no longer a real directory inside the target")
            if e.get("dir"):
                if os.path.isdir(p) and not os.path.islink(p):
                    os.rmdir(p)
            elif e.get("copy"):
                if e.get("link"):
                    clear(p)
                    os.symlink(os.readlink(e["copy"]), p)
                else:
                    if os.path.isdir(p) and not os.path.islink(p):
                        clear(p)
                    _atomic_write(p, read_bytes(e["copy"]), e["mode"], e["uid"], e["gid"], notes)
            elif e.get("special"):
                failed.append(_printable(f"NOT undone: {p}: was a {e['special']} (never copied); recreate it manually if needed"))
                continue                               # not put back: never also counted as 'restored'
            elif not e["existed"] and os.path.lexists(p):
                clear(p)
            undone.append(f"  restored {_printable(rel(a.root, p))} (put back as before the repair)")
        except Exception as err:
            failed.append(_printable(f"NOT undone: {p}: {err}"))
    # Leave a mark on the stick: accept refuses when anything ran after the check it relies on.
    with open(os.path.join(base, stamp, f"undone-{time.strftime('%Y-%m-%d_%H%M%S')}.json"), "w") as f:
        json.dump({"failed": failed, "seq": seq}, f)
    os.utime(os.path.join(base, stamp))
    print("\n".join(undone + [_printable(n) for n in notes] + failed + ["Undone." if not failed else f"Undo finished with {len(failed)} items NOT undone (listed above)."]))
    return 1 if failed else 0


def cmd_snapshot_ref(a):
    """Used by build-usb.sh on the running system: initial rules reference (no approvals, no baseline)."""
    cfg = load_json(os.path.join(a.usb, "config.json"), {})
    refd = os.path.join(a.usb, "reference")
    os.makedirs(refd, mode=0o700, exist_ok=True); os.chmod(refd, 0o700)
    with open(os.path.join(refd, "rules.json"), "w") as f:
        json.dump(rules_snapshot(a.root, cfg["home"]), f, indent=1)
    stage = os.path.join(refd, "claude.new")
    save_claude_reference(a.root, cfg["home"], stage)
    shutil.rmtree(os.path.join(refd, "claude"), ignore_errors=True)
    os.replace(stage, os.path.join(refd, "claude"))
    print("rules reference saved")


if __name__ == "__main__":
    os.umask(0o077)       # reports, approvals and backups on the stick are readable by root only
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["check", "accept", "snapshot-ref", "restore", "undo", "last-repair"])
    ap.add_argument("stamp", nargs="?", help="for undo: which restore (default: the last one)")
    ap.add_argument("--root", default="/run/integrity-target")
    ap.add_argument("--usb", default=os.path.dirname(os.path.abspath(__file__)))
    ap.add_argument("--only", help="comma list of: " + ",".join(ALL_CHECKS) + " (partial run)")
    ap.add_argument("--limit", type=int, help="testing: verify only the first N packages (partial run)")
    ap.add_argument("--packages", help="testing: verify only these packages (partial run)")
    ap.add_argument("--configs", action="store_true", help="restore: also reset unapproved config edits")
    ap.add_argument("--force", action="store_true", help="testing only: skip report freshness checks")
    ap.add_argument("--report", help="accept/restore: act on exactly this report (default: the newest)")
    ap.add_argument("--plan-only", action="store_true", help="accept/restore/undo: show the plan, change nothing")
    ap.add_argument("--expect-plan", help="accept/restore/undo: apply only if the plan has exactly this hash")
    a = ap.parse_args()
    load_profile(a.usb)                         # the distro profile on the stick (default: Ubuntu)
    if a.cmd == "last-repair":                  # for the guided start: the newest repair and whether it was undone
        lr = last_repair(a.usb)
        if lr:
            print(lr + (" undone" if glob.glob(os.path.join(a.usb, "restore-backups", lr, "undone-*.json")) else ""))
        sys.exit(0)
    a.root = os.path.abspath(a.root)
    sys.exit({"check": cmd_check, "accept": cmd_accept, "snapshot-ref": cmd_snapshot_ref,
              "restore": cmd_restore, "undo": cmd_undo}[a.cmd](a) or 0)
