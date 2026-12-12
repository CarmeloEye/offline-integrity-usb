REPO=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd); cd "$REPO/src" && python3 -I -m py_compile integrity.py && bash -n integrity && echo "syntax OK"
S=$(mktemp -d); cd $S
mk() { d=$1; shift; (cd $d && printf '%s\n' "$@" | cpio -o -H newc --quiet); }
mkdir -p g e; echo GOOD > g/init; echo EVIL > e/init
( mk g init | zstd -q -c; mk e init | zstd -q -c ) > two_streams.img                      # attack 2
( mk g init | gzip -c; mk e init | zstd -q -c ) > mixed.img
mkdir -p h && echo BUSYBOX > h/busybox && ln h/busybox h/sh && (cd h && printf 'busybox\nsh\n' | cpio -o -H newc --quiet) > hardlinks.cpio
python3 -I - "$S" "$REPO/src/integrity.py" <<'EOF'
import sys, os, importlib.util, struct
S, path = sys.argv[1], sys.argv[2]
spec = importlib.util.spec_from_file_location("I", path); I = importlib.util.module_from_spec(spec); spec.loader.exec_module(I)
def res(name, ok): print(("PASS " if ok else "FAIL ") + name)
try:
    from compression import zstd  # noqa: F401  (Python 3.14+)
    HAVE_ZSTD = True
except ImportError:
    HAVE_ZSTD = False
if HAVE_ZSTD:
    # attack 2: appended stream must be seen; final /init is EVIL and flagged ambiguous
    v, amb, _ = I.initrd_view(I.parse_initrd(open(S+"/two_streams.img","rb").read()))
    res("appended 2nd zstd stream is parsed (kernel sees EVIL /init)", v["/init"][1] == b"EVIL\n")
    res("duplicate /init flagged as ambiguous", any("/init" in a for a in amb))
    v, amb, _ = I.initrd_view(I.parse_initrd(open(S+"/mixed.img","rb").read()))
    res("gzip + zstd streams both parsed", v["/init"][1] == b"EVIL\n")
else:
    try: I.parse_initrd(open(S+"/two_streams.img","rb").read()); res("no zstd decoder: zstd initrd refused (cannot verify)", False)
    except ValueError as e: res("no zstd decoder: zstd initrd refused as 'cannot verify', no crash", "cannot verify" in str(e))
# genuine hard links: one group, both names get busybox content
v, amb, groups = I.initrd_view(I.parse_initrd(open(S+"/hardlinks.cpio","rb").read()))
res("genuine hard links grouped", groups.get("/sh") == groups.get("/busybox") and groups.get("/sh") is not None and v["/sh"][1] == b"BUSYBOX\n")
# attack 3: same ino, evil has nlink=1 -> must NOT be grouped with busybox
def entry(name, ino, mode, nlink, body):
    nb = name.encode()+b"\0"
    h = b"070701" + b"".join(b"%08X" % x for x in (ino, mode, 0, 0, nlink, 0, len(body), 0, 0, 0, 0, len(nb), 0))
    out = h + nb; out += b"\0" * ((4 - len(out) % 4) % 4); out += body; out += b"\0" * ((4 - len(out) % 4) % 4); return out
arc = entry("evil", 7, 0o100755, 1, b"EVIL") + entry("bb", 7, 0o100755, 2, b"BUSYBOX") + entry("TRAILER!!!", 0, 0, 1, b"")
v, amb, groups = I.initrd_view(I.parse_initrd(arc))
res("fake hard link (nlink 1) not grouped with busybox", "/evil" not in groups and v["/evil"][1] == b"EVIL")
# garbage / unsupported compression -> refused, never silently OK
try: I.parse_initrd(entry("a",1,0o100644,1,b"x")+entry("TRAILER!!!",0,0,1,b"") + b"LZ4?garbage"); res("unknown trailing data refused", False)
except ValueError: res("unknown trailing data refused", True)
# sha256_path refuses FIFOs instead of hanging
os.mkfifo(S+"/fifo")
try: I.sha256_path(S+"/fifo"); res("FIFO refused without hanging", False)
except OSError: res("FIFO refused without hanging", True)
# pyc: code_eq catches a stacksize-only difference
c1 = compile("x=1", "f", "exec"); c2 = c1.replace(co_stacksize=c1.co_stacksize+5)
res("code_eq detects co_stacksize tampering", I.code_eq(c1, c1) and not I.code_eq(c1, c2))
# module cache: non-.so entry must not pass
R=S+"/root"; os.makedirs(R+"/usr/lib/x"); open(R+"/usr/lib/x/good.so","w").write("g")
I.PROVEN["/usr/lib/x/good.so"]="h"; open(S+"/loaders.cache","w").write('"/usr/lib/x/good.so"\n"png" 5\n\n"/var/lib/evil/evil.so.1"\n"svg" 5\n')
res("module cache with an unproven non-.so entry rejected", not I._module_cache_ok(R, S+"/loaders.cache"))
EOF
