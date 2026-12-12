#!/usr/bin/env python3
"""zstd fallback for Python < 3.14: frame length from headers + the zstd program, checked against known answers
(inputs made here, so the expected output and frame boundaries are known; no Python 3.14 needed).
Where Python 3.14 is present, the fallback is also compared with the native decoder.
Run: python3 -I zstd_fallback_test.py <src/integrity.py>"""
import importlib.util, os, shutil, subprocess, sys

spec = importlib.util.spec_from_file_location("I", os.path.abspath(sys.argv[1])); I = importlib.util.module_from_spec(spec)
spec.loader.exec_module(I)
P = F = 0


def res(name, ok):
    global P, F
    ok = bool(ok); print(("PASS " if ok else "FAIL ") + name); P += ok; F += not ok


if not shutil.which("zstd"):
    print("   [SKIP] no zstd program on this computer"); print("RESULT: 0 passed, 0 failed"); sys.exit(0)


def z(data, *opts):
    return subprocess.run(["zstd", "-q", "-c", *opts], input=data, capture_output=True, check=True).stdout


def z_stream(data, *opts):         # through a pipe of unknown size: no content size in the header
    return subprocess.run(["sh", "-c", "cat | zstd -q -c " + " ".join(opts)], input=data, capture_output=True,
                          check=True).stdout


try:
    from compression import zstd as native
except ImportError:
    native = None

rnd = os.urandom(300_000)
cases = {
    "text, default level": (b"hello initrd\n" * 50_000, ()),
    "random data (raw blocks)": (rnd, ()),
    "zeros (RLE blocks)": (b"\0" * 2_000_000, ()),
    "level 19": (b"abcdefgh" * 100_000, ("-19",)),
    "no checksum": (b"x" * 500_000, ("--no-check",)),
    "empty input": (b"", ()),
}
for name, (data, opts) in cases.items():
    for label, frame in (("", z(data, *opts)), (", streamed (no size)", z_stream(data, *opts))):
        tail = b"\x1f\x8b-NEXT"
        out, used = I._zstd_cli(frame + tail, 0, [10 ** 9])
        res(f"{name}{label}: decoded and frame end found exactly", out == data and used == len(frame))
        if native:
            d = native.ZstdDecompressor(); nout = d.decompress(frame + tail)
            res(f"{name}{label}: same as Python 3.14's decoder", nout == out and len(frame + tail) - len(d.unused_data) == used)

# two frames back to back: each call takes exactly one
a, b = z(b"GOOD\n" * 1000), z(b"EVIL\n" * 1000)
o1, u1 = I._zstd_cli(a + b, 0, [10 ** 9]); o2, u2 = I._zstd_cli(a + b, u1, [10 ** 9])
res("two frames: first call stops at the first frame", o1 == b"GOOD\n" * 1000 and u1 == len(a))
res("two frames: second frame decoded on its own", o2 == b"EVIL\n" * 1000 and u1 + u2 == len(a + b))

# refusals: never a silent OK, never a crash
frame = z(b"y" * 100_000)


def refused(name, buf, pos=0, budget=10 ** 9):
    try:
        I._zstd_cli(buf, pos, [budget]); res(name, False)
    except ValueError as e:
        res(name, "cannot verify" in str(e) or "truncated" in str(e) or "corrupt" in str(e))


refused("truncated frame refused", frame[:-6])
refused("truncated header refused", frame[:5])
bad = bytearray(frame); bad[4] |= 0x08; refused("reserved header bit refused", bytes(bad))
bomb = z(b"\0" * (64 << 20))
refused(f"decompression bomb ({len(bomb)} bytes -> 64 MiB) cut at a 1 MiB budget", bomb, budget=1 << 20)
corrupt = bytearray(z(rnd[:100_000] * 2)); corrupt[len(corrupt) // 2] ^= 0xFF
refused("corrupt frame refused", bytes(corrupt))

# no zstd program on the live system: refused as cannot verify, never a crash
real_isfile = I.os.path.isfile
I.os.path.isfile = lambda x: False if x in ("/usr/bin/zstd", "/bin/zstd") else real_isfile(x)
try:
    refused("no zstd program: cannot verify", frame)
finally:
    I.os.path.isfile = real_isfile

# whole initrd parse with Python's decoder hidden: same result as the native path
try:
    import compression
except ImportError:                    # Python < 3.14: there is no native decoder to hide
    compression = None
saved = getattr(compression, "zstd", None) if compression else None
cpio = subprocess.run(["sh", "-c", "d=$(mktemp -d); cd $d; echo GOOD > init; echo init | cpio -o -H newc --quiet; rm -rf $d"],
                      capture_output=True, check=True).stdout
img = z(cpio) + z(cpio.replace(b"GOOD", b"EVIL"))
if saved is not None:
    view_native = I.initrd_view(I.parse_initrd(img))[0]
    delattr(compression, "zstd")
sys.modules["compression.zstd"] = None
try:
    view_fb = I.initrd_view(I.parse_initrd(img))[0]
    res("initrd with 2 zstd streams, fallback: the kernel's final /init (EVIL) is seen", view_fb["/init"][1] == b"EVIL\n")
    if saved is not None:
        res("initrd parse: fallback == native, entry for entry", view_fb == view_native)
finally:
    del sys.modules["compression.zstd"]
    if saved is not None:
        compression.zstd = saved

print(f"RESULT: {P} passed, {F} failed")
sys.exit(1 if F else 0)
