"""Minimal FAT12/16 writer for TEST images: python3 -I fatw.py IMAGE OFFSET /DIR/SUB/FILE.EXT SRCFILE
Creates missing directories (8.3 upper-case names), writes the file, updates both FATs."""
import struct, sys
img, off, dest, src = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
f = open(img, "r+b")
def rd(o, n): f.seek(off + o); return f.read(n)
def wr(o, b): f.seek(off + o); f.write(b)
bs = rd(0, 512)
bps, spc, rsv, nf, nroot, tot16, _, spf = struct.unpack_from("<HBHBHHBH", bs, 11)
tot = tot16 or struct.unpack_from("<I", bs, 32)[0]
rootsec = rsv + nf * spf; datasec = rootsec + (nroot * 32 + bps - 1) // bps
nclus = (tot - datasec) // spc; fat12 = nclus < 4085; csz = spc * bps
fat = bytearray(rd(rsv * bps, spf * bps))
def get(c):
    if fat12:
        v = struct.unpack_from("<H", fat, c * 3 // 2)[0]; return v >> 4 if c & 1 else v & 0xFFF
    return struct.unpack_from("<H", fat, c * 2)[0]
def put(c, v):
    if fat12:
        i = c * 3 // 2; old = struct.unpack_from("<H", fat, i)[0]
        new = (old & 0x000F) | (v << 4) if c & 1 else (old & 0xF000) | v
        struct.pack_into("<H", fat, i, new & 0xFFFF)
    else:
        struct.pack_into("<H", fat, c * 2, v)
END = 0xFFF if fat12 else 0xFFFF
def alloc(n):
    out = [c for c in range(2, nclus + 2) if get(c) == 0][:n]
    assert len(out) == n, "disk full"
    for a, b in zip(out, out[1:] + [None]):
        put(a, b if b else END)
    return out
def coff(c): return (datasec + (c - 2) * spc) * bps
def name83(n):
    b, _, e = n.upper().partition(".")
    assert len(b) <= 8 and len(e) <= 3, n
    return b.ljust(8).encode() + e.ljust(3).encode()
def ent(n11, attr, clus, size):
    return n11 + bytes([attr]) + b"\0" * 14 + struct.pack("<HI", clus, size)
def dirslots(dclus):          # (offset, raw32) of every slot in a directory (None = fixed root)
    if dclus is None:
        return [(rootsec * bps + i * 32, rd(rootsec * bps + i * 32, 32)) for i in range(nroot)]
    out, c = [], dclus
    while c and c < (0xFF8 if fat12 else 0xFFF8):
        out += [(coff(c) + i * 32, rd(coff(c) + i * 32, 32)) for i in range(csz // 32)]; c = get(c)
    return out
def find(dclus, n11):
    for o, e in dirslots(dclus):
        if e[0] == 0: return None
        if e[0] != 0xE5 and e[0:11] == n11 and e[11] != 0x0F: return struct.unpack_from("<H", e, 26)[0], e[11], o
    return None
def add(dclus, raw):
    for o, e in dirslots(dclus):
        if e[0] in (0, 0xE5):
            wr(o, raw); return o
    raise SystemExit("directory full")
parts = [p for p in dest.split("/") if p]; cur = None
for p in parts[:-1]:
    hit = find(cur, name83(p))
    if hit:
        cur = hit[0]; continue
    c = alloc(1)[0]
    wr(coff(c), b"\0" * csz)
    wr(coff(c), ent(b".          ", 0x10, c, 0) + ent(b"..         ", 0x10, cur or 0, 0))
    add(cur, ent(name83(p), 0x10, c, 0)); cur = c
data = open(src, "rb").read()
n11 = name83(parts[-1]); assert not find(cur, n11), "file exists"
cl = alloc(max(1, -(-len(data) // csz)))
for i, c in enumerate(cl):
    wr(coff(c), data[i * csz:(i + 1) * csz].ljust(csz, b"\0"))
add(cur, ent(n11, 0x20, cl[0], len(data)))
for k in range(nf):
    wr((rsv + k * spf) * bps, bytes(fat))
f.close(); print("wrote", dest, len(data), "bytes in", len(cl), "clusters")
