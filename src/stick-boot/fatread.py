"""Strict read-only FAT12/16 reader for the stick's EFI partition (used by verify-stick.sh).
python3 -I fatread.py IMAGE_OR_DEVICE BYTE_OFFSET  ->  prints JSON {path: sha256} of every file.
Refuses anything unusual (long names, duplicates, odd attributes, cluster loops) instead of guessing."""
import hashlib, json, struct, sys
img, off = sys.argv[1], int(sys.argv[2])
files = {}
f = open(img, "rb")
def rd(o, n): f.seek(off + o); return f.read(n)
bs = rd(0, 512)
bps, spc, rsv, nf, nroot, tot16, _, spf = struct.unpack_from("<HBHBHHBH", bs, 11)
tot = tot16 or struct.unpack_from("<I", bs, 32)[0]
rootsec = rsv + nf * spf; datasec = rootsec + (nroot * 32 + bps - 1) // bps
clusters = (tot - datasec) // spc; fat12 = clusters < 4085
fat = rd(rsv * bps, spf * bps)
def nxt(c):
    if fat12:
        v = struct.unpack_from("<H", fat, c * 3 // 2)[0]; v = v >> 4 if c & 1 else v & 0xFFF; return None if v >= 0xFF8 else v
    v = struct.unpack_from("<H", fat, c * 2)[0]; return None if v >= 0xFFF8 else v
def chain(c):
    data, seen = b"", set()
    while c and c >= 2:
        if c in seen or c >= clusters + 2: sys.exit("FAT: cluster loop or out of range")
        seen.add(c); data += rd((datasec + (c - 2) * spc) * bps, spc * bps); c = nxt(c)
    return data
NAMECH = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-~")


def name83(e):
    """The 8.3 name, refusing anything GRUB or the firmware might read differently (allowlist only)."""
    base, ext = e[0:8], e[8:11]
    for part in (base, ext):
        body = part.rstrip(b" ")
        if any(c not in NAMECH for c in body) or b" " in body:
            sys.exit(f"FAT: unexpected characters in a name: {bytes(e[0:11])!r}")
    if not base.rstrip(b" "):
        sys.exit("FAT: empty name")
    return base.rstrip(b" ").decode() + ("." + ext.rstrip(b" ").decode() if ext.rstrip(b" ") else "")


def entries(raw, root):
    """Allowlist: in the root one volume label (attribute 0x08), folders exactly 0x10, files exactly 0x20,
    case flags only 'lowercase name/extension'. Anything else stops the check - never guessed."""
    seen_label = False
    for i in range(0, len(raw), 32):
        e = raw[i:i + 32]
        if e[0] == 0: break
        if e[0] == 0xE5: continue
        attr, case = e[11], e[12]
        if case & ~0x18:
            sys.exit(f"FAT: unexpected case flags {case:#x} on {bytes(e[0:11])!r}")
        if e[0:11] in (b".          ", b"..         "):
            if root or attr != 0x10: sys.exit("FAT: unexpected '.' or '..' entry")
            continue
        if attr == 0x08:
            if not root or seen_label: sys.exit("FAT: unexpected volume label entry")
            seen_label = True; continue
        if attr not in (0x10, 0x20):
            sys.exit(f"FAT: unexpected attribute {attr:#x} on {bytes(e[0:11])!r} (long names, hidden/system or odd bits)")
        yield name83(e), attr, struct.unpack_from("<H", e, 26)[0], struct.unpack_from("<I", e, 28)[0]


def walk(raw, path, depth=0):
    if depth > 8: sys.exit("FAT: folders nested too deep")
    for name, attr, c, size in entries(raw, depth == 0):
        p = path + "/" + name.upper()
        if p in files: sys.exit(f"FAT: duplicate name {p}")
        if attr == 0x10:
            files[p] = "DIR"; walk(chain(c), p, depth + 1)
        else:
            data = chain(c)
            if len(data) < size: sys.exit(f"FAT: {p} is shorter than its recorded size")
            files[p] = hashlib.sha256(data[:size]).hexdigest()


walk(rd(rootsec * bps, nroot * 32), "")
print(json.dumps(files, sort_keys=True))
