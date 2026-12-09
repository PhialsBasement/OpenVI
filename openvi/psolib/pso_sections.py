import os, struct, sys
from collections import Counter

# Walk PSO-style section chains (4-byte ident + big-endian u32 size) and tally the layouts.
MAX_FILES = 3000
IDENT_OK = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")

def walk(data):
    sections, off = [], 0
    while off + 8 <= len(data):
        ident = data[off:off + 4]
        if not all(c in IDENT_OK for c in ident):
            sections.append(("?", len(data) - off))
            break
        size = struct.unpack_from(">I", data, off + 4)[0]
        if size < 8 or off + size > len(data):
            sections.append((ident.decode() + "!", size))
            break
        sections.append((ident.decode(), size))
        off += size
    return sections

def main(dirs):
    layouts, idents, files = Counter(), Counter(), 0
    for d in dirs:
        for name in sorted(os.listdir(d))[:MAX_FILES]:
            data = open(os.path.join(d, name), "rb").read()
            if data[:4] != b"PSIN":
                continue
            files += 1
            secs = walk(data)
            layouts[" ".join(s for s, _ in secs)] += 1
            idents.update(s for s, _ in secs)
    print(f"{files} PSO files")
    print("section idents:", idents.most_common())
    for layout, n in layouts.most_common(10):
        print(f"{n:6}  {layout}")

main(sys.argv[1:])
