#!/usr/bin/env python3
"""Builds libraries.tsv from the script archive: for every library a script imports, the values its
page-table entry needs. A library's entry {u64 tag, u32 name hash, u32 statics offset, u32 first id,
u32 end id} is the same in every importer apart from the offsets, which follow from sizes:
  - statics: own statics first, then each library's statics block, in page order;
  - class ids: own classes first, then each library's id span, in page order.
The tag and span must agree across all importers, or the library is reported and left out.

    libtable.py <decrypted story000_script dir> <out libraries.tsv>"""
import collections
import os
import struct
import sys

PAGE_BASE = 0x50000000
HDR = {"name": 0x10, "classes": 0x2C, "statics": 0x118, "pages": 0x144, "page_table": 0x148}
PAGE_ENTRY = 24


def u32(d, off):
    return struct.unpack_from("<I", d, off)[0]


def pages_of(d):
    n = u32(d, HDR["pages"])
    table = struct.unpack_from("<Q", d, HDR["page_table"])[0] - PAGE_BASE
    if n > 64 or table < 0 or table + n * PAGE_ENTRY > len(d):
        return None
    return [struct.unpack_from("<QIIII", d, table + PAGE_ENTRY * i) for i in range(n)]


def facts(path):
    """(name hash, [library: (tag, statics size, id span, deps)]) for one script, or None."""
    d = open(path, "rb").read()
    if len(d) < 0x180:
        return None
    pages = pages_of(d)
    if not pages:
        return None
    total_statics = u32(d, HDR["statics"])
    out = {}
    libs = pages[1:]
    for i, (tag, name, static_off, first, end) in enumerate(libs):
        next_off = libs[i + 1][2] if i + 1 < len(libs) else None
        out[name] = (tag, next_off - static_off if next_off is not None else None, end - first, static_off)
    return u32(d, HDR["name"]), out, [p[1] for p in libs], total_statics


def main():
    src, dst = sys.argv[1], sys.argv[2]
    seen = collections.defaultdict(lambda: collections.defaultdict(set))
    deps = {}
    for f in sorted(os.listdir(src)):
        if not f.endswith(".bin"):
            continue
        r = facts(os.path.join(src, f))
        if r is None:
            continue
        name, libs, order, _ = r
        deps.setdefault(name, order)
        for lib, (tag, size, span, _) in libs.items():
            seen[lib]["tag"].add(tag)
            seen[lib]["span"].add(span)
            if size is not None:
                seen[lib]["statics"].add(size)
    rows, bad = [], []
    for lib in sorted(seen):
        values = seen[lib]
        # the gap to the next library includes that library's alignment padding: the smallest gap is
        # the size (libraries.py checks the alignment rule)
        if len(values["tag"]) != 1 or len(values["span"]) != 1:
            bad.append((lib, {k: sorted(v) for k, v in values.items()}))
            continue
        statics = min(values["statics"]) if values["statics"] else -1
        lib_deps = " ".join("%08x" % h for h in deps.get(lib, []))
        rows.append("%08x\t%016x\t%x\t%x\t%s" % (lib, next(iter(values["tag"])), statics,
                                                 next(iter(values["span"])), lib_deps))
    with open(dst, "w") as out:
        out.write("# name_hash\ttag\tstatics_size(-1 = only ever last)\tid_span\tits own imports\n")
        out.write("\n".join(rows) + "\n")
    print("%d libraries written, %d inconsistent" % (len(rows), len(bad)))
    for lib, values in bad:
        print("  inconsistent %08x: %s" % (lib, values))


if __name__ == "__main__":
    main()
