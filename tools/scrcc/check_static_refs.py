# The collector's map of the statics: each library's part must be as that library's other importers have it, wherever the library lies.
# usage: check_static_refs.py SCRIPT.bin ARCHIVE      SCRIPT: compiled by scrcc; ARCHIVE: the decrypted story000_script folder
import collections
import glob
import os
import struct
import sys

PAGE_BASE, SLOT, PAGE_ENTRY = 0x50000000, 8, 24
DATA, DATA_SIZE, FLAGS, STATICS, BITMAP, PAGE_COUNT, PAGES = 0xF0, 0xFC, 0x110, 0x118, 0x124, 0x144, 0x148
HOLDS_REFERENCES, HEADER_BYTES = 2, 0x190


def parts_of(data):
    """{library's name: its slots that hold references, from its own first one on}"""
    u32 = lambda at: struct.unpack_from("<I", data, at)[0]
    if len(data) < HEADER_BYTES or not u32(FLAGS) & HOLDS_REFERENCES:
        return {}
    table = u32(PAGES) - PAGE_BASE
    pages = [struct.unpack_from("<QIIII", data, table + PAGE_ENTRY * i) for i in range(1, u32(PAGE_COUNT))]
    bitmap = data[u32(DATA) - PAGE_BASE + u32(BITMAP):u32(DATA) - PAGE_BASE + u32(DATA_SIZE)]
    starts = [page[2] // SLOT for page in pages]
    ends = starts[1:] + [u32(STATICS) // SLOT]
    marked = lambda slot: slot // 8 < len(bitmap) and bitmap[slot // 8] >> (slot % 8) & 1
    return {page[1]: tuple(s - start for s in range(start, end) if marked(s)) for page, start, end in zip(pages, starts, ends)}


usual = collections.defaultdict(collections.Counter)
for path in glob.glob(os.path.join(sys.argv[2], "*.bin")):
    with open(path, "rb") as f:
        for library, slots in parts_of(f.read()).items():
            usual[library][slots] += 1
with open(sys.argv[1], "rb") as f:
    ours = parts_of(f.read())
wrong = ["%08x" % library for library, slots in ours.items() if slots not in usual[library]]
print("%d libraries, with a map that no other script has: %d %s" % (len(ours), len(wrong), " ".join(wrong)))
sys.exit(1 if wrong else 0)
