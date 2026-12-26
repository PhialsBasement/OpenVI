"""Imported libraries: the page table and the library part of the statics GC bitmap.

Rules (COMPILER.md "Imports", checked over the archive): pages are sorted by name hash and include
every library an import imports; statics follow the program's own, each library's block at the
previous end rounded up to its alignment; class ids follow the program's own classes, each library a
fixed span. The bitmap's library part is the most common one among the archive's importers of the
same page set, moved to our offsets (one bit per 8-byte slot)."""
import collections
import os
import struct

from vmdecode import PAGE_BASE, Script

HERE = os.path.dirname(os.path.abspath(__file__))
HDR_FLAGS, HDR_STATICS, HDR_ALIGN, HDR_BITMAP, HDR_DATA, HDR_DATA_SIZE = 0x110, 0x118, 0x120, 0x124, 0xF0, 0xFC
HDR_PAGES, HDR_PAGE_TABLE = 0x144, 0x148
FLAG_STATIC_REFS = 0x2
PAGE_ENTRY = 24
SLOT = 8


def align_up(value, align):
    return (value + align - 1) // align * align


class Library:
    def __init__(self, name_hash, tag, statics, span, imports):
        self.name_hash, self.tag, self.statics, self.span, self.imports = name_hash, tag, statics, span, imports
        self.align = SLOT
        self.script = None


class Libraries:
    def __init__(self, archive, cfg):
        self.archive, self.cfg = archive, cfg
        self.libs = {}
        for line in open(os.path.join(HERE, "libraries.tsv")):
            if line.startswith("#") or not line.strip():
                continue
            name, tag, statics, span, imports = (line.rstrip("\n").split("\t") + [""])[:5]
            h = int(name, 16)
            size = int(statics, 16)
            self.libs[h] = Library(h, int(tag, 16), size, int(span, 16), [int(x, 16) for x in imports.split()])
        self.files = {}
        for f in sorted(os.listdir(archive)):
            if not f.endswith(".bin"):
                continue
            data = open(os.path.join(archive, f), "rb").read()
            if len(data) >= 0x180:
                self.files[struct.unpack_from("<I", data, 0x10)[0]] = data
        for h, lib in self.libs.items():
            if h in self.files:
                lib.script = Script(self.files[h], cfg)
                lib.align = struct.unpack_from("<I", self.files[h], HDR_ALIGN)[0]

    def closure(self, imports):
        """Every library the imports need, sorted by name hash (the page order)."""
        need, todo = set(), list(imports)
        while todo:
            h = todo.pop()
            if h in need:
                continue
            if h not in self.libs:
                raise KeyError("%08x is not a known library (libraries.tsv)" % h)
            need.add(h)
            todo += self.libs[h].imports
        return sorted(need)

    def layout(self, pages, own_statics, own_classes):
        """[(library, statics offset, first id, end id)], and the total statics size."""
        out, end, next_id = [], own_statics, own_classes
        for h in pages:
            lib = self.libs[h]
            if lib.statics < 0:
                raise KeyError("%08x: statics size unknown" % h)
            off = align_up(end, lib.align)
            out.append((lib, off, next_id, next_id + lib.span))
            end, next_id = off + lib.statics, next_id + lib.span
        return out, end

    def library_ref_slots(self, pages):
        """For each library, its slots that hold references, from its own first one on: the most common answer
        among the archive's importers of exactly these pages; None if no importer. The gaps between libraries
        depend on the size of what is before them, so a slot has no fixed distance to another library's."""
        patterns = collections.Counter()
        for data in self.files.values():
            pattern = self.importer_pattern(data, pages)
            if pattern is not None:
                patterns[pattern] += 1
        if not patterns:
            return None
        return list(patterns.most_common(1)[0][0])

    @staticmethod
    def importer_pattern(data, pages):
        u32 = lambda off: struct.unpack_from("<I", data, off)[0]
        if not u32(HDR_FLAGS) & FLAG_STATIC_REFS:
            return None
        n = u32(HDR_PAGES)
        table = struct.unpack_from("<Q", data, HDR_PAGE_TABLE)[0] - PAGE_BASE
        if not 1 < n <= 64 or table < 0 or table + n * PAGE_ENTRY > len(data):
            return None
        entries = [struct.unpack_from("<QIIII", data, table + PAGE_ENTRY * i) for i in range(1, n)]
        if [e[1] for e in entries] != list(pages):
            return None
        block = struct.unpack_from("<Q", data, HDR_DATA)[0] - PAGE_BASE
        bitmap = data[block + u32(HDR_BITMAP): block + u32(HDR_DATA_SIZE)]
        starts = [entry[2] // SLOT for entry in entries]
        ends = starts[1:] + [u32(HDR_STATICS) // SLOT]
        is_reference = lambda s: s // 8 < len(bitmap) and bitmap[s // 8] >> (s % 8) & 1
        return tuple(tuple(s - start for s in range(start, end) if is_reference(s)) for start, end in zip(starts, ends))
