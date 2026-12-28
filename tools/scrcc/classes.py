"""Class records: reading a library's classes and building our own (COMPILER.md "Classes").

A record is 136 bytes. Fields used here (VERIFIED in the PS5 loader sub_6E3CD00, the GC scanner
sub_8A90260 and the Xbox allocator sub_145369240 unless marked):
  +0x08 u64 GC descriptor (kind in the low 3 bits, see descriptor())   +0x1C u32 own id
  +0x20 u32 base class id (0x80000000 = engine root object; -1 none)    +0x34 u32 -1 (non-generic)
  +0x50 ptr the program   +0x58 ptr method table (u64 per slot: code offset | page << 32; page 255 = engine)
  +0x60 ptr (class id, first slot) pairs, one per ancestor and interface  +0x6C u32 flags (INFERRED rule)
  +0x70 u16 field bytes (the 8-byte header excluded)  +0x72 u8 log2 alignment
  +0x7E u16 method count   +0x80 u16 pair count
  +0x10 u64, +0x18 u32: per-class hashes; their reader is not found, so ours get unique values (INFERRED)."""
import struct

from vmdecode import PAGE_BASE

RECORD = 136
HDR_CLASS_COUNT, HDR_CLASS_TABLE, HDR_BITMAPS = 0x2C, 0x30, 0x170
ENGINE_ROOT = 0x80000000
ENGINE_PAGE = 0xFF
SLOT = 8
ROOT_METHODS = [(ENGINE_PAGE, 1), (ENGINE_PAGE, 2), (ENGINE_PAGE, 4), (ENGINE_PAGE, 6)]   # every root-derived class
VALUE_METHODS = [(ENGINE_PAGE, m) for m in (0x1, 0x103, 0x102, 0x100, 0x101)]           # every struct: base engine[1]
VALUE_BASE, FLAG_VALUE = ENGINE_ROOT | 1, 0x4
KIND_NO_REFS, KIND_ALL_REFS, KIND_INLINE, KIND_TABLE = 1, 2, 3, 4
INLINE_REF_SLOTS = 51                     # kind 3: bits 12..62 hold the reference bitmap; bit 63 has the game copy the object by a function that ours lack
INLINE_MAX_SLOTS = 0x1FF                  # kind 3: bits 3..11 hold the slot count
BITMAP_CHUNK = 128                        # kind 4: the bitmap block is read in 128-byte chunks
# +0x6C for a non-generic class, by (base, descriptor kind): the most common value in the archive
FLAGS_ROOT = {KIND_NO_REFS: 0x20003, KIND_ALL_REFS: 0x100002, KIND_INLINE: 0x100002, KIND_TABLE: 0x100002}
FLAGS_SCRIPT_BASE = {KIND_NO_REFS: 0x3, KIND_ALL_REFS: 0x2, KIND_INLINE: 0x2, KIND_TABLE: 0x2}


def u16(data, off):
    return struct.unpack_from("<H", data, off)[0]


def u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


def u64(data, off):
    return struct.unpack_from("<Q", data, off)[0]


class LibraryClass:
    """A class read from a library file, in that library's own numbering."""

    def __init__(self, data, index):
        table = u64(data, HDR_CLASS_TABLE) - PAGE_BASE
        count = u32(data, HDR_CLASS_COUNT)
        if not 0 <= index < count or not 0 <= table <= len(data) - RECORD * count:
            raise KeyError("class index 0x%x: not in the class table" % index)
        self.data, self.rec = data, table + RECORD * index
        self.index = index
        self.size = u16(data, self.rec + 0x70)
        self.align_log2 = data[self.rec + 0x72]
        self.base = u32(data, self.rec + 0x20)
        self.methods = [(e >> 32 & 0xFF, e & 0xFFFFFFFF) for e in self.table(0x58, 0x7E, 8, "<Q")]
        self.pairs = self.table(0x60, 0x80, 8, "<II")
        self.ref_slots = self.decode_refs(u64(data, self.rec + 0x08))

    def table(self, ptr_off, count_off, size, fmt):
        n = u16(self.data, self.rec + count_off)
        at = u64(self.data, self.rec + ptr_off) - PAGE_BASE
        out = [struct.unpack_from(fmt, self.data, at + size * k) for k in range(n)]
        return [v[0] if len(v) == 1 else v for v in out]

    def decode_refs(self, desc):
        kind = desc & 7
        if kind == KIND_NO_REFS:
            return set()
        if kind == KIND_ALL_REFS:
            return set(range(desc >> 3))
        if kind == KIND_INLINE:
            bits = desc >> 12
            return {k for k in range((desc >> 3) & 0x1FF) if bits >> k & 1}
        if kind == KIND_TABLE:
            first, last, chunk = desc >> 16 & 0x3FF, desc >> 26 & 0x3FF, desc >> 36 & 0xFFFF
            block = u64(self.data, HDR_BITMAPS) - PAGE_BASE + chunk * BITMAP_CHUNK
            return {k for k in range(first, last + 1) if self.data[block + k // 8] >> (k % 8) & 1}
        return None                       # kinds 5 and 6 (arrays, engine layouts): not a base we support


def descriptor(nslots, refs, chunk=None):
    """The GC descriptor for an object of nslots 8-byte slots with references in refs. Kind 4 needs the
    bitmap's 128-byte chunk index in the program's +0x170 block."""
    if not refs:
        return KIND_NO_REFS | (nslots * SLOT) << 3
    if refs == set(range(nslots)):
        return KIND_ALL_REFS | nslots << 3
    if max(refs) < INLINE_REF_SLOTS and nslots <= INLINE_MAX_SLOTS:
        bits = sum(1 << k for k in refs)
        return KIND_INLINE | nslots << 3 | bits << 12
    return KIND_TABLE | nslots << 3 | min(refs) << 16 | max(refs) << 26 | chunk << 36


def descriptor_kind(nslots, refs):
    if not refs:
        return KIND_NO_REFS
    if refs == set(range(nslots)):
        return KIND_ALL_REFS
    return KIND_INLINE if max(refs) < INLINE_REF_SLOTS and nslots <= INLINE_MAX_SLOTS else KIND_TABLE


def fnv1a64(text):
    h = 0xCBF29CE484222325
    for b in text.encode():
        h = ((h ^ b) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


class OwnClass:
    """A class the program declares: its layout and record, in our numbering."""

    def __init__(self, decl, own_id):
        self.decl, self.id, self.name = decl, own_id, decl.name
        self.fields = {}            # name -> (slot, type): declared here
        self.inherited = {}         # name -> (slot, type): from our own base classes
        self.methods = []           # (page, code offset or function name) per slot
        self.pairs = []             # (class id, first slot)
        self.base_id = ENGINE_ROOT
        self.base_slots = 0
        self.refs = set()
        self.align_log2 = 3
        self.base_is_script = False
        self.chunk = None           # kind 4: the bitmap chunk in our +0x170 block

    def field(self, name):
        return self.fields.get(name) or self.inherited.get(name)

    @property
    def nslots(self):
        return self.base_slots + len(self.fields)

    def kind(self):
        return descriptor_kind(self.nslots, self.refs)

    def flags(self):
        if self.decl.flags is not None:
            return self.decl.flags
        if self.base_id == VALUE_BASE:
            return 0x100002 | FLAG_VALUE | (self.kind() == KIND_NO_REFS)
        table = FLAGS_SCRIPT_BASE if self.base_is_script else FLAGS_ROOT
        return table[self.kind()]

    def record_lines(self, script_name):
        """scrasm lines for the 136-byte record; tables are labels in the data block."""
        desc = descriptor(self.nslots, self.refs, self.chunk)
        hash64 = fnv1a64("%s::%s" % (script_name, self.name))
        lines = ["    zero 0x8",
                 "    data " + le(desc, 8),
                 "    data " + le(hash64, 8),
                 "    data " + le(hash64 >> 32 & 0xFFFFFFFF ^ hash64 & 0xFFFFFFFF, 4) + " " + le(self.id, 4),
                 "    data " + le(self.base_id, 4) + " " + le(0, 4),
                 "    zero 0x8",                               # +0x28
                 "    data " + le(0, 4) + " " + le(0xFFFFFFFF, 4),  # +0x30, +0x34 (non-generic)
                 "    zero 0x18",                              # +0x38..+0x4F
                 "    ptr header",                             # +0x50
                 "    ptr D_methods_%d" % self.id,             # +0x58
                 "    ptr D_pairs_%d" % self.id,               # +0x60
                 "    data " + le(0, 4) + " " + le(self.flags(), 4),                     # +0x68, +0x6C
                 "    data " + le(self.nslots * SLOT, 2) + " " + le(self.align_log2, 2) + " " + le(0, 4),  # +0x70
                 "    data " + le(0, 4) + " " + le(0, 2) + " " + le(len(self.methods), 2),               # +0x78
                 "    data " + le(len(self.pairs), 2) + " " + le(0, 2) + " " + le(0, 4)]                 # +0x80
        return lines


def le(value, size):
    return " ".join("%02x" % (value >> (8 * i) & 0xFF) for i in range(size))
