import json, os, struct, sys, uuid
from collections import namedtuple
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pso6

# Decode a GTA VI PSO into a JSON tree using its local schema (LSCH/LENM).
POINTER_FILL = 0xAAAAAAAAAAAAAAAA
ARRAY_MARKER = 0x100
T_STRUCT, T_ARRAY, T_ENUM8, T_ENUM32 = 0x05, 0x5C, 0x60, 0x62
# Hash map / hash set: {u32 groups, u32 count, u64 ref (block | offset << 20)} pointing at SwissTable
# groups. A group struct holds 16 control bytes (member GROUP_CONTROL) and 16 slots (GROUP_SLOTS);
# a control byte with the top bit clear marks a full slot.
T_MAP, T_SET = 0x75, 0x77
# String, 16 bytes. Inline when the last byte has INLINE_STRING_BIT (low 7 bits = length); otherwise
# {u64 ref, u16 length, u16 capacity, u32}: ref = block (1-based, low 20 bits) | byte offset << 20.
T_STRING = 0x44
# Pointer, u64: 0 = null, else block (low 20 bits) | byte offset << 20 at a struct boundary of that
# block (checked on 24,447 values in 123 PSO files: all aligned). Decoded as the struct it points at.
T_POINTER = 0x07
# Pointer (same reference) to a NUL-terminated string, e.g. a parsed resource's model name.
T_CSTRING = 0x42
# More arrays; like T_ARRAY the element spec is the member at the field's idx.
# T_ARRAY16: {u64 ref, u16 count, u16 capacity, u32}. T_FIXED_ARRAY: inline, element count = ref.
T_ARRAY16, T_FIXED_ARRAY = 0x52, 0x50
# T_COUNTED_ARRAY: inline room for `ref` elements followed by a u32 count (621/621 counts matched).
T_COUNTED_ARRAY = 0x53
COUNT_SIZE = 4
# Pair maps; ref packs (value member idx << 16 | key member idx), the referenced block holds pair
# structs {key hash, value}. T_SORTED_MAP {u64 1, u64 ref, u16 count, u16 cap}: count pairs, sorted by key.
# T_BUCKET_MAP {u32 buckets, u32 count, u64 ref}: `buckets` pair slots, an empty slot has key 0.
T_SORTED_MAP, T_BUCKET_MAP = 0x71, 0x73
# T_BUCKET_SET {u32 buckets, u32 count, u64 ref}: `buckets` element slots (spec at idx), empty slot = 0.
T_BUCKET_SET = 0x76
T_CHARS = 0x40    # inline char[ref], NUL-padded
T_BITSET = 0x68   # bit set over the enum named by ref (when the schema has it)
# {u64 ref, u16 count, u16 cap} without an element spec: the element type is the referenced block's type.
T_BLOCK_ARRAY = 0x67
# Element spec of an array: the spec member and the member list of its struct (nested specs index it).
Spec = namedtuple("Spec", "member members")
INLINE_STRING_BIT = 0x80
REF_BLOCK_BITS = 20
GROUP_CONTROL, GROUP_SLOTS = 0xB8794C89, 0x93C495AF
GROUP_WIDTH = 16
EMPTY_SLOT_BIT = 0x80
PRIMITIVES = {  # type code -> (struct format, label)
    0x01: ("<B", "bool"), 0x11: ("<B", "u8"), 0x10: ("<b", "s8"), 0x63: ("<B", "u8?"),
    0x13: ("<H", "u16"), 0x12: ("<h", "s16"), 0x20: ("<H", "u16?"), 0x64: ("<H", "enum16?"),
    0x15: ("<i", "s32"), 0x21: ("<f", "float"), 0x4A: ("<I", "hash"), 0x4B: ("<I", "hash?"),
    0x65: ("<I", "u32?"), 0x14: ("<f", "float?"),
    0x08: ("<q", "s64"), 0x16: ("<Q", "u64?"), 0x17: ("<Q", "u64?"),
    0x30: ("<Q", "u64?"),
    0x0C: ("<Q", "u64?"),  # 8 bytes, zero in every instance seen
    0x22: ("<4f", "scalarv"),  # one float splatted to 4 lanes (seen -27 x4, 35 x4)
    0x31: ("<4f", "vec4?"), 0x32: ("<3f", "vec3"), 0x33: ("<4f", "vec3a"), 0x34: ("<4f", "vec4"),
    0x35: ("<12f", "mat34"), 0x36: ("<16f", "mat44"),
}
T_ENUM16 = 0x61   # between T_ENUM8 (0x60) and T_ENUM32 (0x62); values seen 1..10
T_GUID = 0x0D     # 16-byte GUID, Microsoft layout (1038 of 1355 non-zero values v4, the rest v1)
# Byte buffer {u64 ref, u16 a, u16 b, u32} over a u8 block; its layout belongs to the owning type
# (seen: a mesh, a = 36 * b bytes of float triples then 3 * b u8 indices, block = 39 * b bytes).
# Decoded losslessly as the two numbers and the bytes from ref to the end of its block.
T_BUFFER = 0x5A
# Flagged references: bit 63 set on the u64 reference (meaning unknown; masked off to resolve).
# T_FLAGGED_POINTER: u64 pointer. T_FLAGGED_ARRAY: {u32 count, u32 cap, u64 flagged ref} (seen holding
# T_FLAGGED_POINTER elements).
T_FLAGGED_POINTER, T_FLAGGED_ARRAY = 0x0A, 0x5E
REF_FLAG = 1 << 63
ARRAY_TYPES = (T_ARRAY, T_ARRAY16, T_FIXED_ARRAY, T_COUNTED_ARRAY, T_FLAGGED_ARRAY, T_BUCKET_SET)
CONTAINER_SIZES = {T_ARRAY: 16, T_ARRAY16: 16, T_BLOCK_ARRAY: 16, T_MAP: 16, T_SET: 16,
                   T_SORTED_MAP: 24, T_BUCKET_MAP: 16, T_BUFFER: 16, T_GUID: 16,
                   T_FLAGGED_POINTER: 8, T_FLAGGED_ARRAY: 16, T_BUCKET_SET: 16}
ENUM_SIZES = {T_ENUM8: "<B", T_ENUM16: "<H", T_ENUM32: "<I", 0x64: "<H"}
NAMESPACED_HASH_LOW = 0x4D   # 0x..4d: 4-byte hash, high bits = namespace index (LSNS)
NAMESPACED_HASH64_LOW = 0x4F  # 0x..4f: 8-byte value with namespace index

def member_spec(member, members):
    """Element Spec of an array member (the member at its idx), else None."""
    if base_type(member[2]) not in ARRAY_TYPES or member[3] >= len(members):
        return None
    return Spec(members[member[3]], members)


def base_type(mtype):
    """Type code without namespace bits (e.g. 0x452 -> 0x52); namespaced hashes keep theirs."""
    if mtype > 0xFF and mtype & 0xFF not in (NAMESPACED_HASH_LOW, NAMESPACED_HASH64_LOW):
        return mtype & 0xFF
    return mtype


def primitive_size(mtype):
    if mtype in (T_POINTER, T_CSTRING):
        return 8
    if mtype == T_STRING:
        return 16
    if mtype in CONTAINER_SIZES:
        return CONTAINER_SIZES[mtype]
    if mtype & 0xFF == NAMESPACED_HASH_LOW and mtype > 0xFF:
        return 4
    if mtype & 0xFF == NAMESPACED_HASH64_LOW and mtype > 0xFF:
        return 8
    if mtype in PRIMITIVES:
        return struct.calcsize(PRIMITIVES[mtype][0])
    if mtype in ENUM_SIZES:
        return struct.calcsize(ENUM_SIZES[mtype])
    return None

class Pso:
    def __init__(self, data, names=None, int14=False):
        # 0x21 is float (psotypes: 1046 float-only members, 0 integer). 0x14 holds ints in some members
        # and floats in others with no schema flag; int14=True reads it as s32 where code proves that.
        self.data, self.names, self.int14 = data, names or {}, int14
        secs = pso6.sections(data)
        structs, _ = pso6.parse_structs(data, *secs["LSCH"])
        self.structs = {s["name"]: s for s in structs}
        self.root_type = structs[0]["name"]
        self.enums = {e["name"]: dict((v, n) for v, n in e["values"]) for e in pso6.parse_enums(data, *secs["LENM"])}
        self.blocks = self._blocks(*secs["PSIN"])
        self.visiting = set()  # pointer targets on the current decode path (cycle guard)
        self.referenced = set()  # 1-based block numbers reached through references while decoding

    def _blocks(self, off, size):
        pos, table = off + 8, []
        while struct.unpack_from("<Q", self.data, pos + 8)[0] == POINTER_FILL:
            table.append(struct.unpack_from("<II", self.data, pos))
            pos += 16
        data_pos, blocks = off + (pos - off + 15) // 16 * 16, []
        for btype, bsize in table:
            blocks.append({"type": btype, "size": bsize, "pos": data_pos})
            data_pos = off + (data_pos - off + bsize + 15) // 16 * 16
        return blocks

    def name(self, h):
        return self.names.get(hex(h), hex(h))

    def member_size(self, m, struct_def, members_sorted):
        later = [x[1] for x in members_sorted if x[1] > m[1]]
        return (min(later) if later else struct_def["size"]) - m[1]

    def value(self, mtype, ref, pos, size, spec=None):
        mtype = base_type(mtype)
        decoder = DECODERS.get(mtype)
        if decoder is not None:
            return decoder(self, ref, pos, size, spec)
        return self.scalar(mtype, ref, pos, size)

    def scalar(self, mtype, ref, pos, size):
        if mtype > 0xFF and mtype & 0xFF == NAMESPACED_HASH_LOW:
            return self.name(struct.unpack_from("<I", self.data, pos)[0])
        if mtype > 0xFF and mtype & 0xFF == NAMESPACED_HASH64_LOW:
            return hex(struct.unpack_from("<Q", self.data, pos)[0])
        if mtype in ENUM_SIZES:
            v = struct.unpack_from(ENUM_SIZES[mtype], self.data, pos)[0]
            return self.name(self.enums.get(ref, {}).get(v, v)) if ref in self.enums else v
        if mtype == 0x14 and self.int14:
            return struct.unpack_from("<i", self.data, pos)[0]
        if mtype in PRIMITIVES:
            fmt, label = PRIMITIVES[mtype]
            vals = struct.unpack_from(fmt, self.data, pos)
            v = vals[0] if len(vals) == 1 else [round(x, 4) for x in vals]
            if label.startswith("hash"):
                return self.name(v)
            return round(v, 4) if isinstance(v, float) else v
        return {"type": hex(mtype), "raw": self.data[pos:pos + max(size, 0)].hex()}

    def ref_position(self, ref):
        """File position of a block reference (block | offset << 20), or None."""
        block, offset = ref & ((1 << REF_BLOCK_BITS) - 1), ref >> REF_BLOCK_BITS
        if not block or block > len(self.blocks):
            return None
        self.referenced.add(block)
        return self.blocks[block - 1]["pos"] + offset

    def pointer_at(self, pos):
        ref = struct.unpack_from("<Q", self.data, pos)[0] & ~REF_FLAG
        target = self.ref_position(ref)
        if target is None:
            return None
        block = self.blocks[(ref & ((1 << REF_BLOCK_BITS) - 1)) - 1]
        if block["type"] not in self.structs:
            return hex(ref)
        if target in self.visiting:
            return {"_ref": hex(ref)}
        self.visiting.add(target)
        try:
            return self.struct_at(block["type"], target)
        finally:
            self.visiting.discard(target)

    def cstring_at(self, pos):
        start = self.ref_position(struct.unpack_from("<Q", self.data, pos)[0])
        if start is None:
            return None
        end = self.data.find(b"\0", start)
        return self.data[start:end if end >= 0 else len(self.data)].decode("utf-8", "replace")

    def string_at(self, pos):
        raw = self.data[pos:pos + 16]
        if raw[15] & INLINE_STRING_BIT:
            return raw[:raw[15] & 0x7F].decode("utf-8", "replace")
        ref, length = struct.unpack_from("<QH", raw)
        start = self.ref_position(ref) if length else None
        if start is None:
            return ""
        return self.data[start:start + length].decode("utf-8", "replace")

    def array_at(self, pos, spec):
        """{u32 count, u32 capacity, u64 ref}; ref packs block | offset << 20 like pointers and strings.
        Also T_FLAGGED_ARRAY, whose ref has REF_FLAG set."""
        count, _cap, ref = struct.unpack_from("<IIQ", self.data, pos)
        return self.elements(self.ref_position(ref & ~REF_FLAG) if count else None, count, spec)

    def array16_at(self, pos, spec):
        ref, count = struct.unpack_from("<QH", self.data, pos)
        return self.elements(self.ref_position(ref) if count else None, count, spec)

    def counted_array_at(self, capacity, pos, spec):
        esize = self.element_size(spec)
        if not esize:
            return []
        count = struct.unpack_from("<I", self.data, pos + capacity * esize)[0]
        return self.elements(pos, min(count, capacity), spec)

    def buffer_at(self, pos):
        ref, first, second = struct.unpack_from("<QHH", self.data, pos)
        start = self.ref_position(ref)
        if start is None:
            return {"a": first, "b": second, "bytes": ""}
        block = self.blocks[(ref & ((1 << REF_BLOCK_BITS) - 1)) - 1]
        end = block["pos"] + block["size"]
        return {"a": first, "b": second, "bytes": self.data[start:end].hex()}

    def chars_at(self, length, pos):
        raw = self.data[pos:pos + length]
        return raw.split(b"\0", 1)[0].decode("utf-8", "replace")

    def bitset_at(self, enum, pos, size):
        """Set bit numbers, named through the enum when the schema has it."""
        bits = int.from_bytes(self.data[pos:pos + size], "little")
        names = self.enums.get(enum, {})
        return [self.name(names[i]) if i in names else i for i in range(size * 8) if bits >> i & 1]

    def sorted_map_at(self, pos):
        _, ref, count = struct.unpack_from("<QQH", self.data, pos)
        start = self.ref_position(ref) if count else None
        pair = self.ref_struct(ref)
        if start is None or pair is None:
            return {}
        size = self.structs[pair]["size"]
        return self.pairs_to_map([self.struct_at(pair, start + i * size) for i in range(count)])

    def bucket_map_at(self, pos):
        buckets, count, ref = struct.unpack_from("<IIQ", self.data, pos)
        start = self.ref_position(ref) if count else None
        pair = self.ref_struct(ref)
        if start is None or pair is None:
            return {}
        size = self.structs[pair]["size"]
        slots = [start + i * size for i in range(buckets)]
        entries = [self.struct_at(pair, s) for s in slots if struct.unpack_from("<I", self.data, s)[0]]
        if len(entries) != count:
            return {"type": "map count mismatch", "expected": count, "found": len(entries)}
        return self.pairs_to_map(entries)

    def bucket_set_at(self, pos, spec):
        buckets, count, ref = struct.unpack_from("<IIQ", self.data, pos)
        size = self.element_size(spec)
        start = self.ref_position(ref) if count else None
        if start is None or not size:
            return []
        slots = [start + i * size for i in range(buckets)]
        entries = [self.value(spec.member[2], spec.member[4], s, size) for s in slots
                   if any(self.data[s:s + size])]
        if len(entries) != count:
            return {"type": "set count mismatch", "expected": count, "found": len(entries)}
        return entries

    def ref_struct(self, ref):
        """Struct type of the block a reference points into, or None."""
        block = ref & ((1 << REF_BLOCK_BITS) - 1)
        if not block or block > len(self.blocks) or self.blocks[block - 1]["type"] not in self.structs:
            return None
        return self.blocks[block - 1]["type"]

    @staticmethod
    def pairs_to_map(entries):
        """{key: value} from {key, value} structs (first field is the key)."""
        out = {}
        for e in entries:
            fields = [(k, v) for k, v in e.items() if k != "_type"] if isinstance(e, dict) else []
            if len(fields) == 2:
                out[str(fields[0][1])] = fields[1][1]
            else:
                out[str(len(out))] = e
        return out

    def element_size(self, spec):
        if spec is None:
            return None
        etype, eref = base_type(spec.member[2]), spec.member[4]
        if etype == T_STRUCT and eref in self.structs:
            return self.structs[eref]["size"]
        if etype in (T_FIXED_ARRAY, T_COUNTED_ARRAY):
            inner = self.element_size(member_spec(spec.member, spec.members))
            if not inner:
                return None
            # counted: capacity elements + u32 count (seen 8 floats + 4 = 36 bytes, no padding)
            return eref * inner + (COUNT_SIZE if etype == T_COUNTED_ARRAY else 0)
        return primitive_size(etype)

    def elements(self, start, count, spec):
        """count values of the element type in spec, laid out from start."""
        if start is None or spec is None or not count:
            return []
        esize = self.element_size(spec)
        if not esize:
            return {"type": hex(spec.member[2]), "raw": "array of unknown element size", "count": count}
        etype, eref = spec.member[2], spec.member[4]
        inner = member_spec(spec.member, spec.members)
        return [self.value(etype, eref, start + i * esize, esize, inner) for i in range(count)]

    def block_array_at(self, pos):
        """Elements typed by the referenced block (struct or primitive block)."""
        ref, count = struct.unpack_from("<QH", self.data, pos)
        start = self.ref_position(ref) if count else None
        if start is None:
            return []
        btype = self.blocks[(ref & ((1 << REF_BLOCK_BITS) - 1)) - 1]["type"]
        esize = self.structs[btype]["size"] if btype in self.structs else primitive_size(btype)
        if not esize:
            return {"type": hex(btype), "raw": "block array of unknown element size", "count": count}
        etype = T_STRUCT if btype in self.structs else btype
        return [self.value(etype, btype, start + i * esize, esize) for i in range(count)]

    def slot_layout(self, group_type):
        """(control offset, slots offset, slot type, slot size) of a SwissTable group struct."""
        sdef = self.structs.get(group_type)
        if sdef is None:
            return None
        members = [struct.unpack("<IIHHI", m) for m in sdef["members"]]
        by_name = {m[0]: m for m in members}
        control, slots = by_name.get(GROUP_CONTROL), by_name.get(GROUP_SLOTS)
        if control is None or slots is None:
            return None
        element = members[members.index(slots) - 1]  # the unnamed element spec precedes the slots
        slot_size = (sdef["size"] - slots[1]) // GROUP_WIDTH
        return control[1], slots[1], element[2], element[4], slot_size

    def hash_table_at(self, pos, is_map):
        # {u32 groups, u32 count, u64 ref}: ref packs block | offset << 20 like arrays and pointers.
        groups, count, ref = struct.unpack_from("<IIQ", self.data, pos)
        start = self.ref_position(ref) if groups else None
        if start is None:
            return {} if is_map else []
        b = self.blocks[(ref & ((1 << REF_BLOCK_BITS) - 1)) - 1]
        layout = self.slot_layout(b["type"])
        if layout is None:
            return {"type": "unknown group struct", "group": hex(b["type"])}
        control_at, slots_at, etype, eref, slot_size = layout
        group_size = self.structs[b["type"]]["size"]
        entries = []
        for g in range(groups):
            base = start + g * group_size
            for i in range(GROUP_WIDTH):
                if self.data[base + control_at + i] & EMPTY_SLOT_BIT:
                    continue
                entries.append(self.value(etype, eref, base + slots_at + i * slot_size, slot_size))
        if len(entries) != count:
            return {"type": "map count mismatch", "expected": count, "found": len(entries)}
        return self.pairs_to_map(entries) if is_map else entries

    def struct_at(self, stype, pos):
        sdef = self.structs.get(stype)
        if sdef is None:
            return {"type": hex(stype), "raw": "unknown struct"}
        members = [struct.unpack("<IIHHI", m) for m in sdef["members"]]
        fields = [m for m in members if m[0] != ARRAY_MARKER]
        out = {"_type": self.name(stype)}
        for m in fields:
            spec = member_spec(m, members)
            out[self.name(m[0])] = self.value(m[2], m[4], pos + m[1], self.member_size(m, sdef, fields), spec)
        return out

    def root(self):
        """The first schema struct's block if it has one; else the struct block no data references
        (found by decoding every block once and recording the blocks references reach)."""
        block = next((b for b in self.blocks if b["type"] == self.root_type), None)
        if block is not None:
            return self.struct_at(self.root_type, block["pos"])
        roots = self.unreferenced_blocks()
        if not roots:
            return None
        decoded = [self.struct_at(b["type"], b["pos"]) for b in roots]
        return decoded[0] if len(decoded) == 1 else {"_roots": decoded}

    def unreferenced_blocks(self):
        self.referenced.clear()
        for b in self.blocks:
            sdef = self.structs.get(b["type"])
            for i in range(b["size"] // sdef["size"] if sdef else 0):
                self.struct_at(b["type"], b["pos"] + i * sdef["size"])
        return [b for n, b in enumerate(self.blocks, 1) if n not in self.referenced and b["type"] in self.structs]

# Type code -> decoder(pso, member ref, position, member size, element spec) for non-scalar types.
DECODERS = {
    T_STRUCT: lambda p, ref, pos, size, spec: p.struct_at(ref, pos),
    T_ARRAY: lambda p, ref, pos, size, spec: p.array_at(pos, spec),
    T_ARRAY16: lambda p, ref, pos, size, spec: p.array16_at(pos, spec),
    T_FIXED_ARRAY: lambda p, ref, pos, size, spec: p.elements(pos, ref, spec),
    T_COUNTED_ARRAY: lambda p, ref, pos, size, spec: p.counted_array_at(ref, pos, spec),
    T_MAP: lambda p, ref, pos, size, spec: p.hash_table_at(pos, True),
    T_SET: lambda p, ref, pos, size, spec: p.hash_table_at(pos, False),
    T_SORTED_MAP: lambda p, ref, pos, size, spec: p.sorted_map_at(pos),
    T_BUCKET_MAP: lambda p, ref, pos, size, spec: p.bucket_map_at(pos),
    T_STRING: lambda p, ref, pos, size, spec: p.string_at(pos),
    T_POINTER: lambda p, ref, pos, size, spec: p.pointer_at(pos),
    T_CSTRING: lambda p, ref, pos, size, spec: p.cstring_at(pos),
    T_CHARS: lambda p, ref, pos, size, spec: p.chars_at(ref, pos),
    T_BITSET: lambda p, ref, pos, size, spec: p.bitset_at(ref, pos, size),
    T_BLOCK_ARRAY: lambda p, ref, pos, size, spec: p.block_array_at(pos),
    T_GUID: lambda p, ref, pos, size, spec: str(uuid.UUID(bytes_le=p.data[pos:pos + 16])),
    T_BUFFER: lambda p, ref, pos, size, spec: p.buffer_at(pos),
    T_FLAGGED_POINTER: lambda p, ref, pos, size, spec: p.pointer_at(pos),
    T_FLAGGED_ARRAY: lambda p, ref, pos, size, spec: p.array_at(pos, spec),
    T_BUCKET_SET: lambda p, ref, pos, size, spec: p.bucket_set_at(pos, spec),
}


def main(path, names_path=None, int14=None):
    names = {}
    if names_path and os.path.exists(names_path):
        raw = json.load(open(names_path))
        names = {k: (v["name"] if isinstance(v, dict) else v) for k, v in raw.items()}
    print(json.dumps(Pso(open(path, "rb").read(), names, int14 == "int14").root(), indent=1))

if __name__ == "__main__":
    main(*sys.argv[1:4])  # path [names.json] [int14]
