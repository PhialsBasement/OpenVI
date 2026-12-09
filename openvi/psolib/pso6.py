import struct

# GTA VI PSO ("PSIN" chain) reader: sections, schema structures and enums.
POINTER_FILL = 0xAAAAAAAAAAAAAAAA
STRUCT_ENTRY = 32
MEMBER_ENTRY = 16

def sections(data):
    out, off = {}, 0
    while off + 8 <= len(data):
        ident = data[off:off + 4].decode("latin1")
        size = struct.unpack_from(">I", data, off + 4)[0]
        if size < 8 or off + size > len(data):
            break
        out[ident] = (off, size)
        off += size
    return out

def parse_structs(data, off, size):
    # Structure table: 32-byte entries until the first non-pointer-fill slot, then 16-byte members.
    body, end = off + 8, off + size
    structs, pos = [], body
    while pos + STRUCT_ENTRY <= end and struct.unpack_from("<Q", data, pos + 16)[0] == POINTER_FILL:
        name, sig, flags, _, _, sz, mcount = struct.unpack_from("<IIIIQIxxH", data, pos)
        structs.append({"name": name, "sig": sig, "flags": flags, "size": sz, "count": mcount})
        pos += STRUCT_ENTRY
    for s in structs:
        s["members"] = [data[pos + i * MEMBER_ENTRY: pos + (i + 1) * MEMBER_ENTRY] for i in range(s["count"])]
        pos += s["count"] * MEMBER_ENTRY
    return structs, pos - end

ENUM_HEADER = 24
ENUM_VALUE = 16

def parse_enums(data, off, size):
    # Enum table: {u32 name, u32 sig, u64 fill 0xEE.., u64 count} then {u64 value, u32 name, pad} pairs.
    end, pos, enums = off + size, off + 8, []
    while pos + ENUM_HEADER <= end:
        name, sig = struct.unpack_from("<II", data, pos)
        count = struct.unpack_from("<Q", data, pos + 16)[0]
        pos += ENUM_HEADER
        if pos + count * ENUM_VALUE > end:
            break
        values = [struct.unpack_from("<QI", data, pos + i * ENUM_VALUE) for i in range(count)]
        enums.append({"name": name, "sig": sig, "values": values})
        pos += count * ENUM_VALUE
    return enums
