"""Make a new archive from a stock one by copying its table rows exactly and editing a chosen few.

Everything the game reads stays as in the stock table: every column value, the stored (compressed) bytes
of members we don't change, the header and sections (rpf9_fixchains.true_plain), and the row order
rule (rows without a joaat value first, by the 64-bit name as a little-endian integer, then the rows
with one, by joaat). An edit can:
  - rename a member: the name column becomes murmur(new), and the joaat column joaat(new) if the row
    had one (a stock row with a real name has exactly those values);
  - replace its content: a plain member is then stored raw, which the game reads with its plain reader
    (sub_1428CF940) when the location record's compression flag is 0 and the row has no
    COMPRESSION column value (sub_140314330, sub_1400F62E0); a resource is not read that way (a raw
    vehicleinfo crashed in sub_144DA62D0), so it is stored as the stock ones are: chunked (below);
  - drop it.
A compressed member's COMPRESSION value points (u32 offset from the value) at its array of chunk
descriptors, which the stock tables keep after the main value pools; copied rows bring their array along
(rpf9_write.serialize_table). Chunked stored form, as in the stock resources: 16 zero bytes, then per
64 KiB of content one chunk, zlib (method 3) or raw (method 0), padded to 16 bytes. Mode 2 descriptor
(sub_14550DB40): decoded/16 in bits 0-23, stored/16 in bits 32-55, padding in bits 58-61, method in 62-63.
The table is encoded for the identity-patched game (rpf9_fixchains.encode_identity).
"""
import zlib
import struct

from rpf9_fixchains import true_plain, encode_identity
from rpf9_namehash import name_hash
from rpf9_rename import joaat
from rpf9_toc import Table, LOCATION_RESOURCE, LOCATION_WIDE, LOCATION_COMPACT
from rpf9_write import serialize_table, JOAAT_COLUMN, NAME_COLUMN
from rpf9_extract import COMPRESSION_RECORD as COMPRESSION

BLOCK = 16
RESOURCE_FLAG_BYTE = 17              # compression flag in each location record (sub_1400F62E0)
CHUNK = 0x10000                      # content bytes per compressed chunk
CHUNKED_PREFIX = bytes(16)           # stored before the first chunk of every stock chunked member
MODE_LARGE_CHUNKS = 2                # COMPRESSION value mode of the stock resources
METHOD_RAW, METHOD_ZLIB = 0, 3
WIDE_FLAG_BYTE = 6
COMPACT_FLAG_BYTE = 15


def _align(value):
    return (value + BLOCK - 1) & ~(BLOCK - 1)


def chunk_descriptors(plain, table, row, column):
    """The stock array of chunk descriptors a row's COMPRESSION value points at."""
    from rpf9_write import _value_slot
    _, start, _, _ = _value_slot(table, row, column)
    offset, count, _, _ = struct.unpack_from('<IHBB', plain, start)
    return bytes(plain[start + offset:start + offset + 8 * count])


def chunked(content, system_size=None):
    """(stored bytes, descriptor bytes) of content in the stock chunked form, mode 2. A resource's graphics part,
    after its system_size bytes, starts a chunk of its own: the game loads the two parts to different places."""
    if len(content) % BLOCK:
        raise ValueError('chunked content must be a multiple of %d bytes' % BLOCK)
    stored, descriptors = bytearray(CHUNKED_PREFIX), bytearray()
    system_size = len(content) if system_size is None else system_size
    parts = (content[:system_size], content[system_size:])
    for piece in (part[at:at + CHUNK] for part in parts for at in range(0, len(part), CHUNK)):
        packed = zlib.compress(piece, 9)
        method, data = (METHOD_ZLIB, packed) if len(packed) < len(piece) else (METHOD_RAW, piece)
        pad = (-len(data)) % BLOCK
        stored += data + bytes(pad)
        descriptors += struct.pack('<Q', (len(piece) // BLOCK) | ((len(data) + pad) // BLOCK) << 32
                                   | pad << 58 | method << 62)
    return bytes(stored), bytes(descriptors)


def _relocated(kind, record, offset, stored_size, decoded_size, raw, resized):
    """The location record moved to offset (for new content also its stored size; for raw content
    its decoded size and compression flag)."""
    out = bytearray(record)
    if kind == LOCATION_RESOURCE:
        struct.pack_into('<I', out, 12, offset // BLOCK)
        if resized:
            struct.pack_into('<I', out, 8, stored_size // BLOCK)
        if raw:
            out[RESOURCE_FLAG_BYTE] = 0
    elif kind == LOCATION_WIDE:
        q0, q1 = struct.unpack_from('<2Q', out)
        mask = (1 << 40) - 1
        q0 = (q0 & ~mask) | (offset // BLOCK)
        if raw:
            q1 = (q1 & ~mask) | (stored_size // BLOCK)
        struct.pack_into('<2Q', out, 0, q0, q1)
        if raw:
            out[WIDE_FLAG_BYTE] = 0
            q2 = struct.unpack_from('<Q', out, 16)[0]
            struct.pack_into('<Q', out, 16, (q2 & ~((1 << 44) - 1)) | decoded_size)
    elif kind == LOCATION_COMPACT:
        struct.pack_into('<I', out, 4, offset // BLOCK)
        if raw:
            struct.pack_into('<I', out, 0, stored_size // BLOCK)
            q1 = struct.unpack_from('<Q', out, 8)[0]
            struct.pack_into('<Q', out, 8, (q1 & ~((1 << 48) - 1)) | decoded_size)
            out[COMPACT_FLAG_BYTE] = 0
    return bytes(out)


def clone_archive(pristine, base, edits, keep=None):
    """pristine: the stock file holding the archive at base. edits: {64-bit name bytes:
    {'rename': str (optional), 'content': bytes (optional)}}. keep: names to keep (default all).
    Returns the new archive's bytes."""
    plain = true_plain(pristine, base)
    table = Table(plain)
    columns = [(c.name_hash, c.element_size, i >= table.header.column_count - table.header.trailing_columns)
               for i, c in enumerate(table.columns)]
    nc, jc = table.column_index(NAME_COLUMN), table.column_index(JOAAT_COLUMN)
    cc = table.column_index(COMPRESSION)
    location_columns = [(kind, table.column_index(kind)) for kind in (LOCATION_RESOURCE, LOCATION_WIDE, LOCATION_COMPACT)
                        if table.column_index(kind) is not None]

    rows = []
    for r in range(table.header.rows):
        name = bytes(table.value(r, nc))
        if keep is not None and name not in keep:
            continue
        values = [table.value(r, ci) for ci in range(len(columns))]
        kind, lc = next((k, c) for k, c in location_columns if values[c] is not None)
        loc = table.location(r)
        pristine.seek(base + loc.offset)
        payload, raw, decoded = pristine.read(loc.stored_size), False, loc.decoded_size
        descriptors = chunk_descriptors(plain, table, r, cc) if cc is not None and values[cc] is not None else None
        edit = edits.get(name, {})
        if 'rename' in edit:
            values[nc] = name_hash(edit['rename'])
            if values[jc] is not None:
                values[jc] = struct.pack('<I', joaat(edit['rename']))
        if 'content' in edit and kind == LOCATION_RESOURCE:
            if len(edit['content']) != loc.decoded_size or loc.decoded_size != loc.system_size:
                raise ValueError('resource content must keep its size and be all system part (sizes are not rewritten)')
            if descriptors is None:
                raise ValueError('resource row has no COMPRESSION value to describe its chunks')
            payload, descriptors = chunked(edit['content'])
            _, _, tail, mode = struct.unpack('<IHBB', values[cc])
            values[cc] = struct.pack('<IHBB', 0, len(descriptors) // 8, tail, MODE_LARGE_CHUNKS)
        elif 'content' in edit:
            payload = edit['content'] + bytes(_align(len(edit['content'])) - len(edit['content']))
            raw, decoded, descriptors = True, len(edit['content']), None
            if cc is not None:
                values[cc] = None
        rows.append({'values': values, 'kind': kind, 'lc': lc, 'payload': payload, 'raw': raw, 'decoded': decoded,
                     'resized': 'content' in edit, 'descriptors': descriptors})

    def sort_key(row):
        j = row['values'][jc]
        name = int.from_bytes(row['values'][nc], 'little')
        return (1, int.from_bytes(j, 'little')) if j is not None else (0, name)
    rows.sort(key=sort_key)

    header = bytearray(plain[:0x40])
    struct.pack_into('<I', header, 36, len(rows))
    s1, s2 = table.header.section1_count, table.header.section2_size
    s1_off = 64
    mask = 16 if table.header.align16 else 8
    s2_off = (s1_off + 8 * s1 + 8 * table.header.align16 + 7) & ~(mask - 1)
    section1, section2 = plain[s1_off:s1_off + 8 * s1], plain[s2_off:s2_off + s2]

    def build(offsets):
        values = []
        for row, offset in zip(rows, offsets):
            v = list(row['values'])
            v[row['lc']] = _relocated(row['kind'], v[row['lc']], offset, len(row['payload']), row['decoded'],
                                      row['raw'], row['resized'])
            values.append(v)
        descriptors = {i: row['descriptors'] for i, row in enumerate(rows) if row['descriptors'] is not None}
        return serialize_table(bytes(header), section1, section2, columns, values,
                               table.header.index_width, table.header.align16, descriptors)

    toc_size = len(build([0] * len(rows)))   # value pools can grow by distinct offsets: measure with real ones
    for _ in range(3):
        cursor, offsets = _align(toc_size), []
        for row in rows:
            offsets.append(cursor)
            cursor = _align(cursor + len(row['payload']))
        toc = build(offsets)
        if _align(len(toc)) == _align(toc_size):
            break
        toc_size = len(toc)
    out = bytearray(encode_identity(toc))
    out += bytes(_align(len(out)) - len(out))
    if offsets and len(out) != offsets[0]:
        raise ValueError('table size changed while laying out members')
    for row, offset in zip(rows, offsets):
        out += bytes(offset - len(out))
        out += row['payload']
    return bytes(out)
