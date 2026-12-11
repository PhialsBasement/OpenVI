"""Write-side support for RPF9 archives on a patched stock exe.

The TOC block cipher (`toc_block`, exe 0x145642c50) is a whitebox-style encoded table network: it only
decrypts, and the forward direction cannot be reconstructed from the tables (see docs/ADDON.md,
"Archive writing"). The non-emulated writer therefore patches that one function to a 16-byte identity
(`movups xmm0,[rcx]; movups [rdx],xmm0; ret`, file offset 0x5642050). With that patch the TOC CBC
(`sub_1455DBCF0`) degenerates to a running XOR the key package no longer touches:

    P[0] = C[0] ^ IV ,   P[i] = C[i] ^ C[i-1]

so a TOC is produced simply by `encrypt_cbc_identity`. This module converts an existing archive's TOC to
that form (decrypting it once with the real whitebox) and provides the identity cipher used to read back
converted archives. Member payloads are counter mode (symmetric) and need no conversion.

The encrypted TOC region is file bytes [HEADER_OFFSET, toc_end); its IV is the 16 plaintext bytes at
[HEADER_OFFSET-16, HEADER_OFFSET) (inside the plaintext 0x40 header). The key switches from the header
package to the TOC package at MAIN_OFFSET, but under the identity patch the key is never read, so the
whole region is one continuous running-XOR stream.
"""
import struct

from rpf9_decrypt import Rpf9Cipher, decrypt_toc, read_at, HEADER_OFFSET
from rpf9_toc import Header, Table, LOCATION_WIDE, MASK_40_BITS_X16, NO_VALUE
from rpf9_extract import ENCRYPTION_RECORD, COMPRESSION_RECORD

BLOCK = 16


class IdentityCipher(Rpf9Cipher):
    """What the identity-patched exe computes: the block transform is a pass-through."""

    def __init__(self):
        pass  # no Unicorn: the patched transform is identity, so no exe is needed

    def load_package(self, index):
        pass  # the identity transform never reads the key package

    def transform(self, block):
        return bytes(block)


def encrypt_cbc_identity(plaintext, iv):
    """Inverse of the identity-patched CBC decrypt: C[0]=P[0]^IV, C[i]=P[i]^C[i-1]."""
    if len(plaintext) % BLOCK or len(iv) != BLOCK:
        raise ValueError('plaintext must be 16-byte aligned and iv one block')
    out = bytearray()
    previous = iv
    for offset in range(0, len(plaintext), BLOCK):
        block = plaintext[offset:offset + BLOCK]
        cipher = bytes(a ^ b for a, b in zip(block, previous))
        out += cipher
        previous = cipher
    return bytes(out)


class _MemoryStream:
    def __init__(self, data):
        self.data, self.pos = data, 0

    def seek(self, pos):
        self.pos = pos

    def read(self, size):
        chunk = self.data[self.pos:self.pos + size]
        self.pos += len(chunk)
        return chunk


def convert_archive_toc(archive_bytes, base=0, cipher=None):
    """Re-encrypt an archive's TOC into identity (running-XOR) form.

    The real whitebox cipher decrypts the TOC once; the plaintext is re-serialised so the identity-patched
    game reads back the identical table. Only [HEADER_OFFSET, toc_end) changes. Returns
    (converted_archive_bytes, plaintext_table) where plaintext_table starts with the 9FPR header.
    """
    cipher = cipher or Rpf9Cipher()
    stream = _MemoryStream(archive_bytes)
    _, table = decrypt_toc(cipher, stream, base)   # table = plaintext [base, base+toc_end), starts "9FPR"
    toc_end = Header(archive_bytes[base:base + 0x40]).toc_end
    iv = table[HEADER_OFFSET - BLOCK:HEADER_OFFSET]
    converted_body = encrypt_cbc_identity(table[HEADER_OFFSET:toc_end], iv)
    out = bytearray(archive_bytes)
    out[base + HEADER_OFFSET:base + toc_end] = converted_body
    return bytes(out), table


def _align(value, alignment):
    return (value + alignment - 1) & -alignment


def serialize_table(header_bytes, section1, section2, columns, rows_values, index_width, align16,
                    chunk_descriptors=None):
    """Build a plaintext TOC (starting with the 0x40 9FPR header) from structured parts.

    columns: list of (name_hash, element_size, is_trailing). rows_values: list over rows, each a list over
    columns of the value bytes for that (row, column) or None. Row order is the caller's (the game needs
    rows sorted by the joaat column 0xb7076b6245d35fb5). section1/section2 are carried verbatim.
    Value pools are de-duplicated per column (first-appearance order), matching how the format references
    each value by an index.
    chunk_descriptors: {row: descriptor bytes} for compressed rows. As in the stock tables, the arrays go
    after the main value pools (before trailing_start), and each row's COMPRESSION_RECORD value (main
    column, {u32 offset from the value to its array, u16 count, u8, u8 mode}) is pointed at its array.
    """
    rows = len(rows_values)
    main = [i for i, c in enumerate(columns) if not c[2]]
    trailing = [i for i, c in enumerate(columns) if c[2]]
    w, no_value = index_width, NO_VALUE[index_width]

    def build_region(col_order):
        pools, indices, data_offsets, counts = {}, {}, {}, {}
        offset = 0
        for ci in col_order:
            name_hash, elem, _ = columns[ci]
            seen, order = {}, []
            col_index = []
            for r in range(rows):
                v = rows_values[r][ci]
                if v is None:
                    col_index.append(no_value)
                    continue
                if v not in seen:
                    seen[v] = len(order)
                    order.append(v)
                col_index.append(seen[v])
            data_offsets[ci] = offset
            counts[ci] = len(order)
            pools[ci] = b''.join(order)
            indices[ci] = col_index
            offset += len(order) * elem
        return pools, indices, data_offsets, counts, offset

    mp, mi, mdo, mc, mvsize = build_region(main)
    tp, ti, tdo, tc, tvsize = build_region(trailing)
    chunk_descriptors = chunk_descriptors or {}
    cc = next((i for i, c in enumerate(columns) if c[0] == COMPRESSION_RECORD), None)
    if chunk_descriptors and (cc is None or cc not in main):
        raise ValueError('chunk descriptors need a main COMPRESSION_RECORD column')
    if chunk_descriptors and len({mi[cc][r] for r in chunk_descriptors}) != len(chunk_descriptors):
        raise ValueError('two compressed rows share one COMPRESSION_RECORD value')

    a = 1 if align16 else 0
    mask = -16 if align16 else -8
    s1_off = (64 + 15) & -16 if align16 else (64 + 3) & -4
    s2_off = (s1_off + 8 * (len(section1) // 8) + 8 * a + 7) & mask
    desc_off = (s2_off + len(section2) + 8 * a + 7) & mask
    row_index_off = _align(desc_off + 24 * len(columns), w)
    values_off = _align(row_index_off + w * rows * len(main), 8)
    blob_off = _align(values_off + mvsize, 8)
    blob_at, cursor = {}, blob_off
    for r in sorted(chunk_descriptors):
        blob_at[r] = cursor
        cursor += len(chunk_descriptors[r])
    main_values_end = cursor if chunk_descriptors else values_off + mvsize
    trailing_start = _align(main_values_end, BLOCK)   # chains B and C meet here: a block boundary
    trailing_index_off = _align(trailing_start, w)
    trailing_values_off = _align(trailing_index_off + w * rows * len(trailing), 8)
    toc_end = _align(trailing_values_off + tvsize if trailing else main_values_end, 16)

    buf = bytearray(toc_end)
    buf[:len(header_bytes)] = header_bytes
    buf[s1_off:s1_off + len(section1)] = section1
    buf[s2_off:s2_off + len(section2)] = section2
    # descriptors (one per column, in column order)
    for ci, (name_hash, elem, is_tr) in enumerate(columns):
        do = (tdo if is_tr else mdo).get(ci, 0)
        vc = (tc if is_tr else mc).get(ci, 0)
        struct.pack_into('<QIIH', buf, desc_off + 24 * ci, name_hash, vc, do, elem)
    # row index (main columns, column-major within a row: slot = col_in_main + len(main)*row)
    for r in range(rows):
        for k, ci in enumerate(main):
            struct.pack_into('<%s' % {1: 'B', 2: 'H', 4: 'I'}[w], buf, row_index_off + w * (k + len(main) * r),
                             mi[ci][r] if mi[ci][r] is not None else no_value)
    for ci in main:
        off = values_off + mdo[ci]
        buf[off:off + len(mp[ci])] = mp[ci]
    for r, blob in chunk_descriptors.items():
        buf[blob_at[r]:blob_at[r] + len(blob)] = blob
        value_at = values_off + mdo[cc] + mi[cc][r] * columns[cc][1]
        struct.pack_into('<I', buf, value_at, blob_at[r] - value_at)
    # trailing
    for r in range(rows):
        for k, ci in enumerate(trailing):
            struct.pack_into('<%s' % {1: 'B', 2: 'H', 4: 'I'}[w], buf,
                             trailing_index_off + w * (k + len(trailing) * r),
                             ti[ci][r] if ti[ci][r] is not None else no_value)
    for ci in trailing:
        off = trailing_values_off + tdo[ci]
        buf[off:off + len(tp[ci])] = tp[ci]

    # patch the header fields that depend on the new layout
    struct.pack_into('<I', buf, 4, toc_end)
    struct.pack_into('<I', buf, 8, trailing_start)
    return bytes(buf)


def read_identity_table(archive_bytes, base=0):
    """The Table the identity-patched game reads from an archive written by this module."""
    from rpf9_fixchains import decode_identity
    return Table(decode_identity(archive_bytes, base))


def rebuild_table(table):
    """Round-trip a parsed Table through serialize_table (same rows/values). Returns new TOC bytes."""
    columns = [(c.name_hash, c.element_size, i >= table.header.column_count - table.header.trailing_columns)
               for i, c in enumerate(table.columns)]
    rows_values = [[table.value(r, ci) for ci in range(len(table.columns))]
                   for r in range(table.header.rows)]
    h = table.header
    s1_off = (64 + 15) & -16 if h.align16 else (64 + 3) & -4
    mask = -16 if h.align16 else -8
    s2_off = (s1_off + 8 * h.section1_count + 8 * h.align16 + 7) & mask
    section1 = table.buf[s1_off:s1_off + 8 * h.section1_count]
    section2 = table.buf[s2_off:s2_off + h.section2_size]
    return serialize_table(table.buf[:0x40], section1, section2, columns, rows_values, h.index_width, h.align16)


JOAAT_COLUMN = 0xB7076B6245D35FB5
NAME_COLUMN = 0x73BCB72DCE74F11F


def table_add_member(table, values_by_hash):
    """Insert a new member row into a parsed Table and return new TOC bytes, keeping rows sorted by the
    joaat column. `values_by_hash` maps a column name-hash to the new row's value bytes (omit a column to
    leave it NO_VALUE). The joaat column must be provided. section1/section2 are carried verbatim.
    """
    columns = [(c.name_hash, c.element_size, i >= table.header.column_count - table.header.trailing_columns)
               for i, c in enumerate(table.columns)]
    joaat_col = table.column_index(JOAAT_COLUMN)
    new_key = int.from_bytes(values_by_hash[JOAAT_COLUMN], 'little')

    existing = [[table.value(r, ci) for ci in range(len(columns))] for r in range(table.header.rows)]
    new_row = [values_by_hash.get(table.columns[ci].name_hash) for ci in range(len(columns))]

    insert_at = table.header.rows
    for r in range(table.header.rows):
        v = table.value(r, joaat_col)
        if v is not None and int.from_bytes(v, 'little') > new_key:
            insert_at = r
            break
    rows_values = existing[:insert_at] + [new_row] + existing[insert_at:]

    h = table.header
    s1_off = (64 + 15) & -16 if h.align16 else (64 + 3) & -4
    mask = -16 if h.align16 else -8
    s2_off = (s1_off + 8 * h.section1_count + 8 * h.align16 + 7) & mask
    section1 = table.buf[s1_off:s1_off + 8 * h.section1_count]
    section2 = table.buf[s2_off:s2_off + h.section2_size]

    out = bytearray(serialize_table(table.buf[:0x40], section1, section2, columns, rows_values,
                                    h.index_width, h.align16))
    # the header's rows field (@36) must grow by one
    struct.pack_into('<I', out, 36, len(rows_values))
    return bytes(out), insert_at


def build_archive(template, columns, members):
    """Build a complete RPF9 archive from scratch, its table encoded for the identity-patched game.

    template: a stock plaintext table (rpf9_fixchains.true_plain); its header and sections (with the key
    record whose IV chains B and C use) are kept, so the table is laid out and checked as a stock one.
    columns: list of (name_hash, element_size, is_trailing) — must include the joaat column
    0xb7076b6245d35fb5, the 64-bit name column, and a location column. members: list of dicts
    {joaat:int, name:bytes(8), payload:bytes}. The builder lays member payloads after the TOC (16-aligned,
    uncompressed, unencrypted) and fills each member's LOCATION_WIDE record with the real offset. Rows are
    sorted by joaat.
    """
    loc_ci = next(i for i, c in enumerate(columns) if c[0] == LOCATION_WIDE)
    joaat_ci = next(i for i, c in enumerate(columns) if c[0] == JOAAT_COLUMN)
    name_ci = next(i for i, c in enumerate(columns) if c[0] == NAME_COLUMN)
    ordered = sorted(members, key=lambda m: m['joaat'])

    header = bytearray(template[:0x40])
    index_width = header[0x2c]
    align16 = header[0x2d] & 1
    struct.pack_into('<H', header, 0x20, len(columns))
    struct.pack_into('<H', header, 0x22, sum(1 for c in columns if c[2]))
    struct.pack_into('<I', header, 0x24, len(ordered))
    t = Table(bytes(template))
    s1_off = (64 + 15) & -16 if t.header.align16 else (64 + 3) & -4
    mask = -16 if t.header.align16 else -8
    s2_off = (s1_off + 8 * t.header.section1_count + 8 * t.header.align16 + 7) & mask
    section1 = template[s1_off:s1_off + 8 * t.header.section1_count]
    section2 = template[s2_off:s2_off + t.header.section2_size]

    # first pass: TOC size with placeholder locations, so we know where member data starts
    def make_rows(locations):
        rows = []
        for m, loc in zip(ordered, locations):
            row = [None] * len(columns)
            row[joaat_ci] = struct.pack('<I', m['joaat'])
            row[name_ci] = m['name']
            row[loc_ci] = loc
            rows.append(row)
        return rows

    # distinct placeholder locations so the value-pool size (hence TOC size) matches the final pass
    placeholders = [encode_location_wide(bytes(24), (i + 1) * 16, 16, 16) for i in range(len(ordered))]
    toc0 = serialize_table(bytes(header), section1, section2, columns, make_rows(placeholders),
                           index_width, align16)
    data_start = _align(len(toc0), 16)

    # assign member offsets/payloads
    payloads = bytearray()
    locations, member_region = [], bytearray()
    cursor = data_start
    for m in ordered:
        payload = m['payload']
        stored = payload + bytes((-len(payload)) % BLOCK)
        locations.append(encode_location_wide(bytes(24), cursor, len(stored), len(payload)))
        member_region += stored
        cursor += len(stored)

    from rpf9_fixchains import encode_identity
    out = bytearray(encode_identity(serialize_table(bytes(header), section1, section2, columns,
                                                    make_rows(locations), index_width, align16)))
    out += bytes((-len(out)) % 16)
    assert len(out) == data_start, (len(out), data_start)
    out += member_region
    return bytes(out)


def convert_archive_recursive(archive_bytes, cipher=None):
    """Convert an archive's TOC and every nested archive's TOC to identity form, in place.

    The identity cipher patch is global, so every TOC the game decrypts (top-level and nested) must be in
    running-XOR form. Each conversion keeps its [base+0x40, base+toc_end) region the same length, so
    nested conversions do not move anything. Returns (converted_bytes, count)."""
    cipher = cipher or Rpf9Cipher()
    data = bytearray(archive_bytes)
    # find nested archive bases by scanning decrypted TOC member locations, depth-first
    bases, converted = [0], 0

    def nested_rpf_bases(base):
        try:
            _, table_bytes = decrypt_toc(cipher, _MemoryStream(bytes(data)), base)
        except ValueError:
            return []
        table = Table(table_bytes)
        found = []
        for row in range(table.header.rows):
            loc = table.location(row)
            if loc is None or not loc.stored_size:
                continue
            absolute = base + loc.offset
            if bytes(data[absolute:absolute + 4]) == b'9FPR' and absolute != base:
                found.append(absolute)
        return found

    seen = set()
    stack = [0]
    order = []
    while stack:
        base = stack.pop()
        if base in seen:
            continue
        seen.add(base)
        order.append(base)
        stack.extend(nested_rpf_bases(base))
    # convert deepest first is unnecessary (same-size), but convert all
    for base in order:
        try:
            whole, _ = convert_archive_toc(bytes(data), base=base, cipher=cipher)
        except ValueError:
            continue
        header = Header(bytes(data[base:base + 0x40]))
        data[base + HEADER_OFFSET:base + header.toc_end] = whole[base + HEADER_OFFSET:base + header.toc_end]
        converted += 1
    return bytes(data), converted


def convert_file_recursive(path, cipher=None, journal_path=None):
    """Convert an archive file's TOC and every nested TOC to identity form, in place, without loading the
    whole file (works on the 76 GB levels.rpf). Only TOC regions are read/written. If journal_path is
    given, the original bytes of every changed region are appended {u64 offset, u32 len, bytes} so the
    change is reversible. Returns the number of TOCs converted."""
    cipher = cipher or Rpf9Cipher()
    stream = open(path, 'r+b')
    journal = open(journal_path, 'wb') if journal_path else None
    runs = []

    def peek4(offset):
        stream.seek(offset)
        return stream.read(4)

    seen, stack, converted = set(), [0], 0
    while stack:
        base = stack.pop()
        if base in seen:
            continue
        seen.add(base)
        try:
            _, table_bytes = decrypt_toc(cipher, stream, base)
        except ValueError:
            continue
        header = Header(table_bytes[:0x40])
        toc_end = header.toc_end
        iv = table_bytes[HEADER_OFFSET - BLOCK:HEADER_OFFSET]
        converted_body = encrypt_cbc_identity(table_bytes[HEADER_OFFSET:toc_end], iv)
        region_off = base + HEADER_OFFSET
        stream.seek(region_off)
        original_body = stream.read(toc_end - HEADER_OFFSET)
        if journal is not None and original_body != converted_body:
            runs.append((region_off, original_body))
        stream.seek(region_off)
        stream.write(converted_body)
        converted += 1
        table = Table(table_bytes)
        for row in range(table.header.rows):
            loc = table.location(row)
            if loc is None or not loc.stored_size:
                continue
            absolute = base + loc.offset
            if absolute != base and peek4(absolute) == b'9FPR':
                stack.append(absolute)

    if journal is not None:
        journal.write(struct.pack('<Q', len(runs)))
        for offset, data in runs:
            journal.write(struct.pack('<QI', offset, len(data)))
            journal.write(data)
        journal.close()
    stream.close()
    return converted


def _value_slot(table, row, column_index):
    """(byte offset of the value for (row, column), element_size) inside the table buffer, or None."""
    h, o = table.header, table.offsets
    main_columns = h.column_count - h.trailing_columns
    if column_index >= main_columns:
        index_base, values_base = o['trailing_index'], o['trailing_values']
        column_in_table, width = column_index - main_columns, h.trailing_columns
    else:
        index_base, values_base = o['row_index'], o['values']
        column_in_table, width = column_index, main_columns
    w = h.index_width
    position = index_base + w * (column_in_table + width * row)
    index = int.from_bytes(table.buf[position:position + w], 'little')
    column = table.columns[column_index]
    start = values_base + column.data_offset + index * column.element_size
    return position, start, column.element_size, index


def encode_location_wide(original_record, offset, stored_size, decoded_size):
    """A 24-byte LOCATION_WIDE record for a new (offset, stored, decoded), preserving the high flag bits
    the decoder masks off (bits above the 40-bit offset/size fields and record byte 6)."""
    q0, q1, q2 = struct.unpack_from('<3Q', original_record)
    q0 = (q0 & ~(MASK_40_BITS_X16 >> 4)) | ((offset >> 4) & (MASK_40_BITS_X16 >> 4))
    q1 = (q1 & ~(MASK_40_BITS_X16 >> 4)) | ((stored_size >> 4) & (MASK_40_BITS_X16 >> 4))
    q2 = (q2 & ~((1 << 44) - 1)) | (decoded_size & ((1 << 44) - 1))
    return struct.pack('<3Q', q0, q1, q2)


def replace_member(archive_bytes, old_offset, new_payload, base=0):
    """Repoint the member currently at `old_offset` to `new_payload` (stored uncompressed, unencrypted),
    appended at the end of the archive. Returns (new archive bytes, row). The stock plaintext table is
    edited in place (same layout) and encoded for the identity-patched game; the rest of the archive keeps
    its bytes. `archive_bytes` is the original (encrypted) archive.

    Only valid when the member's location is unique to its row (true for file members) and its encryption
    record is cleared (so the raw bytes are read directly). `new_payload` must not begin with a zlib
    header so the loader takes the raw path.
    """
    from rpf9_fixchains import true_plain, encode_identity
    table_bytes = true_plain(_MemoryStream(archive_bytes), base)
    table = Table(table_bytes)
    toc_end = table.header.toc_end

    loc_col = next(i for i, c in enumerate(table.columns) if c.name_hash == LOCATION_WIDE)
    enc_col = table.column_index(ENCRYPTION_RECORD)
    row = next(r for r in range(table.header.rows)
               if table.location(r) and table.location(r).offset == old_offset)

    padded = new_payload + bytes((-len(new_payload)) % BLOCK)
    new_offset = (len(archive_bytes) + BLOCK - 1) & ~(BLOCK - 1)

    buf = bytearray(table_bytes)
    # rewrite the location value in place (unique to this row)
    _, start, size, _ = _value_slot(table, row, loc_col)
    old_rec = bytes(buf[start:start + size])
    buf[start:start + size] = encode_location_wide(old_rec, new_offset, len(padded), len(new_payload))
    # clear the encryption and compression values for this row: the reader takes the chunked
    # (compressed) path whenever a COMPRESSION value is present (sub_14141D8A0)
    w = table.header.index_width
    for column in (enc_col, table.column_index(COMPRESSION_RECORD)):
        if column is None or table.value(row, column) is None:
            continue
        pos, _, _, _ = _value_slot(table, row, column)
        buf[pos:pos + w] = NO_VALUE[w].to_bytes(w, 'little')

    out = bytearray(archive_bytes)
    out[base:base + toc_end] = encode_identity(bytes(buf))
    out += bytes((-len(out)) % BLOCK)
    assert len(out) == new_offset
    out += padded
    return bytes(out), row
