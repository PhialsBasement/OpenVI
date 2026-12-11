"""Edit a GTA VI PSO (PSIN/LSCH/LENM) by appending blocks. Inverse-side of pso_decode.

PSIN layout (pso_decode.Pso._blocks): an 8-byte section header, then 16-byte block-table entries
{u32 type, u32 size, u64 0xAAAA..POINTER_FILL} until a slot whose +8 qword is not POINTER_FILL, then the
block data (each block padded to 16). A reference is `block (1-based, low 20 bits) | byte offset << 20`,
so block *numbers* are stable when we append a block and copy existing block bytes verbatim; only the
data positions (recomputed from the table on read) shift. We rebuild PSIN and keep the other sections
(LSCH/LENM) byte-for-byte, fixing PSIN's section-size field.

append_strings_to_array adds strings to a T_ARRAY of strings that is a direct member of the root struct: the
old elements plus the new ones go to the end of the elements' own block (one block per type), long texts to
the end of the char block, and the array's {count, capacity, ref} in the root block is repointed. The CHKS
section is updated (fix_checksum). Validated by re-decoding.
"""
import struct
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pso6
from pso_decode import Pso, POINTER_FILL, REF_BLOCK_BITS, T_ARRAY, INLINE_STRING_BIT

STRING_SIZE = 16
CHAR_BLOCK_TYPE = 0x10          # block of NUL-terminated texts that referenced strings point into
REFERENCED_STRING_TAIL = 1      # last u32 of every stock referenced string element


def _psin_parts(data):
    secs = pso6.sections(data)
    off, size = secs['PSIN']
    pos, table = off + 8, []
    while struct.unpack_from('<Q', data, pos + 8)[0] == POINTER_FILL:
        table.append(list(struct.unpack_from('<II', data, pos)))  # [type, size]
        pos += 16
    data_pos = off + (pos - off + 15) // 16 * 16
    blocks = []
    for btype, bsize in table:
        blocks.append({'type': btype, 'size': bsize, 'pos': data_pos})
        data_pos = off + (data_pos - off + bsize + 15) // 16 * 16
    return off, size, table, blocks


def _rebuild_psin(data, off, size, table, block_bytes):
    """block_bytes: list of raw bytes per block (same order as table). Returns the new full file."""
    body = bytearray(b'PSIN\0\0\0\0')
    for btype, bsize in table:
        body += struct.pack('<IIQ', btype, bsize, POINTER_FILL)
    body += b'\0' * ((-len(body)) % 16)
    for raw in block_bytes:
        body += raw + b'\0' * ((-len(raw)) % 16)
    body += b'\0' * ((-len(body)) % 16)
    struct.pack_into('>I', body, 4, len(body))
    return data[:off] + bytes(body) + data[off + size:]


CHKS_SEED = 0x3FAC7125   # the seed sub_14407E700 uses for a 20-byte CHKS section


def chks_hash(data):
    """The PSO checksum (sub_144DD1900): joaat-style over signed bytes, from CHKS_SEED."""
    h = CHKS_SEED
    for byte in data:
        signed = byte - 256 if byte >= 0x80 else byte
        h = (1025 * ((h + signed) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h ^= h >> 6
    h = (9 * h) & 0xFFFFFFFF
    h ^= h >> 11
    return (32769 * h) & 0xFFFFFFFF


def fix_checksum(data):
    """Set the CHKS section's file size and checksum for data, as the game checks them: the hash covers
    the whole file with the CHKS size and checksum fields zeroed (sub_14407E700)."""
    secs = pso6.sections(data)
    if 'CHKS' not in secs:
        return data
    at = secs['CHKS'][0]
    out = bytearray(data)
    out[at + 8:at + 16] = bytes(8)
    struct.pack_into('>II', out, at + 8, len(out), chks_hash(out))
    return bytes(out)


def inline_string(text):
    raw = text.encode('utf-8')
    if len(raw) > 15:
        raise ValueError('inline string must be <= 15 bytes')
    buf = bytearray(STRING_SIZE)
    buf[:len(raw)] = raw
    buf[15] = INLINE_STRING_BIT | len(raw)
    return bytes(buf)


def append_strings_to_array(data, array_member_hash, texts):
    """Append strings to a root T_ARRAY of 16-byte strings. Up to 15 bytes a string is stored inline;
    longer ones as {u64 ref, u16 length, u16 capacity, u32 1} pointing at the text, NUL-terminated, appended
    to the char block (CHAR_BLOCK_TYPE), as the stock referenced strings are. CHKS updated."""
    pso = Pso(data)
    off, size, table, blocks = _psin_parts(data)
    block_bytes = [bytearray(data[b['pos']:b['pos'] + b['size']]) for b in blocks]
    root_num = next(n for n, b in enumerate(blocks, 1) if b['type'] == pso.root_type)
    members = [struct.unpack('<IIHHI', m) for m in pso.structs[pso.root_type]['members']]
    member = next(m for m in members if m[0] == array_member_hash)
    if member[2] != T_ARRAY:
        raise ValueError('member %#x is type %#x, not T_ARRAY' % (array_member_hash, member[2]))
    count, _cap, ref = struct.unpack_from('<IIQ', block_bytes[root_num - 1], member[1])
    elem_block = ref & ((1 << REF_BLOCK_BITS) - 1)
    elem_off = ref >> REF_BLOCK_BITS
    elements = bytes(block_bytes[elem_block - 1][elem_off:elem_off + count * STRING_SIZE])
    for text in texts:
        elements += _string_element(block_bytes, table, blocks, text)

    # A block holds every instance of one type (the game maps a type to its block), so the grown array
    # goes to the end of its own block: the old elements stay where they are, unreferenced, and no
    # other offset in the block moves.
    block = block_bytes[elem_block - 1]
    new_off = len(block)
    block += elements
    table[elem_block - 1][1] = len(block)
    total = count + len(texts)
    struct.pack_into('<IIQ', block_bytes[root_num - 1], member[1], total, total,
                     elem_block | (new_off << REF_BLOCK_BITS))
    return fix_checksum(_rebuild_psin(data, off, size, table, block_bytes))


def _string_element(block_bytes, table, blocks, text):
    raw = text.encode('utf-8')
    if len(raw) <= 15:
        return inline_string(text)
    char_block = next((n for n, b in enumerate(blocks, 1) if b['type'] == CHAR_BLOCK_TYPE), None)
    if char_block is None:
        raise ValueError('no char block for a %d-byte string' % len(raw))
    chars = block_bytes[char_block - 1]
    at = len(chars)
    chars += raw + b'\0'
    table[char_block - 1][1] = len(chars)
    return struct.pack('<QHHI', char_block | (at << REF_BLOCK_BITS), len(raw), len(raw) + 1, REFERENCED_STRING_TAIL)
