"""Rewrite identity-form RPF9 tables so they match how the game decrypts them: three CBC chains.

The game decrypts a table (header byte +46 bit 0 set, every shipped table) in three separate CBC chains,
each with its own IV taken from a key record (sub_1408EC210):
  A  header key (+46 >> 1):  section1 (round16(8*s1) bytes) then section2[0 : s2 - f48]   (sub_140A348A0)
  B  table key (sub_144E6F740 type 1): section2[s2 - f48 : s2] .. trailing_start          (sub_1406BD090)
  C  table key:  align(trailing_start, w) for toc_end - trailing_start bytes              (sub_1408EC360)
(s1 = u16 +26, s2 = u32 +28, f48 = u32 +48, trailing_start = u32 +8, w = u8 +44.)
Bytes inside [0x40, toc_end) outside all chains are never decrypted.

With the block cipher patched to identity, a chain decrypts as P0 = C0 ^ IV, Pi = Ci ^ C(i-1). Writing
C'0 = D(C0) and C'i = Pi ^ C'(i-1) makes the game see the true plaintext whatever the IV is (it cancels).

rpf9_patch toc-all wrote one chain over [0x40, toc_end) from the toolset's model (header key below 0x140,
the table key after, one continuous chain), which is wrong at the chain starts and for section2 bytes past
0x140. This rewrites every table of an already converted file from the pristine original:
    rpf9_fixchains.py CONVERTED.rpf PRISTINE.rpf
"""
import struct
import sys

import numpy as np

import rpf9_build
from rpf9_decrypt import Rpf9Cipher
from rpf9_toc import Table

BLOCK = 16
HEADER = 0x40
IV_AT = 0x30
TOOLSET_HEADER_END = 0x140   # the toolset decrypted [0x40, 0x140) with the header key, the rest with the table key


def round16(n):
    return (n + 15) & ~15


def chains(header):
    """[(key, [(start, length), ...]), ...] for chains A, B, C; offsets relative to the table base."""
    toc_end, trailing_start = struct.unpack_from('<II', header, 4)
    s1 = struct.unpack_from('<H', header, 26)[0]
    s2, f48 = struct.unpack_from('<I', header, 28)[0], struct.unpack_from('<I', header, 48)[0]
    width, align16 = header[44], header[45] & 1
    mask = 16 if align16 else 8
    section1 = HEADER
    section2 = (section1 + 8 * s1 + 8 * align16 + 7) & ~(mask - 1)
    enc1 = round16(8 * s1)
    a = ('header', [(section1, enc1), (section2, s2 - f48)])
    main_start = HEADER + enc1 + s2
    b_start = section2 + s2 - f48 if f48 else main_start
    b = ('table', [(b_start, (f48 if f48 else 0) + trailing_start - main_start)])
    c_start = (trailing_start + width - 1) // width * width
    c = ('table', [(c_start, toc_end - trailing_start)])
    return [x for x in (a, b, c) if sum(length for _, length in x[1]) > 0]


def blocks_of(regions):
    out = []
    for start, length in regions:
        if start % BLOCK or length % BLOCK:
            raise ValueError('chain region %#x+%#x not block aligned' % (start, length))
        out += range(start, start + length, BLOCK)
    return out


class Fixer:
    def __init__(self):
        self.cipher = Rpf9Cipher()
        self.loaded = None
        self.header_package = rpf9_build.header_package()
        self.table_package = None

    def decrypt_block(self, package, block):
        if self.loaded != package:
            self.cipher.load_package(package)
            self.loaded = package
        return np.frombuffer(self.cipher.transform(bytes(block)), np.uint8)

    def find_table_package(self, cipher_blocks, plain_blocks, offsets):
        """The package that reproduces a block the toolset decrypted right (not a chain start)."""
        probe = next(i for i in range(1, len(offsets)) if offsets[i] >= TOOLSET_HEADER_END + BLOCK
                     and offsets[i - 1] == offsets[i] - BLOCK)
        want = plain_blocks[probe]
        order = ([self.table_package] if self.table_package is not None else []) + list(range(rpf9_build.package_count()))
        for package in order:
            got = self.decrypt_block(package, cipher_blocks[probe]) ^ cipher_blocks[probe - 1]
            if np.array_equal(got, want):
                self.table_package = package
                return package
        raise ValueError('no key package reproduces the table')

    def fix_table(self, original, converted):
        """original/converted: bytes [0, toc_end) of one table (ciphertext and the old single-chain
        identity form). Returns (new bytes for [0, toc_end), the toolset plaintext as blocks)."""
        conv = np.frombuffer(converted, np.uint8)
        # the toolset's plaintext, as the old conversion encoded it: one identity chain from 0x40, IV at 0x30
        conv_blocks = conv[IV_AT:len(original)].reshape(-1, BLOCK)
        toolset_plain = np.zeros((len(original) // BLOCK, BLOCK), np.uint8)
        toolset_plain[HEADER // BLOCK:] = conv_blocks[1:] ^ conv_blocks[:-1]
        return self.encode_table(original, toolset_plain), toolset_plain

    def encode_table(self, original, toolset_plain):
        """original: ciphertext [0, toc_end) of one table; toolset_plain: decrypt_toc's plaintext as
        (toc_end/16, 16) blocks. Returns the three-chain identity form for [0, toc_end)."""
        orig = np.frombuffer(original, np.uint8)
        orig_blocks = orig.reshape(-1, BLOCK)
        out = orig.copy()            # gaps and the header keep their original bytes
        table_package = None
        for key, regions in chains(original[:HEADER]):
            offsets = blocks_of(regions)
            if not offsets:
                continue
            idx = [o // BLOCK for o in offsets]
            c = orig_blocks[idx]
            if key == 'header':
                package = self.header_package
            elif table_package is None:
                package = table_package = self.find_table_package(c, toolset_plain[idx], offsets)
            else:
                package = table_package   # chain C uses chain B's key
            x = np.empty_like(c)
            for i, offset in enumerate(offsets):
                if i == 0:
                    x[i] = self.decrypt_block(package, c[0])          # D(C0); the game's IV cancels
                    continue
                toolset_key = self.header_package if offset < TOOLSET_HEADER_END else self.table_package
                contiguous = offsets[i - 1] == offset - BLOCK
                if toolset_key == package and contiguous:
                    x[i] = toolset_plain[offset // BLOCK]                  # the toolset got this block right
                else:
                    x[i] = self.decrypt_block(package, c[i]) ^ c[i - 1]  # true plaintext of this chain block
            new = np.bitwise_xor.accumulate(x, axis=0)                   # C'i = Xi ^ C'(i-1)
            for i, offset in enumerate(offsets):
                out[offset:offset + BLOCK] = new[i]
        return out.tobytes()


def nested_bases(toolset_plain, header, base, pristine):
    buf = bytearray(header) + toolset_plain[HEADER // BLOCK:].tobytes()
    table = Table(bytes(buf))
    found = []
    for row in range(table.header.rows):
        loc = table.location(row)
        if loc is None or not loc.stored_size or not loc.offset:
            continue
        pristine.seek(base + loc.offset)
        if pristine.read(4) == b'9FPR':
            found.append(base + loc.offset)
    return found


def fix_file(converted_path, pristine_path):
    fixer = Fixer()
    with open(converted_path, 'r+b') as conv, open(pristine_path, 'rb') as pristine:
        stack, seen, count = [0], set(), 0
        while stack:
            base = stack.pop()
            if base in seen:
                continue
            seen.add(base)
            pristine.seek(base)
            head = pristine.read(HEADER)
            toc_end = struct.unpack_from('<I', head, 4)[0]
            pristine.seek(base)
            original = pristine.read(toc_end)
            conv.seek(base)
            converted = conv.read(toc_end)
            if converted[:HEADER] != original[:HEADER]:
                raise ValueError('%s @%#x: headers differ; not the converted copy of this file' % (converted_path, base))
            new, toolset_plain = fixer.fix_table(original, converted)
            conv.seek(base + HEADER)
            conv.write(new[HEADER:])
            count += 1
            stack.extend(nested_bases(toolset_plain, head, base, pristine))
    return count


HEADER_KEY_IV = bytes.fromhex('fa0ed6534cad7ac10ec65fbaaed601d6')   # key record 0x10000001 (unk_1462FD470)
KEY_ENTRY = 1          # section1 entry type of the table key record (sub_141FB2300)


def key_record_iv(section1, section2):
    """The IV of chains B and C: bytes 6..22 of the key record section1's type-1 entry points at."""
    for i in range(len(section1) // 8):
        if struct.unpack_from('<H', section1, 8 * i)[0] == KEY_ENTRY:
            offset = struct.unpack_from('<I', section1, 8 * i + 4)[0]
            return section2[offset + 6:offset + 22]
    raise ValueError('section1 has no key entry')


def chain_ivs(plain):
    """[(key, offsets, iv)] for a plaintext table: chain A's IV is the header key record's, B and C use
    the table key record in the table's own (plaintext) section2."""
    head = plain[:HEADER]
    s1, s2 = struct.unpack_from('<H', head, 26)[0], struct.unpack_from('<I', head, 28)[0]
    out = []
    for key, regions in chains(head):
        offsets = blocks_of(regions)
        if key == 'header':
            iv = HEADER_KEY_IV
            section1 = plain[offsets[0]:offsets[0] + 8 * s1]
            section2_at = regions[1][0]
        else:
            iv = key_record_iv(section1, plain[section2_at:section2_at + s2])
        out.append((key, offsets, iv))
    return out


def true_plain(stream, base=0):
    """The plaintext table [0, toc_end) exactly as the stock game decrypts it (real cipher, every chain
    with its own IV). Emulates every block: meant for small tables (templates, common.rpf)."""
    from rpf9_decrypt import decrypt_toc
    cipher = Rpf9Cipher()
    table_package, _ = decrypt_toc(cipher, stream, base)
    stream.seek(base)
    toc_end = struct.unpack_from('<I', stream.read(HEADER), 4)[0]
    stream.seek(base)
    raw = stream.read(toc_end)
    plain = bytearray(raw)        # gaps (never decrypted) keep their bytes
    packages = {'header': rpf9_build.header_package(), 'table': table_package}
    section1 = section2_at = None
    head = raw[:HEADER]
    s1, s2 = struct.unpack_from('<H', head, 26)[0], struct.unpack_from('<I', head, 28)[0]
    for key, regions in chains(head):
        offsets = blocks_of(regions)
        iv = HEADER_KEY_IV if key == 'header' else key_record_iv(section1, bytes(plain[section2_at:section2_at + s2]))
        cipher.load_package(packages[key])
        previous = iv
        for o in offsets:
            block = raw[o:o + BLOCK]
            plain[o:o + BLOCK] = bytes(a ^ b for a, b in zip(cipher.transform(block), previous))
            previous = block
        if key == 'header':
            section1 = bytes(plain[offsets[0]:offsets[0] + 8 * s1])
            section2_at = regions[1][0]
    return bytes(plain)


def encode_identity(plain):
    """The identity-patched game's ciphertext for a plaintext table (same length): per chain
    C'0 = P0 ^ IV, C'i = Pi ^ C'(i-1). Bytes outside the chains are left as given."""
    out = np.frombuffer(plain, np.uint8).copy()
    for _, offsets, iv in chain_ivs(plain):
        p = np.stack([out[o:o + BLOCK] for o in offsets])
        p[0] ^= np.frombuffer(iv, np.uint8)
        c = np.bitwise_xor.accumulate(p, axis=0)
        for i, o in enumerate(offsets):
            out[o:o + BLOCK] = c[i]
    return out.tobytes()


def decode_identity(data, base=0):
    """The plaintext the identity-patched game reads from a table at base (inverse of encode_identity)."""
    head = bytes(data[base:base + HEADER])
    toc_end = struct.unpack_from('<I', head, 4)[0]
    raw = np.frombuffer(bytes(data[base:base + toc_end]), np.uint8)
    plain = raw.copy()
    s1, s2 = struct.unpack_from('<H', head, 26)[0], struct.unpack_from('<I', head, 28)[0]
    section1 = section2_at = None
    for key, regions in chains(head):
        offsets = blocks_of(regions)
        if key == 'header':
            iv = HEADER_KEY_IV
        else:
            iv = key_record_iv(section1, plain[section2_at:section2_at + s2].tobytes())
        previous = np.frombuffer(iv, np.uint8)
        for o in offsets:
            block = raw[o:o + BLOCK]
            plain[o:o + BLOCK] = block ^ previous
            previous = block
        if key == 'header':
            section1 = plain[offsets[0]:offsets[0] + 8 * s1].tobytes()
            section2_at = regions[1][0]
    return plain.tobytes()


def convert_file(path, journal_path):
    """Convert an original archive's tables (nested included) in place to the three-chain identity form.
    Each table region's original bytes go to the journal {u64 count, then u64 offset, u32 length, bytes},
    the format rpf9_patch restore reads. Returns the number of tables converted."""
    from rpf9_decrypt import decrypt_toc
    fixer = Fixer()
    runs, count = [], 0
    with open(path, 'r+b') as f:
        stack, seen, last = [0], set(), None
        while stack:
            base = stack.pop()
            if base in seen:
                continue
            seen.add(base)
            last, plain = decrypt_toc(fixer.cipher, f, base, preferred=[last] if last is not None else ())
            fixer.loaded = None          # decrypt_toc loaded its own package into the shared cipher
            toc_end = struct.unpack_from('<I', plain, 4)[0]
            f.seek(base)
            original = f.read(toc_end)
            toolset_plain = np.frombuffer(plain[:toc_end], np.uint8).reshape(-1, BLOCK)
            new = fixer.encode_table(original, toolset_plain)
            runs.append((base + HEADER, original[HEADER:]))
            f.seek(base + HEADER)
            f.write(new[HEADER:])
            count += 1
            table = Table(plain)
            for row in range(table.header.rows):
                loc = table.location(row)
                if loc is None or not loc.stored_size or not loc.offset:
                    continue
                f.seek(base + loc.offset)
                if f.read(4) == b'9FPR':
                    stack.append(base + loc.offset)
    with open(journal_path, 'wb') as journal:
        journal.write(struct.pack('<Q', len(runs)))
        for offset, data in runs:
            journal.write(struct.pack('<QI', offset, len(data)))
            journal.write(data)
    return count


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    n = fix_file(sys.argv[1], sys.argv[2])
    print('%s: %d tables rewritten as three identity chains' % (sys.argv[1], n))
