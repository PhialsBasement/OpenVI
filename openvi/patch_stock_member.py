"""List an add-on pack in common.rpf's dlclist, in place and journaled; or undo it.

The game reads commoncrc:/data/dlclist.xml during init (sub_141E19350); commoncrc: is a plain relative
device onto common.rpf, so this is common.rpf's data/dlclist.xml member. Each listed PT_FOLDER pack is
added (sub_142759E60) and its GROUP_EARLY_ON group runs before any level load (build_addon_pack.py).

The new XML is deflated (7z beats zlib -9) into the member's existing slot, so nothing else in the file
moves; the table changes only in the member's decoded size, its chunk descriptor (sub_14550DB40 mode 3,
which the reader follows when the row has a COMPRESSION value and no ENCRYPTION value, sub_14141D8A0) and
its encryption record, which is cleared; it is re-encoded for the identity-patched game. A member written
this way is read by the game (the vehicle index rewritten like this was found parsed in its memory).
The original table and payload bytes go to INSTALLED.addonbak first ({u64 count, then u64 offset,
u32 length, bytes}); `restore` writes them back.

usage: patch_stock_member.py dlclist INSTALLED_COMMON.rpf PACK_PATH [PACK_PATH ...]
       patch_stock_member.py restore INSTALLED.rpf
"""
import os
import struct
import subprocess
import sys
import tempfile
import zlib
from xml.sax.saxutils import escape

from rpf9_extract import decode_payload, COMPRESSION_RECORD as COMPRESSION
from rpf9_fixchains import decode_identity, encode_identity
from rpf9_namehash import name_hash
from rpf9_toc import Table, LOCATION_WIDE, LOCATION_COMPACT
from rpf9_write import _value_slot, ENCRYPTION_RECORD, NO_VALUE

DLCLIST_NAME = name_hash('data/dlclist.xml')
NAME_COLUMN = 0x73BCB72DCE74F11F
SMALL_CHUNKS = 3                     # mode: descriptor = 0x10000 - decoded | (0x10000 - compressed) << 16
CHUNK_LIMIT = 0x10000
# The decoded size inside a location record: (byte offset of its u64, bits) per record kind.
DECODED_SIZE_FIELDS = {LOCATION_WIDE: (16, 44), LOCATION_COMPACT: (8, 48)}
ZLIB_BEST = b'\x78\xda'
GZIP_HEADER, GZIP_TRAILER, GZIP_FLAG_NAME = 10, 8, 0x08


def deflate_best(data):
    """data as a zlib stream, deflated by 7z. Checked by inflating it."""
    with tempfile.TemporaryDirectory() as tmp:
        src, dst = os.path.join(tmp, 'in.bin'), os.path.join(tmp, 'out.gz')
        open(src, 'wb').write(data)
        subprocess.run(['7z', 'a', '-tgzip', '-mx=9', '-mfb=258', '-mpass=15', dst, src],
                       check=True, stdout=subprocess.DEVNULL)
        gz = open(dst, 'rb').read()
    start = gz.index(b'\0', GZIP_HEADER) + 1 if gz[3] & GZIP_FLAG_NAME else GZIP_HEADER
    stream = ZLIB_BEST + gz[start:-GZIP_TRAILER] + struct.pack('>I', zlib.adler32(data))
    if zlib.decompress(stream) != data:
        raise ValueError('recompressed member does not inflate back')
    return stream


def dlclist_xml(pack_paths):
    """SMandatoryPacksData listing PT_FOLDER packs (Item fields Path/Type, sub_141E19350's parser
    descriptors), without whitespace so it fits the stock member's slot."""
    items = ''.join('<Item><Path>%s</Path><Type>PT_FOLDER</Type></Item>' % escape(p) for p in pack_paths)
    return ('<SMandatoryPacksData><Packs>%s</Packs></SMandatoryPacksData>' % items).encode()


class Member:
    """A member of the archive at `base` in an installed (identity-converted) archive file."""

    def __init__(self, installed, base, name):
        self.installed, self.base, self.name = installed, base, name
        with open(installed, 'rb') as f:
            f.seek(base)
            head = f.read(0x40)
            if head[:4] != b'9FPR':
                raise SystemExit('no archive at %#x in %s' % (base, installed))
            f.seek(base)
            self.table_bytes = f.read(struct.unpack_from('<I', head, 4)[0])
        self.plain = decode_identity(self.table_bytes)
        self.table = Table(self.plain)
        nc = self.table.column_index(NAME_COLUMN)
        self.row = next(r for r in range(self.table.header.rows) if bytes(self.table.value(r, nc)) == name)
        self.loc = self.table.location(self.row)

    def stored(self):
        with open(self.installed, 'rb') as f:
            f.seek(self.base + self.loc.offset)
            return f.read(self.loc.stored_size)

    def chunk_descriptor(self):
        """(position in the plain table, value) of the member's single chunk descriptor."""
        _, start, _, _ = _value_slot(self.table, self.row, self.table.column_index(COMPRESSION))
        offset, count, _, mode = struct.unpack_from('<IHBB', self.plain, start)
        if count != 1 or mode != SMALL_CHUNKS:
            raise SystemExit('member is not one small chunk (count %d, mode %d): not handled' % (count, mode))
        at = start + offset
        return at, struct.unpack_from('<Q', self.plain, at)[0]

    def encrypted(self):
        column = self.table.column_index(ENCRYPTION_RECORD)
        return column is not None and self.table.value(self.row, column) is not None

    def content(self):
        if self.encrypted():
            raise SystemExit('member is encrypted: not readable here')
        return decode_payload(self.stored(), self.loc.decoded_size)

    def replace(self, new_content):
        """Write new_content deflated into the member's slot, as an unencrypted single-chunk member."""
        journal = self.installed + '.addonbak'
        if os.path.exists(journal):
            raise SystemExit('%s exists: restore first' % journal)
        stream = deflate_best(new_content)
        if len(stream) > self.loc.stored_size or len(new_content) >= CHUNK_LIMIT:
            raise SystemExit('new content (%d bytes, %d compressed) does not fit the slot (%d)'
                             % (len(new_content), len(stream), self.loc.stored_size))
        plain = bytearray(self.plain)
        self._set_decoded_size(plain, len(new_content))
        at, old = self.chunk_descriptor()
        new = (old & ~0xFFFFFFFF) | ((CHUNK_LIMIT - len(stream)) << 16) | (CHUNK_LIMIT - len(new_content))
        struct.pack_into('<Q', plain, at, new)
        if self.encrypted():
            pos, _, _, _ = _value_slot(self.table, self.row, self.table.column_index(ENCRYPTION_RECORD))
            width = self.table.header.index_width
            plain[pos:pos + width] = NO_VALUE[width].to_bytes(width, 'little')
        old_payload = self.stored()
        with open(journal, 'wb') as j:
            j.write(struct.pack('<Q', 2))
            for offset, data in ((self.base, self.table_bytes), (self.base + self.loc.offset, old_payload)):
                j.write(struct.pack('<QI', offset, len(data)))
                j.write(data)
        with open(self.installed, 'r+b') as f:
            f.seek(self.base)
            f.write(encode_identity(bytes(plain)))
            f.seek(self.base + self.loc.offset)
            f.write(stream + bytes(self.loc.stored_size - len(stream)))
        return len(stream)

    def _set_decoded_size(self, plain, size):
        field = next(((self.table.column_index(kind), at, bits) for kind, (at, bits) in DECODED_SIZE_FIELDS.items()
                      if self.table.column_index(kind) is not None
                      and self.table.value(self.row, self.table.column_index(kind)) is not None), None)
        if field is None:
            raise SystemExit('member has no wide or compact location record: not handled')
        column, at, bits = field
        _, start, _, _ = _value_slot(self.table, self.row, column)
        value = struct.unpack_from('<Q', plain, start + at)[0]
        struct.pack_into('<Q', plain, start + at, (value & ~((1 << bits) - 1)) | size)


def check_written(installed, base, name, new_content, stream_size):
    """Read the member back as the game does: no encryption, chunk sizes, decoded size and content."""
    member = Member(installed, base, name)
    _, descriptor = member.chunk_descriptor()
    sizes = (CHUNK_LIMIT - ((descriptor >> 16) & 0xFFFF), CHUNK_LIMIT - (descriptor & 0xFFFF))
    if member.encrypted():
        raise ValueError('encryption record still set')
    if sizes != (stream_size, len(new_content)) or member.loc.decoded_size != len(new_content):
        raise ValueError('sizes read back %s / %d, expected %s' % (sizes, member.loc.decoded_size,
                                                                    (stream_size, len(new_content))))
    if member.content() != new_content:
        raise ValueError('content does not read back')


def list_packs(installed, pack_paths):
    member = Member(installed, 0, DLCLIST_NAME)
    new = dlclist_xml(pack_paths)
    used = member.replace(new)
    check_written(installed, 0, DLCLIST_NAME, new, used)
    print('%s: dlclist lists %s; %d of %d slot bytes' % (installed, pack_paths, used, member.loc.stored_size))


def restore(installed):
    journal = installed + '.addonbak'
    with open(journal, 'rb') as j, open(installed, 'r+b') as f:
        (count,) = struct.unpack('<Q', j.read(8))
        for _ in range(count):
            offset, length = struct.unpack('<QI', j.read(12))
            f.seek(offset)
            f.write(j.read(length))
    os.remove(journal)
    print('%s: restored' % installed)


if __name__ == '__main__':
    args = sys.argv[1:]
    if len(args) >= 3 and args[0] == 'dlclist':
        list_packs(args[1], args[2:])
    elif len(args) == 2 and args[0] == 'restore':
        restore(args[1])
    else:
        raise SystemExit(__doc__)
