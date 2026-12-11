"""Read GTA V RPF7 archives left unencrypted by OpenIV ('OPEN'): list and extract files, nested too.

Layout (CodeWalker RpfFile.cs, MIT): header {'7FPR', u32 entry count, u32 names length, u32 encryption},
16-byte entries, then the names. Entries:
  directory {u32 name offset, u32 0x7FFFFF00, u32 first entry, u32 entry count}
  file      {u16 name offset, u24 stored size (0 = stored uncompressed), u24 offset / 512,
             u32 uncompressed size, u32 encryption}
  resource  {u16 name offset, u24 stored size, u24 offset / 512 with bit 23 set,
             u32 system page flags, u32 graphics page flags}
A resource's stored bytes are a 16-byte header then raw deflate of its system and graphics pages, whose
sizes the page flags give (page_size). A stored size of 0xFFFFFF means the real one is in that header.

usage: rpf7.py ARCHIVE                 list
       rpf7.py ARCHIVE PATH OUT        extract one file (nested archives as dir.rpf/inner/path)
"""
import struct
import sys
import zlib
from dataclasses import dataclass

MAGIC, OPEN = b'7FPR', 0x4E45504F
ENTRY_SIZE, PAGE = 16, 512
DIRECTORY = 0x7FFFFF00
RESOURCE_BIT = 0x800000
BIG_SIZE = 0xFFFFFF
RESOURCE_HEADER = 16


@dataclass
class Entry:
    path: str
    offset: int          # in the archive bytes
    stored: int          # stored size (0 = uncompressed file of `size` bytes)
    size: int            # uncompressed size (files) or system + graphics size (resources)
    resource: bool
    system_flags: int = 0
    graphics_flags: int = 0


def page_size(flags):
    """Bytes of one resource segment from its page flags (CodeWalker GetSizeFromFlags)."""
    counts = (((flags >> 27) & 1), ((flags >> 26) & 1) << 1, ((flags >> 25) & 1) << 2,
              ((flags >> 24) & 1) << 3, ((flags >> 17) & 0x7F) << 4, ((flags >> 11) & 0x3F) << 5,
              ((flags >> 7) & 0xF) << 6, ((flags >> 5) & 0x3) << 7, ((flags >> 4) & 1) << 8)
    return (0x200 << (flags & 0xF)) * sum(counts)


def resource_version(system_flags, graphics_flags):
    return ((system_flags >> 28) & 0xF) << 4 | ((graphics_flags >> 28) & 0xF)


class Archive:
    def __init__(self, data):
        if len(data) < 16:
            raise ValueError('too short for an RPF7 header')
        magic, count, names_length, encryption = struct.unpack_from('<4sIII', data)
        if magic != MAGIC:
            raise ValueError('not an RPF7 archive')
        if encryption != OPEN:
            raise ValueError('encrypted RPF7 (%#x): only OPEN archives are read' % encryption)
        if 16 + ENTRY_SIZE * count + names_length > len(data):
            raise ValueError('entry table runs past the archive')
        self.data = data
        self.table = data[16:16 + ENTRY_SIZE * count]
        self.names = data[16 + ENTRY_SIZE * count:16 + ENTRY_SIZE * count + names_length]
        self.count = count
        self.entries = list(self._walk(0, ''))

    def _name(self, offset):
        end = self.names.index(b'\0', offset)
        return self.names[offset:end].decode('utf-8', 'replace')

    def _walk(self, index, prefix, depth=0):
        if depth > 64 or index >= self.count:
            raise ValueError('bad directory structure')
        raw = self.table[ENTRY_SIZE * index:ENTRY_SIZE * (index + 1)]
        if struct.unpack_from('<I', raw, 4)[0] == DIRECTORY:
            first, n = struct.unpack_from('<II', raw, 8)
            for i in range(first, first + n):
                child = self.table[ENTRY_SIZE * i:ENTRY_SIZE * (i + 1)]
                name = self._name(struct.unpack_from('<H', child)[0])
                if struct.unpack_from('<I', child, 4)[0] == DIRECTORY:
                    yield from self._walk(i, prefix + name + '/', depth + 1)
                else:
                    yield self._file(i, prefix + name)
            return
        yield self._file(index, prefix)

    def _file(self, index, path):
        raw = self.table[ENTRY_SIZE * index:ENTRY_SIZE * (index + 1)]
        stored = int.from_bytes(raw[2:5], 'little')
        page = int.from_bytes(raw[5:8], 'little')
        a, b = struct.unpack_from('<II', raw, 8)
        if page & RESOURCE_BIT:
            offset = (page & ~RESOURCE_BIT) * PAGE
            if stored == BIG_SIZE:
                h = self.data[offset:offset + RESOURCE_HEADER]
                stored = h[7] | h[14] << 8 | h[5] << 16 | h[2] << 24
            return Entry(path, offset, stored, page_size(a) + page_size(b), True, a, b)
        return Entry(path, page * PAGE, stored, a, False)

    def read(self, entry):
        """A file's bytes, or a resource's system + graphics pages."""
        chunk = self.data[entry.offset:entry.offset + (entry.stored or entry.size)]
        if len(chunk) != (entry.stored or entry.size):
            raise ValueError('%s runs past the archive' % entry.path)
        if entry.resource:
            pages = zlib.decompress(chunk[RESOURCE_HEADER:], -15)
            if len(pages) != entry.size:
                raise ValueError('%s: %d bytes, page flags say %d' % (entry.path, len(pages), entry.size))
            return pages
        return zlib.decompress(chunk, -15) if entry.stored else chunk

    def find(self, path):
        """An entry by path; 'a.rpf/inner/path' descends into nested archives. Returns (archive, entry)."""
        archive = self
        while True:
            hit = next((e for e in archive.entries if e.path == path), None)
            if hit is not None:
                return archive, hit
            outer = next((e for e in archive.entries if e.path.endswith('.rpf') and path.startswith(e.path + '/')), None)
            if outer is None:
                raise KeyError(path)
            archive, path = Archive(archive.read(outer)), path[len(outer.path) + 1:]


def listing(archive, prefix=''):
    for e in archive.entries:
        kind = 'resource v%d sys %d gfx %d' % (resource_version(e.system_flags, e.graphics_flags),
                                               page_size(e.system_flags), page_size(e.graphics_flags)) if e.resource else 'file'
        print('%-70s %10d %s' % (prefix + e.path, e.size, kind))
        if e.path.endswith('.rpf') and not e.resource:
            listing(Archive(archive.read(e)), prefix + e.path + '/')


if __name__ == '__main__':
    if len(sys.argv) == 2:
        listing(Archive(open(sys.argv[1], 'rb').read()))
    elif len(sys.argv) == 4:
        archive, entry = Archive(open(sys.argv[1], 'rb').read()).find(sys.argv[2])
        open(sys.argv[3], 'wb').write(archive.read(entry))
    else:
        raise SystemExit(__doc__)
