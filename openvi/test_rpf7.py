"""Checks rpf7 on small RPF7 (OPEN) archives built here, so no GTA V files are needed.

Run: python3 test_rpf7.py
"""
import struct
import sys
import zlib

from rpf7 import Archive, page_size, resource_version, MAGIC, OPEN, DIRECTORY, RESOURCE_BIT, PAGE

PLAIN_TEXT = b'stored as is'
DEFLATED_TEXT = b'deflated ' * 50
# Page flags for a one-page (0x200-byte) segment: bit 27 = one unit of the base size 0x200.
ONE_PAGE = 1 << 27
RESOURCE_VERSION = 0xA2           # system flags carry the high nibble, graphics flags the low one
SYSTEM_FLAGS = ONE_PAGE | (RESOURCE_VERSION >> 4) << 28
GRAPHICS_FLAGS = ONE_PAGE | (RESOURCE_VERSION & 0xF) << 28
RESOURCE_PAGES = bytes(range(256)) * 4          # system page + graphics page, 0x400 bytes
RESOURCE_HEADER_BYTES = 16


def deflate(data):
    packer = zlib.compressobj(9, zlib.DEFLATED, -15)
    return packer.compress(data) + packer.flush()


def build_archive(files):
    """An OPEN RPF7 with one root directory holding files: [(name, kind, payload)], kind 'plain' |
    'deflated' | 'resource'. Payloads start at 512-byte pages after the table."""
    names = bytearray(b'\0')
    name_offsets = []
    for name, _, _ in files:
        name_offsets.append(len(names))
        names += name.encode() + b'\0'
    names += b'\0' * (-len(names) % 16)
    count = 1 + len(files)
    table_end = 16 + 16 * count + len(names)
    body = bytearray(b'\0' * (-(table_end) % PAGE))
    entries = [struct.pack('<IIII', 0, DIRECTORY, 1, len(files))]
    position = table_end + len(body)
    for (name, kind, payload), name_offset in zip(files, name_offsets):
        if kind == 'plain':
            stored, extra = payload, struct.pack('<II', len(payload), 0)
            stored_size, page = 0, position // PAGE
        elif kind == 'deflated':
            stored = deflate(payload)
            extra, stored_size, page = struct.pack('<II', len(payload), 0), len(stored), position // PAGE
        else:
            stored = bytes(RESOURCE_HEADER_BYTES) + deflate(payload)
            extra = struct.pack('<II', SYSTEM_FLAGS, GRAPHICS_FLAGS)
            stored_size, page = len(stored), position // PAGE | RESOURCE_BIT
        entries.append(struct.pack('<H', name_offset) + stored_size.to_bytes(3, 'little')
                       + page.to_bytes(3, 'little') + extra)
        chunk = stored + b'\0' * (-len(stored) % PAGE)
        body += chunk
        position += len(chunk)
    header = struct.pack('<4sIII', MAGIC, count, len(names), OPEN)
    return header + b''.join(entries) + bytes(names) + bytes(body)


def check_plain_and_deflated_files_read_back():
    archive = Archive(build_archive([('a.txt', 'plain', PLAIN_TEXT), ('b.txt', 'deflated', DEFLATED_TEXT)]))
    _, plain = archive.find('a.txt')
    _, deflated = archive.find('b.txt')
    return archive.read(plain) == PLAIN_TEXT and archive.read(deflated) == DEFLATED_TEXT


def check_resource_pages_and_version():
    archive = Archive(build_archive([('r.ydr', 'resource', RESOURCE_PAGES)]))
    _, entry = archive.find('r.ydr')
    sizes_match = page_size(entry.system_flags) + page_size(entry.graphics_flags) == len(RESOURCE_PAGES)
    return (entry.resource and sizes_match and archive.read(entry) == RESOURCE_PAGES
            and resource_version(entry.system_flags, entry.graphics_flags) == RESOURCE_VERSION)


def check_nested_archive_path():
    inner = build_archive([('x.txt', 'plain', PLAIN_TEXT)])
    outer = Archive(build_archive([('inner.rpf', 'plain', inner)]))
    archive, entry = outer.find('inner.rpf/x.txt')
    return archive.read(entry) == PLAIN_TEXT


def check_encrypted_archive_is_refused():
    data = bytearray(build_archive([('a.txt', 'plain', PLAIN_TEXT)]))
    data[12:16] = struct.pack('<I', 0x0FFFFFF9)       # an encryption tag other than OPEN
    try:
        Archive(bytes(data))
    except ValueError:
        return True
    return False


def main():
    checks = [check_plain_and_deflated_files_read_back, check_resource_pages_and_version,
              check_nested_archive_path, check_encrypted_archive_is_refused]
    failed = [c.__name__ for c in checks if not c()]
    for c in checks:
        print('%-45s %s' % (c.__name__, 'FAIL' if c.__name__ in failed else 'ok'))
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
