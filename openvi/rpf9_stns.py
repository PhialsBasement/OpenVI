"""Decrypt the game's encrypted name tables (STNS / kind-19 cipher).

The title decrypts them with sub_1455DBAA0: AES-256-CBC whose block function (0x145646730, run under
emulation by rpf9_decrypt.Rpf9Cipher) uses key package 0x1000000E (flags 0x02000000) from the key bank,
with the fixed IV at 0x14659E620. Verified byte for byte against the title's own decrypt calls captured in
larp (data/stns_test). Plaintext: NUL-terminated names, zero padded to 16 bytes.

usage: rpf9_stns.py CIPHERTEXT_FILE   prints the decrypted names
"""
import struct
import sys

import rpf9_build
from rpf9_decrypt import Rpf9Cipher

KEY_METADATA = 0x1000000E << 32 | 0x02000000
BLOCK_FUNCTION = 0x145646730
IV = bytes.fromhex('335d6ed43e362bfae61a28e5d16cfd64')   # 0x14659E620 in GTA6.Xbox.v1.0.2.1
BLOCK = 16
MAX_ENTRIES = 64


class StnsCipher:
    def __init__(self):
        self.cipher = Rpf9Cipher(function=BLOCK_FUNCTION)
        self.cipher.load_package(rpf9_build.package_with_metadata(KEY_METADATA))

    def decrypt(self, ciphertext):
        """Plaintext of a whole number of 16-byte blocks."""
        if len(ciphertext) % BLOCK:
            raise ValueError('ciphertext is %d bytes, not a multiple of %d' % (len(ciphertext), BLOCK))
        return self.cipher.decrypt_cbc(ciphertext, IV)


PARSED_RESOURCE_TABLE_AT = 0x40     # 0DRP header: pointer to the name-table blob
SYSTEM_BASE = 0x50000000
# Domain i of a table kind 0x101 + i is decrypted with key 0x1000000E only for domains 1 and 30
# (sub_140931610); the others use 0x1000000D, which this build does not ship.
DECRYPTABLE_KINDS = {0x102, 0x11F}


def table_entries(blob, at=0):
    """[(kind, ciphertext)] of a name-table blob: u32 count, count x {u32 kind, u32 size}, then the data."""
    count = struct.unpack_from('<I', blob, at)[0]
    if count > MAX_ENTRIES:
        raise ValueError('name table claims %d entries' % count)
    pos = at + 4 + 8 * count
    out = []
    for i in range(count):
        kind, size = struct.unpack_from('<II', blob, at + 4 + 8 * i)
        if pos + size > len(blob):
            raise ValueError('name table entry runs past the data')
        out.append((kind, blob[pos:pos + size]))
        pos += size
    return out


def parsed_resource_table(data):
    """Name-table entries of a parsed resource (0DRP), or [] if it has none."""
    address = struct.unpack_from('<Q', data, PARSED_RESOURCE_TABLE_AT)[0]
    return table_entries(data, address - SYSTEM_BASE) if address else []


def names(plaintext):
    """The NUL-separated names of a decrypted table (trailing padding dropped)."""
    return [n.decode('latin-1') for n in plaintext.rstrip(b'\0').split(b'\0')] if plaintext.strip(b'\0') else []


def main(path):
    for name in names(StnsCipher().decrypt(open(path, 'rb').read())):
        print(name)


if __name__ == '__main__':
    main(sys.argv[1])
