"""Check a chain-fixed archive against the stock game, table by table (nested included).

For every block of every chain, what the identity-patched game reads from the fixed file must equal what
the stock game reads from the pristine file with the real cipher. The first block of a chain is XORed
with the same unknown IV by both, so there we compare the stock D(C0) with the fixed C'0.
The table key comes from the toolset's own decrypt_toc, independent of rpf9_fixchains.
    test_rpf9_fixchains.py FIXED.rpf PRISTINE.rpf
"""
import struct
import sys

import numpy as np

from rpf9_decrypt import Rpf9Cipher, decrypt_toc
from rpf9_fixchains import BLOCK, HEADER, chains, blocks_of
from rpf9_toc import Table
import rpf9_build


def check_file(fixed_path, pristine_path):
    cipher = Rpf9Cipher()
    header_package = rpf9_build.header_package()
    fixed, pristine = open(fixed_path, 'rb'), open(pristine_path, 'rb')
    stack, seen = [0], set()
    tables = blocks = mismatches = 0
    last_package = None
    while stack:
        base = stack.pop()
        if base in seen:
            continue
        seen.add(base)
        table_package, plain = decrypt_toc(cipher, pristine, base, preferred=[last_package] if last_package else ())
        last_package = table_package
        head = plain[:HEADER]
        toc_end = struct.unpack_from('<I', head, 4)[0]
        pristine.seek(base)
        orig = np.frombuffer(pristine.read(toc_end), np.uint8).reshape(-1, BLOCK)
        fixed.seek(base)
        new = np.frombuffer(fixed.read(toc_end), np.uint8).reshape(-1, BLOCK)
        for key, regions in chains(head):
            cipher.load_package(header_package if key == 'header' else table_package)
            offsets = blocks_of(regions)
            for i, offset in enumerate(offsets):
                c, n = orig[offset // BLOCK], new[offset // BLOCK]
                d = np.frombuffer(cipher.transform(c.tobytes()), np.uint8)
                if i == 0:
                    ok = np.array_equal(d, n)
                else:
                    p = offsets[i - 1] // BLOCK
                    ok = np.array_equal(d ^ orig[p], n ^ new[p])
                blocks += 1
                mismatches += not ok
        tables += 1
        table = Table(plain)
        for row in range(table.header.rows):
            loc = table.location(row)
            if loc is None or not loc.stored_size or not loc.offset:
                continue
            pristine.seek(base + loc.offset)
            if pristine.read(4) == b'9FPR':
                stack.append(base + loc.offset)
    return tables, blocks, mismatches


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    t, b, m = check_file(sys.argv[1], sys.argv[2])
    print('%s: %d tables, %d chain blocks compared with the stock game, %d mismatches' % (sys.argv[1], t, b, m))
    sys.exit(1 if m else 0)
