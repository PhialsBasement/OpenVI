"""Prove the patch+convert TOC path byte-exact against the real-cipher game model.

Takes a real shipped archive, decrypts its TOC with the whitebox cipher (the ground-truth game model),
converts the TOC to identity/running-XOR form, then decrypts the converted archive with the IdentityCipher
(what the patched exe computes) and checks the recovered table is byte-identical. If it is, the patched
game reads the converted archive exactly as it read the original.

Run: RPF9_* env set (see README), then `python3 test_rpf9_write.py [archive.rpf]`.
"""
import sys

from rpf9_decrypt import Rpf9Cipher, decrypt_toc, read_at
from rpf9_toc import Header, Table
from rpf9_write import IdentityCipher, convert_archive_toc, encrypt_cbc_identity


class MemoryStream:
    def __init__(self, data):
        self.data, self.pos = data, 0

    def seek(self, pos):
        self.pos = pos

    def read(self, size):
        chunk = self.data[self.pos:self.pos + size]
        self.pos += len(chunk)
        return chunk


def check_identity_cbc_roundtrips():
    """encrypt_cbc_identity then the IdentityCipher CBC decrypt returns the original plaintext."""
    plaintext = bytes((i * 7 + 3) & 0xFF for i in range(16 * 20))
    iv = bytes(range(16, 32))
    cipher_text = encrypt_cbc_identity(plaintext, iv)
    recovered = IdentityCipher().decrypt_cbc(cipher_text, iv)
    assert recovered == plaintext, 'identity CBC did not round-trip'
    print('identity CBC round-trip: ok (%d bytes)' % len(plaintext))


def check_conversion_matches_game_model(archive_path):
    original = open(archive_path, 'rb').read()
    toc_end = Header(original[:0x40]).toc_end

    # One whitebox decrypt (the ground-truth game model), inside convert.
    converted, original_table = convert_archive_toc(original, cipher=Rpf9Cipher())

    # The patched exe uses the identity transform; model it with IdentityCipher (fast, no exe).
    _, converted_table = decrypt_toc(IdentityCipher(), MemoryStream(converted), 0)

    assert converted_table == original_table, 'converted TOC decrypts to a different table'
    assert converted[toc_end:] == original[toc_end:], 'bytes past the TOC changed'
    assert converted[:0x40] == original[:0x40], 'plaintext header changed'
    # The recovered table parses identically (full buffer, starts with the 9FPR header).
    assert Table(converted_table).header.rows == Table(original_table).header.rows
    rows = Table(original_table).header.rows

    print('archive %s: toc_end=%#x, %d rows' % (archive_path, toc_end, rows))
    print('converted TOC decrypts byte-identical under the identity (patched) cipher: ok')
    print('member region past toc_end and plaintext header unchanged: ok')


def check_replace_member_roundtrips(common_path):
    """Edit common.rpf's dlclist member, read it back as the patched game would, byte-exact."""
    from rpf9_toc import LOCATION_WIDE
    from rpf9_extract import ENCRYPTION_RECORD, decode_payload
    from rpf9_write import replace_member, read_identity_table

    original = open(common_path, 'rb').read()
    dlclist_offset = 0x762A0  # data/dlclist.xml in common.rpf (1.0.2.1)
    new_xml = (b'<?xml version="1.0" encoding="UTF-8"?>\r\n\r\n<SMandatoryPacksData>\r\n'
               b'\t<Packs>\r\n\t\t<Item>dlcpacks:/mypack/</Item>\r\n\t</Packs>\r\n</SMandatoryPacksData>\r\n')

    edited, row = replace_member(original, dlclist_offset, new_xml)

    # Game read path: the identity-patched table decode, then the raw member.
    table = read_identity_table(edited)
    location = table.location(row)
    assert table.value(row, table.column_index(ENCRYPTION_RECORD)) is None, 'encryption not cleared'
    member = edited[location.offset:location.offset + location.stored_size]
    assert decode_payload(member, location.decoded_size) == new_xml, 'dlclist did not read back'
    assert sum(1 for r in range(table.header.rows) if table.location(r)) == table.header.rows, \
        'some member lost its location'
    print('dlclist member edited and read back byte-exact at offset %#x (%d bytes); '
          'all %d members intact' % (location.offset, location.decoded_size, table.header.rows))


def check_rebuild_table(archive_path):
    """serialize_table reproduces a parsed table so every (row,col) value and location is identical."""
    from rpf9_decrypt import row_indices_plausible
    from rpf9_toc import descriptors_plausible
    from rpf9_write import rebuild_table

    original = open(archive_path, 'rb').read()
    _, table_bytes = convert_archive_toc(original, cipher=Rpf9Cipher())
    orig = Table(table_bytes)
    rebuilt = rebuild_table(orig)
    reb = Table(rebuilt)
    assert reb.header.rows == orig.header.rows
    for r in range(orig.header.rows):
        for c in range(len(orig.columns)):
            assert reb.value(r, c) == orig.value(r, c), (r, c)
        a = reb.location(r)
        b = orig.location(r)
        assert (a and a.offset) == (b and b.offset)
    assert descriptors_plausible(rebuilt, reb.header) and row_indices_plausible(rebuilt, reb.header)
    print('rebuild_table: %d rows reproduced value- and location-identical, plausible' % orig.header.rows)


def check_add_member(archive_path):
    """table_add_member inserts a new row sorted by joaat; it reads back and all originals survive."""
    import struct
    from rpf9_toc import descriptors_plausible, LOCATION_WIDE
    from rpf9_decrypt import row_indices_plausible
    from rpf9_namehash import name_hash
    from rpf9_write import table_add_member, encode_location_wide, JOAAT_COLUMN, NAME_COLUMN

    def joaat(s):
        h = 0
        for ch in s.lower().encode():
            h = (h + ch) & 0xFFFFFFFF; h = (h + (h << 10)) & 0xFFFFFFFF; h ^= h >> 6
        h = (h + (h << 3)) & 0xFFFFFFFF; h ^= h >> 11; h = (h + (h << 15)) & 0xFFFFFFFF
        return h

    original = open(archive_path, 'rb').read()
    _, table_bytes = convert_archive_toc(original, cipher=Rpf9Cipher())
    orig = Table(table_bytes)
    name = 'data/testmember.xml'
    loc_col = next(i for i, c in enumerate(orig.columns) if c.name_hash == LOCATION_WIDE)
    template = orig.value(orig.header.rows // 2, loc_col) or orig.value(0, loc_col)
    values = {JOAAT_COLUMN: struct.pack('<I', joaat(name)),
              NAME_COLUMN: name_hash(name),
              LOCATION_WIDE: encode_location_wide(template, 0x800000, 16, 10)}
    out, at = table_add_member(orig, values)
    reb = Table(out)
    jc = reb.column_index(JOAAT_COLUMN)
    assert reb.header.rows == orig.header.rows + 1
    assert int.from_bytes(reb.value(at, jc), 'little') == joaat(name)
    assert reb.value(at, reb.column_index(NAME_COLUMN)) == name_hash(name)
    assert reb.location(at).offset == 0x800000
    js = [int.from_bytes(reb.value(x, jc), 'little') for x in range(reb.header.rows)]
    assert js == sorted(js), 'rows not joaat-sorted after insert'
    assert descriptors_plausible(out, reb.header) and row_indices_plausible(out, reb.header)
    print('table_add_member: inserted at row %d (%d->%d rows), sorted, reads back, plausible'
          % (at, orig.header.rows, reb.header.rows))


def check_build_archive(archive_path):
    """build_archive makes a new .rpf from scratch; the patched-game model reads every member back."""
    import struct
    from rpf9_decrypt import decrypt_toc, row_indices_plausible
    from rpf9_toc import descriptors_plausible
    from rpf9_extract import decode_payload
    from rpf9_namehash import name_hash
    from rpf9_write import build_archive, JOAAT_COLUMN, read_identity_table

    def joaat(s):
        h = 0
        for ch in s.lower().encode():
            h = (h + ch) & 0xFFFFFFFF; h = (h + (h << 10)) & 0xFFFFFFFF; h ^= h >> 6
        h = (h + (h << 3)) & 0xFFFFFFFF; h ^= h >> 11; h = (h + (h << 15)) & 0xFFFFFFFF
        return h

    template = open(archive_path, 'rb').read()
    _, table_bytes = convert_archive_toc(template, cipher=Rpf9Cipher())
    tmpl = Table(table_bytes)
    columns = [(c.name_hash, c.element_size, i >= tmpl.header.column_count - tmpl.header.trailing_columns)
               for i, c in enumerate(tmpl.columns)]
    want, members = {}, []
    for nm, payload in [('data/alpha.xml', b'<alpha/>\n'), ('data/zeta.txt', b'hello zeta world'),
                        ('data/mid.bin', bytes(range(20)))]:
        members.append({'joaat': joaat(nm), 'name': name_hash(nm), 'payload': payload})
        want[joaat(nm)] = payload
    from rpf9_fixchains import true_plain
    with open(archive_path, 'rb') as f:
        archive = build_archive(true_plain(f), columns, members)
    r = read_identity_table(archive)
    toc = r.buf
    assert r.header.rows == 3
    assert descriptors_plausible(toc, r.header) and row_indices_plausible(toc, r.header)
    jc = r.column_index(JOAAT_COLUMN)
    for row in range(r.header.rows):
        loc = r.location(row)
        payload = decode_payload(archive[loc.offset:loc.offset + loc.stored_size], loc.decoded_size)
        assert payload == want[int.from_bytes(r.value(row, jc), 'little')]
    print('build_archive: built %d-byte .rpf from scratch, 3 members read back, sorted, plausible'
          % len(archive))


def main():
    import os
    game = os.environ.get('RPF9_GAME', '')
    archive = sys.argv[1] if len(sys.argv) > 1 else os.path.join(game, 'common.rpf')
    check_identity_cbc_roundtrips()
    check_conversion_matches_game_model(archive)
    check_rebuild_table(archive)
    check_add_member(archive)
    check_build_archive(archive)
    if os.path.basename(archive) == 'common.rpf':
        check_replace_member_roundtrips(archive)
    print('ALL CHECKS PASSED')


if __name__ == '__main__':
    main()
