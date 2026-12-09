"""Checks rpf9_stns against decrypt calls captured from the running title (larp hook on sub_1455DBAA0).

Fixtures in data/stns_test: <name>_in.bin is what the title decrypted, <name>_out.bin what it got.
Run: RPF9_CRYPT_CFG=... RPF9_KEYBANK=... python3 test_rpf9_stns.py
"""
import os
import sys

from rpf9_stns import StnsCipher, names, table_entries

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'data', 'stns_test')
FONT_TABLE = 'dec_0000_784'        # 784 bytes, 49 blocks
STARTUP = 'dec_0003_32'            # 2 blocks: "startup_streaming"
FONT_TABLE_FIRST_NAMES = ['suite_extra_bold', '$font26', '$font18']
VPSO_STNS, STNS_SECTION_HEADER = 'vpso_stns_0x102.bin', 8
SHIPPED_KIND = 0x102   # domain 1: key 0x1000000E, which this build ships
VPSO_FIRST_NAMES = ['SEARCH_NO_OBST_REM', 'SEARCH_SNOW', 'SEARCH_SHOREEDGE']


def fixture(name, part):
    return open(os.path.join(FIXTURES, '%s_%s.bin' % (name, part)), 'rb').read()


def check_decrypt_matches_title_byte_for_byte(cipher):
    return all(cipher.decrypt(fixture(n, 'in')) == fixture(n, 'out') for n in (FONT_TABLE, STARTUP))


def check_names_split(cipher):
    table = names(cipher.decrypt(fixture(FONT_TABLE, 'in')))
    return table[:3] == FONT_TABLE_FIRST_NAMES and names(cipher.decrypt(fixture(STARTUP, 'in'))) == ['startup_streaming']


def check_table_entry_of_shipped_kind_decrypts(cipher):
    # A V-dialect PSO's STNS section (8-byte section header, then the table) with one kind-0x102 entry.
    blob = open(os.path.join(FIXTURES, VPSO_STNS), 'rb').read()
    entries = dict(table_entries(blob, STNS_SECTION_HEADER))
    return names(cipher.decrypt(entries[SHIPPED_KIND]))[:3] == VPSO_FIRST_NAMES


CHECKS = [check_decrypt_matches_title_byte_for_byte, check_names_split, check_table_entry_of_shipped_kind_decrypts]


def main():
    cipher = StnsCipher()
    failed = 0
    for check in CHECKS:
        ok = bool(check(cipher))
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {check.__name__}")
    print(f'{len(CHECKS) - failed}/{len(CHECKS)} passed')
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
