"""Checks rpf9_fs against facts established by hand on Xbox 1.0.2.1 (needs the game files and keys).

Run: RPF9_CRYPT_CFG=... RPF9_KEYBANK=... python3 test_rpf9_fs.py
"""
import sys

from rpf9_fs import Browser, name_variants
from rpf9_namehash import name_hash

# common.rpf: core pack setup2.xml sits at this offset (read by hand, SSetupData with deviceName core).
COMMON_SETUP2_OFFSET = 0x64D000
# common.rpf data/dlclist.xml is one of the 149 encrypted common members; it holds SMandatoryPacksData.
DLCLIST_PATH = 'common/data/dlclist.xml'
# packs.rpf nested archive mounted by ccs_core_vehicle.meta; index.tsv lists 1962 members under it.
VEHICLE_METADATA_PATH = 'packs/packs/base/data/vehicles/vehicle_metadata'
VEHICLE_METADATA_MEMBERS = 1962
# Its member common_vehicle: decoded size from the nested table (index.tsv row 0x9ae6000).
COMMON_VEHICLE_DECODED = 16266704


def check_name_hash_matches_table_entry(browser):
    entries = browser.archive('common').table()
    setup2 = next(e for e in entries if e.offset == COMMON_SETUP2_OFFSET)
    return setup2.name_hash == name_hash('setup2.xml')


def check_encrypted_member_decrypts(browser):
    node = browser.resolve(DLCLIST_PATH)
    data = node.archive.read(node.entry)
    return node.entry.record is not None and b'<SMandatoryPacksData>' in data


def check_nested_archive_lists_all_members(browser):
    members = browser.children(browser.resolve(VEHICLE_METADATA_PATH))
    return len(members) == VEHICLE_METADATA_MEMBERS


def check_nested_member_reads_full_size(browser):
    node = browser.resolve(VEHICLE_METADATA_PATH + '/common_vehicle')
    return len(node.archive.read(node.entry)) == COMMON_VEHICLE_DECODED


def check_variants_strip_device_and_extension(_):
    variants = name_variants('$(target)/packs/base/data/vehicles/vehicle_metadata.rpf')
    return 'packs/base/data/vehicles/vehicle_metadata' in variants and 'vehicle_metadata' in variants


def content_type_at(browser, path):
    node = browser.resolve(path)
    return node.archive.content_type(node.entry)


def check_encrypted_xml_typed_by_root(browser):
    return content_type_at(browser, DLCLIST_PATH) == 'xml:SMandatoryPacksData'


def check_parsed_resource_typed(browser):
    # Every vehicle_metadata resource carries the 0DRP tag; the table gives resource version 11.
    return content_type_at(browser, VEHICLE_METADATA_PATH + '/common_vehicle') == 'pres.v11'


def check_head_matches_full_read(browser):
    # head() decodes only a prefix; it must equal the start of a full read (encrypted and nested cases).
    paths = [DLCLIST_PATH, VEHICLE_METADATA_PATH + '/common_vehicle']
    for path in paths:
        node = browser.resolve(path)
        head = node.archive.head(node.entry)
        if not head or node.archive.read(node.entry)[:len(head)] != head:
            return False
    return True


CHECKS = [check_name_hash_matches_table_entry, check_encrypted_member_decrypts,
          check_nested_archive_lists_all_members, check_nested_member_reads_full_size,
          check_variants_strip_device_and_extension, check_encrypted_xml_typed_by_root,
          check_parsed_resource_typed, check_head_matches_full_read]


def main():
    browser = Browser()
    failed = 0
    for check in CHECKS:
        ok = check(browser)
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {check.__name__}")
    print(f'{len(CHECKS) - failed}/{len(CHECKS)} passed')
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
