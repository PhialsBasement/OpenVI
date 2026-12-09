"""Checks psolib's PSO and parsed-resource decoding against facts established by hand (Xbox 1.0.2.1).

Run: RPF9_CRYPT_CFG=... RPF9_KEYBANK=... python3 test_psolib.py
"""
import json
import os
import sys

from rpf9_fs import TOC_DIR, Browser, decode_json

# appdata0.rpf member at 0xf1936656b5736333: the pack mount manifest (PSO).
MANIFEST_PATH = 'appdata0/#f1936656b5736333'
MANIFEST_ROOT = '0xd457ab07'      # struct holding the five hash maps; first schema struct has no block
MOUNT_NODES = '0xb0a4da95'        # map of mount graph nodes
ARCHIVE_MOUNT = '0x80aa47e6'      # node kind: device <- .rpf
MOUNT_DEVICE, MOUNT_SOURCE = '0xdc79ce51', '0x5b183ddc'
ENTITLEMENTS = '0xd05a304d'       # map of store product ids
STORE_ID = '0x9d86e860'
INSTALL_GROUPS = '0xc897af02'     # map of groups listing node keys (arrays)
# The four store ids read from the raw bytes (inline 16-byte strings).
EXPECTED_STORE_IDS = {'9PLVSSH8849X', 'RSGAccount', 'CFQ7TTC0HX8W', '9PN4LLBR8RCH'}

# vehicle_metadata member at 0xa3fe000 (smallest vehicle definition, parsed resource).
VEHICLE_PATH = 'packs/packs/base/data/vehicles/vehicle_metadata/#2595dca04c5f3dca'
VEHICLE_ROOT = '0xd25ffb01'       # the only struct block no data references
VEHICLE_ITEMS = '0xb411fa7e'      # root array of 9 pointers to the vehicle's records
INIT_DATA = '0xe59aa857'          # 161-member record holding the model name
MODEL_NAME_FIELD = '0xb939623'    # T_CSTRING into the char block: "DZY80"
LOD_FIELD = '0xb6f6de8e'          # T_FIXED_ARRAY of 6 floats, raw 000048420000fa43...
EXPECTED_LODS = [50.0, 500.0, 1000.0, 2500.0, 4000.0, 500.0]


def manifest(browser):
    node = browser.resolve(MANIFEST_PATH)
    return decode_json(node.archive.read(node.entry), {})


def vehicle(browser):
    node = browser.resolve(VEHICLE_PATH)
    return decode_json(node.archive.read(node.entry), {})


def check_manifest_root_is_unreferenced_block(browser):
    return manifest(browser)['_type'] == MANIFEST_ROOT


def check_pooled_and_inline_strings(browser):
    nodes = manifest(browser)[MOUNT_NODES].values()
    mounts = {(n[MOUNT_DEVICE], n[MOUNT_SOURCE]) for n in nodes if n['_type'] == ARCHIVE_MOUNT}
    store_ids = {e[STORE_ID] for e in manifest(browser)[ENTITLEMENTS].values()}
    # 'story000_GC:/story000.rpf' is 25 bytes, so it can only come from the string pool.
    return ('story000:/', 'story000_GC:/story000.rpf') in mounts and store_ids == EXPECTED_STORE_IDS


def check_arrays_with_block_offsets_fill(browser):
    # Every install group lists node keys; before the u64 reference fix all decoded empty.
    groups = manifest(browser)[INSTALL_GROUPS].values()
    return all(any(isinstance(v, list) and v for v in g.values()) for g in groups)


def check_parsed_resource_root_and_items(browser):
    root = vehicle(browser)
    items = root[VEHICLE_ITEMS]
    return root['_type'] == VEHICLE_ROOT and len(items) == 9 and items[-1]['_type'] == INIT_DATA


def check_cstring_and_fixed_array(browser):
    init = vehicle(browser)[VEHICLE_ITEMS][-1]
    lods = [round(v, 3) for v in init[LOD_FIELD]]
    return init[MODEL_NAME_FIELD] == 'DZY80' and lods == EXPECTED_LODS


# GTA V-dialect PSO (PSIN/PMAP/PSCH, big-endian): data member 0x1bde3000. Its root struct 0x542aafdf
# holds three arrays; their counts were read by hand and equal block size / element size.
V_PSO = ('data', 0x1BDE3000)
V_ROOT = '0x542aafdf'
V_ARRAY_COUNTS = [95, 23, 23]   # 0x4740/0xc0, 0x228/0x18, 0x2e0/0x20
# levels resource (map tile, pres.v73) whose system part ends in a raw chunk; it used to read short.
SPLIT_RESOURCE = ('levels', 0x6594A0000)
SPLIT_RESOURCE_DECODED = 0x16E70
# data PSO with arrays of counted arrays (capacity 8 floats + u32 count = 36 bytes each).
COUNTED_ARRAYS = ('data', 0x1AB96000)
# data PSO with a 64-bucket hash set holding 32 hashes (type 0x76).
BUCKET_SET = ('data', 0x1C2A2000)
BUCKET_SET_COUNT = 32


def entry_at(browser, archive, offset):
    """The entry at an absolute offset of an archive, from its cached tables."""
    handle = browser.archive(archive)
    folder = os.path.join(TOC_DIR, archive)
    for name in sorted(os.listdir(folder)):
        if not name.endswith('.toc.bin'):
            continue
        for entry in handle.table(int(name.split('.')[0], 16)):
            if entry.offset == offset:
                return handle, entry
    raise LookupError(f'{archive} has no entry at {offset:#x}')


def decoded_at(browser, archive, offset):
    handle, entry = entry_at(browser, archive, offset)
    return decode_json(handle.read(entry), {}, entry.system_size)


def raw_markers(tree):
    return json.dumps(tree).count('"raw"')


def check_v_dialect_root_and_arrays(browser):
    root = decoded_at(browser, *V_PSO)
    counts = [len(v) for v in root.values() if isinstance(v, list)]
    return root['_type'] == V_ROOT and counts == V_ARRAY_COUNTS and raw_markers(root) == 0


def check_split_resource_reads_full_size(browser):
    handle, entry = entry_at(browser, *SPLIT_RESOURCE)
    return len(handle.read(entry)) == SPLIT_RESOURCE_DECODED


def check_arrays_of_counted_arrays_fully_decode(browser):
    tree = decoded_at(browser, *COUNTED_ARRAYS)
    return raw_markers(tree) == 0


def check_bucket_set_has_declared_count(browser):
    sets = []

    def find(node):
        if isinstance(node, dict):
            for value in node.values():
                find(value)
        elif isinstance(node, list):
            if len(node) == BUCKET_SET_COUNT and all(isinstance(v, str) for v in node):
                sets.append(node)
            for value in node:
                find(value)

    tree = decoded_at(browser, *BUCKET_SET)
    find(tree)
    return bool(sets) and raw_markers(tree) == 0 and 'mismatch' not in json.dumps(tree)


# data member 0x99c000: the smallest RBF0 (143 bytes, read by hand): root uiCreditsPageData > Lines >
# Item (attribute type = uiCreditsLineMultiImage) > Image1 with text 'credits_vi_logo'.
RBF_FILE = ('data', 0x99C000)


def check_rbf_tree(browser):
    root = decoded_at(browser, *RBF_FILE)
    item = root['_children'][0]['_children'][0]
    image = item['_children'][0]
    return (root['_name'] == 'uiCreditsPageData' and item['@type'] == 'uiCreditsLineMultiImage'
            and image['_name'] == 'Image1' and image['_data'] == 'credits_vi_logo')


CHECKS = [check_rbf_tree, check_manifest_root_is_unreferenced_block, check_pooled_and_inline_strings,
          check_arrays_with_block_offsets_fill, check_parsed_resource_root_and_items,
          check_cstring_and_fixed_array, check_v_dialect_root_and_arrays,
          check_split_resource_reads_full_size, check_arrays_of_counted_arrays_fully_decode,
          check_bucket_set_has_declared_count]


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
