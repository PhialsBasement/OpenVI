"""Checks rpf9_computescheme on two compute schemes of Xbox 1.0.2.1 (`packs`) against their graphs.

Run: RPF9_CRYPT_CFG=... RPF9_KEYBANK=... python3 test_rpf9_computescheme.py
"""
import struct
import sys

import rpf9_computescheme
from test_rpf9_computegraph import member

SCHEME_VERSION, GRAPH_VERSION = 99, 95
SECOND_INPUT_BYTES_AT = 0x40     # graph root: bytes of the second fp16 input
FACE = '#823f6f2f8ce14f4f'
# Counted by hand in the first block: 78 controls (74 one-component, 4 two-component) and 77 float properties.
FACE_CONTROLS, FACE_PROPERTIES, FACE_SLOTS = 78, 77, 159
FLOAT_PROPERTY = 5
CAT = 'crm_cat_shorthairamerican_m_00'


def joaat(text):
    h = 0
    for c in text.lower().encode():
        h = (h + c) & 0xFFFFFFFF
        h = (h + (h << 10)) & 0xFFFFFFFF
        h ^= h >> 6
    h = (h + (h << 3)) & 0xFFFFFFFF
    h ^= h >> 11
    return (h + (h << 15)) & 0xFFFFFFFF


def check_face_inputs(browser):
    scheme = rpf9_computescheme.read_scheme(*member(browser, FACE, SCHEME_VERSION))
    first = scheme['blocks'][0]
    slots = rpf9_computescheme.input_slots(first)
    return (len(first['controls']) == FACE_CONTROLS and len(first['properties']) == FACE_PROPERTIES and
            all(p['kind'] == FLOAT_PROPERTY for p in first['properties']) and
            sorted(slots) == list(range(FACE_SLOTS)))


def check_second_block_fills_the_second_input(browser):
    """The cat scheme asks for its graph by joaat(name); its second block fills the graph's second input."""
    scheme = rpf9_computescheme.read_scheme(*member(browser, CAT, SCHEME_VERSION))
    graph_data, _ = member(browser, CAT, GRAPH_VERSION)
    second_input_halves = struct.unpack_from('<I', graph_data, SECOND_INPUT_BYTES_AT)[0] // 2
    second = rpf9_computescheme.input_slots(scheme['blocks'][1])
    return scheme['graph_hash'] == joaat(CAT) and sorted(second) == list(range(second_input_halves))


CHECKS = [check_face_inputs, check_second_block_fills_the_second_input]


def main():
    from rpf9_fs import Browser
    browser = Browser()
    failed = 0
    for check in CHECKS:
        ok = bool(check(browser))
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {check.__name__}")
    print(f'{len(CHECKS) - failed}/{len(CHECKS)} passed')
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
