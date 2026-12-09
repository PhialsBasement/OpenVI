"""Checks rpf9_fragment on a `levels` fragment of Xbox 1.0.2.1.

Run: RPF9_CRYPT_CFG=... RPF9_KEYBANK=... python3 test_rpf9_fragment.py
"""
import os
import sys

import rpf9_fragment
from rpf9_fs import TOC_DIR

FRAGMENT_VERSION = 3
FAN = 'ma_sqr_03_fanunit01'
# Read off the file by hand: one drawable, one 112-byte item, two 80-byte items each with a bound, a damped
# archetype (class 2) named like the fragment, flags 0x40000021.
FAN_COUNTS, FAN_ARCHETYPE_CLASS, FAN_FLAGS = (1, 1, 2), 2, 0x40000021
AMBULANCE = 'ambulance'
# Its +0xF0 block, read by hand: children whose group bones are window_quarter_rr, windscreen, window_lf,
# window_rf, window_lr, window_rr1, window_rr.
AMBULANCE_GLASS_CHILDREN = [0x50, 0x51, 0x57, 0x5A, 0x5B, 0x5F, 0x60]


def member(browser, label):
    archive = browser.archive('levels')
    for table in sorted(os.listdir(os.path.join(TOC_DIR, 'levels'))):
        if not table.endswith('.toc.bin'):
            continue
        for entry in archive.table(int(table.split('.')[0], 16)):
            if entry.resource_version == FRAGMENT_VERSION and browser.names.label(entry) == label:
                return archive.read(entry), entry.system_size
    raise LookupError(label)


def check_fan_fragment(browser):
    fragment = rpf9_fragment.read_fragment(*member(browser, FAN))
    counts = (len(fragment['drawables']), len(fragment['groups']), len(fragment['children']))
    return (counts == FAN_COUNTS and fragment['name'] == FAN and fragment['flags'] == FAN_FLAGS
            and fragment['archetype']['class'] == FAN_ARCHETYPE_CLASS and fragment['archetype']['name'] == FAN
            and all(c['bound'] is not None and c['group'] < counts[1] for c in fragment['children'])
            and len(fragment['groups'][0]['children']) == counts[2])


def check_ambulance_glass_entries_name_its_window_children(browser):
    """The ambulance's glass block lists its seven window children, all valid child indices."""
    fragment = rpf9_fragment.read_fragment(*member(browser, AMBULANCE))
    glass = fragment['glass']
    return ([entry['child'] for entry in glass] == AMBULANCE_GLASS_CHILDREN
            and all(entry['child'] < len(fragment['children']) for entry in glass))


CHECKS = [check_fan_fragment, check_ambulance_glass_entries_name_its_window_children]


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
