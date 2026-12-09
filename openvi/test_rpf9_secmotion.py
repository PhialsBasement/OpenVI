"""Checks rpf9_secmotion on one secondary-motion asset of Xbox 1.0.2.1 (needs the game files and keys).

Run: RPF9_CRYPT_CFG=... RPF9_KEYBANK=... python3 test_rpf9_secmotion.py
"""
import sys

import rpf9_anim
import rpf9_secmotion

TABLE, OFFSET = 0xF10FB000, 0x10C945000      # packs: #626a2c1d14b72e00, an ear and cheek rig
SUBTYPE = 3
# Bone names in file order (joaat hashes resolved through data/bone_names.tsv) and the one record.
BONES = ['EarRig_R_Canal', 'EarRig_R_Inner', 'EarJaw_L', 'BM_Head', 'BM_R_Cheek', 'EarRig_R_Top']
RECORDS = [(79, 63, 469, 0, 0, 1764)]


def asset(browser):
    archive = browser.archive('packs')
    entry = next(e for e in archive.table(TABLE) if e.offset == OFFSET)
    return rpf9_secmotion.read_asset(archive.read(entry), entry.system_size)


def check_subtype_and_system(browser):
    subtype, system, _ = asset(browser)
    return subtype == SUBTYPE and system == rpf9_secmotion.DEFAULT_SYSTEM


def check_bones_name_skeleton_bones(browser):
    names = rpf9_anim.load_bone_names()
    _, _, info = asset(browser)
    return [names.get(h) for h in info['bones']] == BONES


def check_records(browser):
    _, _, info = asset(browser)
    return info['records'] == RECORDS


CHECKS = [check_subtype_and_system, check_bones_name_skeleton_bones, check_records]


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
