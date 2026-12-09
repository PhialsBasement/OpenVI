"""Checks rpf9_animdata on the player frame filters (v86), biped joint limits (v77) and a rig program (v109)
of Xbox 1.0.2.1.

Run: RPF9_CRYPT_CFG=... RPF9_KEYBANK=... python3 test_rpf9_animdata.py
"""
import os
import sys

import rpf9_anim
import rpf9_animdata
from rpf9_fs import TOC_DIR

FRAME_FILTERS, JOINT_LIMITS, RIGS, POSE_MATCHERS = 86, 77, 109, 69
PLAYER_FILTERS = 262                              # filters in anim's 'player' frame filter dictionary
SPINE_FILTER, SPINE_FILTER_ITEMS = 'pack:/spineonly_filter.iff', 22
SPINE_FILTER_BONES = ['SKEL_NECK0', 'SKEL_SPINE3']  # items 2 and 3, read by hand
BIPED_LIMIT_SETS = 10                             # joint limit sets in 'ik_biped'
# The clavicle set: (bone, range min, range max, triples), read by hand.
CLAVICLES = [('SKEL_L_CLAVICLE', -0.309, 0.125, 8), ('SKEL_R_CLAVICLE', -0.125, 0.309, 8)]
DECIMALS = 3
# Rig 0xd6d9136a of 'canonical@legacy': counts read off its chunks (program count - 1 - end marker).
RIG_FILE, RIG_HASH = 'canonical@legacy', 0xD6D9136A
RIG_INSTRUCTIONS, RIG_INPUTS, RIG_OUTPUTS = 104, 34, 6
# 'standard_poses@male' (v69): 17 samples over 14 matched bones, read by hand; 28-bone skeleton at +0x50.
POSE_FILE, POSE_SAMPLES, POSE_BONES, POSE_SKELETON_BONES = 'standard_poses@male', 17, 14, 28


def raw_member(browser, version, label):
    archive = browser.archive('anim')
    for table in sorted(os.listdir(os.path.join(TOC_DIR, 'anim'))):
        if not table.endswith('.toc.bin'):
            continue
        for entry in archive.table(int(table.split('.')[0], 16)):
            if entry.resource_version == version and browser.names.label(entry) == label:
                return archive.read(entry), entry.system_size
    raise LookupError(label)


def member(browser, version, label):
    archive = browser.archive('anim')
    for table in sorted(os.listdir(os.path.join(TOC_DIR, 'anim'))):
        if not table.endswith('.toc.bin'):
            continue
        for entry in archive.table(int(table.split('.')[0], 16)):
            if entry.resource_version == version and browser.names.label(entry) == label:
                return rpf9_animdata.read(archive.read(entry), entry.system_size, version)
    raise LookupError(label)


def check_player_frame_filters(browser):
    names = rpf9_anim.load_bone_names()
    filters = member(browser, FRAME_FILTERS, 'player')
    spine = next(f for f in filters if f['name'] == SPINE_FILTER)
    return (len(filters) == PLAYER_FILTERS and len(spine['items']) == SPINE_FILTER_ITEMS
            and [names.get(item['bone']) for item in spine['items'][2:4]] == SPINE_FILTER_BONES)


def check_biped_clavicle_limits(browser):
    names = rpf9_anim.load_bone_names()
    sets = member(browser, JOINT_LIMITS, 'ik_biped')
    clavicles = next(s for s in sets if s['name'] == 'defaultclavicleonly')
    found = [(names.get(i['bone']), round(i['range'][0], DECIMALS), round(i['range'][1], DECIMALS), len(i['triples']))
             for i in clavicles['items']]
    return len(sets) == BIPED_LIMIT_SETS and found == CLAVICLES


def check_rig_program(browser):
    """The rig's expression program decodes with every opcode known and every operand inside its chunk."""
    data, system_size = raw_member(browser, RIGS, RIG_FILE)
    rig = rpf9_animdata.read(data, system_size, RIGS)[RIG_HASH]
    program = rpf9_animdata.Reader(data, system_size).rig_program(rig['chunks'])
    return (len(program['instructions']), len(program['inputs']), len(program['outputs'])) == \
        (RIG_INSTRUCTIONS, RIG_INPUTS, RIG_OUTPUTS)


def check_pose_matcher(browser):
    """Each sample holds two equal slots of the matched bones' positions inside its box, weighted by the
    matcher's bone weights; the embedded skeleton reads as the drawable skeleton."""
    import rpf9_model
    data, system_size = raw_member(browser, POSE_MATCHERS, POSE_FILE)
    matcher = next(iter(rpf9_animdata.read(data, system_size, POSE_MATCHERS).values()))
    res = rpf9_model.Resource(data, system_size)
    skeleton = rpf9_model.skeleton(res, matcher['skeleton_pointer_at'] - rpf9_model.SKELETON_AT)
    weights = [b['weight'] for b in matcher['bones']]
    ok = (len(matcher['samples']), len(weights), len(skeleton)) == (POSE_SAMPLES, POSE_BONES, POSE_SKELETON_BONES)
    for s in matcher['samples']:
        half = s['positions'][:POSE_BONES]
        inside = all(lo - 1e-6 <= v <= hi + 1e-6 for p in half for v, lo, hi in zip(p, *s['box']))
        ok = ok and s['positions'][POSE_BONES:] == half and s['weights'] == weights * 2 and inside
    return ok


CHECKS = [check_player_frame_filters, check_biped_clavicle_limits, check_rig_program, check_pose_matcher]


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
