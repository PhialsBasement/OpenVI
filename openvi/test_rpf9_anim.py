"""Checks rpf9_anim on two ambient reaction clip dictionaries in Xbox 1.0.2.1 (needs the game files and keys).

Run: RPF9_CRYPT_CFG=... RPF9_KEYBANK=... python3 test_rpf9_anim.py
"""
import sys

import numpy as np

import rpf9_anim
from rpf9_model import Resource

BREAKOUTS = 'anim/anim/ingame/ambient/ai_react/clip_breakouts/ambient@ai_react@breakouts@'
LOOK_PATH = BREAKOUTS + 'active_look@gen_female@armchair@feettogether@generic@quick'
MAGAZINE_PATH = BREAKOUTS + 'active_look@gen_male@stand@feettogether@withmagazinerhand@keep@quick'
# Name: frames, track count, frames per second, all read from the animation objects by hand.
LOOK_ANIMATIONS = {'pack:/biped_q5@female@0@30_0.anim': (385, 116, 30),
                   'pack:/biped_q5@female@0@30_1.anim': (197, 6, 15),
                   'pack:/biped_q5@female@0@30_2.anim': (133, 38, 10)}
MAGAZINE_TWO_BLOCKS = 'pack:/prop_q5@ib_magazine_closed@0@30_0.anim'   # 321 frames in blocks of 176 and 146
QUATERNION_FORMAT = 0
# A cutscene animation dictionary (v78) in story000: two 60 fps facial animations, read by hand.
CUTSCENE_TABLE, CUTSCENE_OFFSET = 0x17114000, 0x19967000
CUTSCENE_ANIMATIONS = {'pack:/face_q8@biped@0@60_4.anim': (102, 95, 60), 'pack:/face_q8@biped@0@60_1.anim': (51, 95, 60)}
# Track kinds the block's root-motion references point at (the mover), read from all 126 sample animations.
MOVER_TRANSLATION_KIND, MOVER_ROTATION_KIND = 0x7e58c0a0, 0x103ca38a
UNIT_TOLERANCE = 1e-6
SEAM_TOLERANCE = 0.05   # the shared frame is quantized separately in each block


def load(browser, path):
    node = browser.resolve(path)
    return rpf9_anim.animations(Resource(node.archive.read(node.entry), node.entry.system_size))


def check_names_frames_tracks_and_rate(browser):
    found = {a.name: (a.frames, len(a.tracks), round((a.frames - 1) / a.duration)) for a in load(browser, LOOK_PATH)}
    return found == LOOK_ANIMATIONS


def check_every_track_component_has_a_value_every_frame(browser):
    for animation in load(browser, LOOK_PATH):
        values = animation.evaluate()
        for t, track in enumerate(animation.tracks):
            if np.isnan(values[t, :, :rpf9_anim.FORMAT_COMPONENTS[track.value_format]]).any():
                return False
    return True


def check_quaternions_are_unit_length(browser):
    for animation in load(browser, LOOK_PATH):
        values = animation.evaluate()
        for t, track in enumerate(animation.tracks):
            if track.value_format == QUATERNION_FORMAT and \
                    np.abs(np.linalg.norm(values[t], axis=-1) - 1).max() > UNIT_TOLERANCE:
                return False
    return True


def check_blocks_agree_on_their_shared_frame(browser):
    animation = next(a for a in load(browser, MAGAZINE_PATH) if a.name == MAGAZINE_TWO_BLOCKS)
    first, second = (block.evaluate(len(animation.tracks)) for block in animation.blocks)
    for t, track in enumerate(animation.tracks):
        end, start = first[t, -1], second[t, 0]
        difference = np.abs(end - start)[~np.isnan(end)].max()
        if track.value_format == QUATERNION_FORMAT:
            difference = min(difference, np.abs(end + start).max())   # q and -q are the same rotation
        if difference > SEAM_TOLERANCE:
            return False
    return len(animation.blocks) == 2


def check_root_motion_references_name_the_mover_tracks(browser):
    seen = 0
    for animation in load(browser, LOOK_PATH):
        for block in animation.blocks:
            translation, rotation = block.root_channels()
            kinds = {animation.tracks[c.track].kind for c in translation}, {animation.tracks[c.track].kind for c in rotation}
            if not kinds[0] <= {MOVER_TRANSLATION_KIND} or not kinds[1] <= {MOVER_ROTATION_KIND}:
                return False
            seen += len(translation) + len(rotation)
    return seen > 0


def check_cutscene_dictionary_reads_and_fills_each_track_format(browser):
    archive = browser.archive('story000')
    entry = next(e for e in archive.table(CUTSCENE_TABLE) if e.offset == CUTSCENE_OFFSET)
    found = rpf9_anim.animations(Resource(archive.read(entry), entry.system_size), entry.resource_version)
    if {a.name: (a.frames, len(a.tracks), round((a.frames - 1) / a.duration)) for a in found} != CUTSCENE_ANIMATIONS:
        return False
    for animation in found:
        values = animation.evaluate()
        for t, track in enumerate(animation.tracks):
            used = rpf9_anim.FORMAT_COMPONENTS[track.value_format]
            if np.isnan(values[t, :, :used]).any() or not np.isnan(values[t, :, used:]).all():
                return False
    return True


# Bones of the 6-track look animation, from data/bone_names.tsv (joaat of the lower-case skeleton bone name).
LOOK_NECK_ANIMATION = 'pack:/biped_q5@female@0@30_1.anim'
LOOK_NECK_BONES = {'skel_neck0', 'skel_neck1', 'skel_neck2', 'skel_head', 'skel_l_toe0', 'skel_r_toe0'}


def check_track_bone_ids_name_skeleton_bones(browser):
    names = rpf9_anim.load_bone_names()
    animation = next(a for a in load(browser, LOOK_PATH) if a.name == LOOK_NECK_ANIMATION)
    return {names.get(track.bone, '').lower() for track in animation.tracks} == LOOK_NECK_BONES


CHECKS = [check_names_frames_tracks_and_rate, check_every_track_component_has_a_value_every_frame,
          check_quaternions_are_unit_length, check_blocks_agree_on_their_shared_frame,
          check_root_motion_references_name_the_mover_tracks, check_cutscene_dictionary_reads_and_fills_each_track_format,
          check_track_bone_ids_name_skeleton_bones]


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
