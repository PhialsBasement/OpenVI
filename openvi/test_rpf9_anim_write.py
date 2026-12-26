"""Checks rpf9_anim_write.py: writes clips, reads them back with rpf9_anim.py, and holds the file's structure against stock files.

Run: python3 test_rpf9_anim_write.py [STOCK_FILE.zcd ...]      (stock files from `vicerpf cat`; without them those checks are skipped)
"""
import math
import struct
import sys

import numpy as np

import rpf9_anim
from rpf9_anim_write import (ACTOR_KIND, BONE_ROTATION, CAMERA_FIELD_OF_VIEW, CAMERA_POSITION, CAMERA_ROTATION, CHUNK, MOVER_POSITION, MOVER_ROTATION,
                             VIRTUAL_BASE, actor_clip, block_hash, camera_clip, clip_dictionary)
from rpf9_model import Resource
from rpf9_rename import joaat

FRAME_RATE = 30                     # frames a second, as GTA IV's scenes
LONG_FRAMES = 2593                  # 86.4 s, the length of GTA IV's law_1a
SHORT_FRAMES = 31                   # 1 s
MOST_ANGLE = 0.02                   # degrees a rotation may be off
MOST_DISTANCE = 0.0002              # metres a place may be off
MOST_FIELD_OF_VIEW = 0.0005         # degrees
BONES = ['SKEL_%s' % n for n in ('ROOT', 'Pelvis', 'Spine0', 'Spine1', 'Spine2', 'Spine3', 'Neck0', 'Head', 'L_Clavicle', 'L_UpperArm', 'L_Forearm',
                                 'L_Hand', 'R_Clavicle', 'R_UpperArm', 'R_Forearm', 'R_Hand', 'L_Thigh', 'L_Calf', 'L_Foot', 'R_Thigh', 'R_Calf', 'R_Foot')]
CLIP_TYPE_AT, CLIP_PARENT_AT, CLIP_KEY_AT = 0x20, 0x18, 0x58
INTERVALS_AT, TAGS_AT, SET_CLIP_AT, SET_BYTES = 0x40, 0x48, 0x10, 0x28


def turning(frames, seed, turns):
    """Rotations about a wandering axis that go round `turns` times, so that every component passes through 0"""
    random = np.random.default_rng(seed)
    angles = np.linspace(0, 2 * math.pi * turns, frames)
    axes = random.normal(size=3) + np.sin(np.linspace(0, 5, frames))[:, None] * random.normal(size=3)
    axes /= np.linalg.norm(axes, axis=1, keepdims=True)
    return np.concatenate([axes * np.sin(angles / 2)[:, None], np.cos(angles / 2)[:, None]], axis=1)


def walk(frames):
    seconds = np.arange(frames) / FRAME_RATE
    return np.stack([1.4 * seconds, 3 * np.sin(seconds), 1 + 0.02 * np.cos(9 * seconds)], axis=1)


def scene(frames):
    """(what is written, the clips)"""
    source = {'camera places': walk(frames) + [2, -3, 1.6], 'camera rotations': turning(frames, 1, 0.2), 'fields of view': np.linspace(45, 20, frames),
              'way': walk(frames), 'headings': turning(frames, 2, 0.5), 'bones': {b: turning(frames, 10 + i, 0.1 + i / 4) for i, b in enumerate(BONES)}}
    source['bones']['SKEL_L_Hand'] = np.tile([0, 0, math.sin(0.3), math.cos(0.3)], (frames, 1))      # one that does not move
    clips = [camera_clip('camera', source['camera places'], source['camera rotations'], source['fields of view'], FRAME_RATE),
             actor_clip('tommy', source['bones'], {}, source['way'], source['headings'], FRAME_RATE)]
    return source, clips


def read(data):
    resource = Resource(data, len(data))
    return resource, {a.name: a for a in rpf9_anim.animations(resource)}


def track_values(animation, kind, bone=0):
    number = next(i for i, t in enumerate(animation.tracks) if (t.kind, t.bone) == (kind, bone))
    return animation.evaluate()[number]


def angle_off(read_back, wanted):
    """Degrees between rotations; q and -q are the same"""
    wanted = wanted / np.linalg.norm(wanted, axis=1, keepdims=True)
    apart = np.minimum(np.linalg.norm(read_back - wanted, axis=1), np.linalg.norm(read_back + wanted, axis=1))
    return math.degrees(4 * math.asin(min(1, apart.max() / 2)))


def check_a_scene_reads_back_close(frames=LONG_FRAMES):
    source, clips = scene(frames)
    _, animations = read(clip_dictionary('test@scene', clips))
    camera, actor = animations['pack:/camera.anim'], animations['pack:/tommy.anim']
    bones = max(angle_off(track_values(actor, BONE_ROTATION, joaat(b.lower())), v) for b, v in source['bones'].items())
    turns = max(bones, angle_off(track_values(actor, MOVER_ROTATION), source['headings']), angle_off(track_values(camera, CAMERA_ROTATION), source['camera rotations']))
    ways = max(np.abs(track_values(actor, MOVER_POSITION)[:, :3] - source['way']).max(), np.abs(track_values(camera, CAMERA_POSITION)[:, :3] - source['camera places']).max())
    view = np.abs(track_values(camera, CAMERA_FIELD_OF_VIEW)[:, 0] - source['fields of view']).max()
    print('      %d frames: rotations within %.4f degrees, places within %.6f m, field of view within %.5f degrees' % (frames, turns, ways, view))
    return turns < MOST_ANGLE and ways < MOST_DISTANCE and view < MOST_FIELD_OF_VIEW and abs(camera.duration - (frames - 1) / FRAME_RATE) < 1e-4


def check_a_short_scene_reads_back_close():
    return check_a_scene_reads_back_close(SHORT_FRAMES)


def check_the_mover_can_be_read_alone():
    """Every block says where the channels of the actor's way and heading are"""
    _, animations = read(clip_dictionary('test@scene', scene(LONG_FRAMES)[1]))
    actor = animations['pack:/tommy.anim']
    kinds = [[{actor.tracks[c.track].kind for c in group} for group in block.root_channels()] for block in actor.blocks]
    return all(k == [{MOVER_POSITION}, {MOVER_ROTATION}] for k in kinds)


def block_places(resource, dictionary):
    for entry in resource.array(dictionary + rpf9_anim.DICTIONARY_BUCKETS_AT):
        while entry is not None:
            yield from resource.array(resource.deref(entry + rpf9_anim.ENTRY_VALUE_AT) + 0x50)
            entry = resource.deref(entry + rpf9_anim.ENTRY_NEXT_AT)


def own_dictionaries(resource):
    table = resource.deref(rpf9_anim.DICTIONARIES_AT)
    return [d for d in (resource.deref(table + 16 * i) for i in range(resource.u16(rpf9_anim.DICTIONARIES_AT + 8))) if d is not None]


def blocks_are_whole(data):
    """Checksums right, and no block across the file's last multiple of 64 KiB"""
    resource, border = Resource(data, len(data)), len(data) // CHUNK * CHUNK
    for dictionary in own_dictionaries(resource):
        for at in block_places(resource, dictionary):
            length = resource.u32(at + 4)
            if resource.u32(at) != block_hash(data[at + 0x20:at + 0x20 + length]) or at < border < at + 0x20 + length:
                return False
    return True


def check_written_blocks_are_whole():
    return all(blocks_are_whole(clip_dictionary('test@scene', scene(frames)[1])) for frames in (2, 47, SHORT_FRAMES, 400, LONG_FRAMES))


def structure(data):
    """What every clip dictionary must have, as {rule: whether this file keeps it}"""
    r = Resource(data, len(data))

    def text(at):
        start = r.deref(at)
        end = data.index(b'\0', start)
        return data[start:end].decode(), r.u16(at + 8) == end - start and r.u16(at + 10) == end - start + 1 and r.u32(at + 12) == 1

    def entries(at, next_at, key_of):
        table, count = r.deref(at), r.u32(at + 8)
        for bucket in range(count):
            entry = r.deref(table + 8 * bucket)
            while entry is not None:
                yield bucket == key_of(entry) % count, entry
                entry = r.deref(entry + next_at)
    name, name_is_right = text(0x38)
    clips = list(entries(0x48, 0x10, lambda entry: r.u32(entry + 4) << 32 | r.u32(entry)))      # dictionary hash and clip hash
    keys = list(entries(0x80, 8, r.u32))                                                        # animation hash
    pieces = (len(data) >= CHUNK) + (len(data) % CHUNK != 0)
    kept = {'the name is a text with its length': name_is_right, 'the name hash is joaat of the name': r.u32(0x68) == joaat(name.lower()),
            'word +0x6C is 2': r.u32(0x6C) == 2, 'the page map counts the pieces': r.u32(r.deref(8) + 8) == pieces,
            'clips are in the bucket of their hash': all(ok for ok, _ in clips) and len(clips) == r.u32(0x58),
            'animation names are in the bucket of their hash': all(ok for ok, _ in keys) and len(keys) == r.u32(0x90),
            'an animation name says which dictionary of the list has it': all(r.u32(entry + 4) < r.u16(0x78) for _, entry in keys),
            'words +0x5C and +0x94 are 0x01000000': r.u32(0x5C) == r.u32(0x94) == 0x01000000,
            'pointer +0xA0 is where the tags are': r.ptr(0xA0) >= VIRTUAL_BASE and r.deref(0xA0) + r.u32(0xA8) <= len(data)}
    clip_rules = {'a clip has type 1 and 2': [], 'a clip points to its file': [], 'a clip has its name hash twice': [], 'a clip has tags that point back': []}
    for _, entry in clips:
        clip = r.deref(entry + 8)
        clip_name, _ = text(clip + 0x28)
        tags = r.deref(clip + 0x48)
        count, first = r.u32(tags + 0x1C), tags + 0x20 + struct.unpack_from('<q', data, tags + 0x20)[0]
        clip_rules['a clip has type 1 and 2'].append((r.u32(clip + 0x10), r.u32(clip + CLIP_TYPE_AT)) == (1, 2))
        clip_rules['a clip points to its file'].append(r.ptr(clip + CLIP_PARENT_AT) == VIRTUAL_BASE)
        clip_rules['a clip has its name hash twice'].append(joaat(clip_name[len('pack:/'):-len('.clip')].lower()) == r.u32(entry) == r.u32(clip + CLIP_KEY_AT))
        clip_rules['a clip has tags that point back'].append(r.deref(tags + 0x10) == clip and all(r.deref(first + 72 * i + 0x30) == tags for i in range(count)))
    kept.update({rule: all(results) for rule, results in clip_rules.items()})
    animations = [a for d in own_dictionaries(r) for a in rpf9_anim.dictionary_animations(r, d)]
    kept['tracks are in the order of kind, then bone'] = all([(t.kind, t.bone) for t in a.tracks] == sorted((t.kind, t.bone) for t in a.tracks) for a in animations)
    return kept


def check_written_files_keep_every_rule():
    broken = [rule for rule, ok in structure(clip_dictionary('test@scene', scene(400)[1])).items() if not ok]
    print('      broken:', broken or 'none')
    return not broken


def check_stock_files_keep_the_same_rules():
    paths, broken = sys.argv[1:], {}
    for path in paths:
        with open(path, 'rb') as f:
            data = f.read()
        rules = dict(structure(data), **{'blocks are whole': blocks_are_whole(data)})
        for rule in (rule for rule, ok in rules.items() if not ok):
            broken[rule] = broken.get(rule, 0) + 1
    print('      %d stock files; broken: %s' % (len(paths), broken or 'none'))
    return not broken


def clip_places(resource):
    for at in resource.array(rpf9_anim.DICTIONARY_BUCKETS_AT):
        while at is not None:
            yield resource.deref(at + rpf9_anim.ENTRY_VALUE_AT)
            at = resource.deref(at + rpf9_anim.ENTRY_NEXT_AT)


def lists_are_whole(data):
    """Each clip has its tags and its intervals, though they may be none, with their heads side by side: the game reads them unasked"""
    resource = Resource(data, len(data))
    for clip in clip_places(resource):
        tags, intervals = resource.deref(clip + TAGS_AT), resource.deref(clip + INTERVALS_AT)
        if tags is None or intervals != tags + SET_BYTES or resource.deref(tags + SET_CLIP_AT) != clip or resource.deref(intervals + SET_CLIP_AT) != clip:
            return False
    return True


def check_every_clip_has_both_lists():
    ours = [clip_dictionary('test@lists', scene(SHORT_FRAMES)[1])]
    stock = [open(path, 'rb').read() for path in sys.argv[1:]]
    print('      %d stock files' % len(stock))
    return all(map(lists_are_whole, ours + stock))


def check_bad_input_is_refused():
    good = [0, 0, 0, 1]
    bad = [lambda: camera_clip('c', [[0, 0, float('nan')]] * 5, good, 40, FRAME_RATE), lambda: camera_clip('c', [[0, 0, 0]] * 5, [good] * 4, 40, FRAME_RATE),
           lambda: actor_clip('a', {'SKEL_Head': [0, 0, 0, 0]}, {}, [[0, 0, 0]] * 5, good, FRAME_RATE), lambda: clip_dictionary('empty', [])]
    refused = 0
    for make in bad:
        try:
            make()
        except ValueError:
            refused += 1
    return refused == len(bad) and ACTOR_KIND != 0


CHECKS = [check_a_scene_reads_back_close, check_a_short_scene_reads_back_close, check_the_mover_can_be_read_alone, check_written_blocks_are_whole,
          check_written_files_keep_every_rule, check_stock_files_keep_the_same_rules, check_every_clip_has_both_lists, check_bad_input_is_refused]

if __name__ == '__main__':
    results = [(check.__name__, bool(check())) for check in CHECKS]
    for check_name, passed in results:
        print('PASS' if passed else 'FAIL', check_name)
    sys.exit(not all(passed for _, passed in results))
