"""Writes clip dictionaries (.zcd, resource version 67) with their animations inside; rpf9_anim.py reads them.

    camera = camera_clip('camera', places, rotations, fields_of_view, frame_rate=30)
    actor = actor_clip('tommy', skeleton, bone_rotations, bone_positions, places, rotations, frame_rate=30)
    data = clip_dictionary('vicecity@law_1a', [camera, actor])

Places are metres and rotations are quaternions x, y, z, w, both from the scene's origin. A scene finds the file by
joaat(its name) and a clip by joaat(the clip's name). Layouts: the placement code sub_14023C460 (dictionary),
sub_1400C0DC0 (clip), sub_144DB8180 and sub_140008D70 (animations); values that no code explains are listed under UNEXPLAINED.
"""
import hashlib
import math
import struct
from dataclasses import dataclass

import numpy as np

from rpf9_anim import (CACHED_QUAT, FORMAT_COMPONENTS, HEADER, HEADER_SIZE, NORMALIZE_QUAT, QUANT_FLOAT, ROOT_REF, STATIC_FLOAT,
                       STATIC_QUAT, STATIC_VEC3, TRACK)
from rpf9_rename import joaat

QUATERNION, VECTOR, FLOAT = 0, 2, 4              # value formats of a track

# Track kinds (hashes in the files). Checked against stock scenes: what a scene stores for its entities equals these values.
BONE_ROTATION, BONE_POSITION = 0x98E1750C, 0xF791A95F
MOVER_POSITION, MOVER_ROTATION = 0x7E58C0A0, 0x103CA38A
CAMERA_POSITION, CAMERA_ROTATION, CAMERA_FIELD_OF_VIEW = 0x6DDEF121, 0xD9AD1A74, 0x4A5A04F4      # degrees
# The other tracks of every stock camera, with the values of a plain one: (bone, kind, format, value)
CAMERA_CONSTANTS = ((0x0BCC43F4, 0x2DEEFADD, FLOAT, 0.0), (0x37FA9CFD, 0x2DEEFADD, FLOAT, 1.0), (0xFA019324, 0x2DEEFADD, FLOAT, 1.0),
                    (0, 0x3B231411, FLOAT, 12.0), (0, 0x40243FDF, FLOAT, 6000.0), (0, 0x60D0644C, FLOAT, 0.0),
                    (0, BONE_ROTATION, QUATERNION, (0.0, 0.0, 0.0, 1.0)), (0xAF3A3CC4, 0xF5C3A5B6, VECTOR, (0.0, 0.0, 0.0)),
                    (0, BONE_POSITION, VECTOR, (0.0, 0.0, 0.0)))

ROTATION_STEP, POSITION_STEP, FLOAT_STEP = 1 / 32768, 1 / 8192, 1 / 4096      # largest quantum: unitless, metres, the track's own unit
LEAST_REBUILT = 0.25                             # a smaller component would be rebuilt too roughly: all four are stored then
MOST_BITS = 23                                   # widest quantized channel in the 862 stock blocks looked at
STEADY = 1e-6                                    # a component that varies less is stored once

CHUNK = 0x10000                                  # the game loads the whole multiples of this as one piece and the rest as another
MOST_BLOCK = 0xC000                              # bytes: leaves room to keep a block on one side of that border
FRAMES_STEP = 16                                 # frames per block are a multiple of this
VIRTUAL_BASE = 0x50000000
TYPE_COUNT, BLOCK_FLAGS = 11, 2                  # flags: every stock block without linear channels has 2
BUCKET_COUNTS = (11, 29, 59, 107, 191, 331)      # primes; stock files have 11 for up to 10 entries, 29 for up to 28

DICTIONARY_BYTES, ROOT_BYTES, CLIP_BYTES, ANIMATION_BYTES, ENTRY_BYTES = 0x70, 0xB0, 0x90, 0x70, 0x20
CLIP_TYPE_LIST = 2                               # a clip made of animations, one after another: sub_1400C0DC0
ANIMATION_TYPE, ANIMATION_FLAGS = 2, 0x140       # as in stock dictionaries that hold their own animations
SET_BYTES, HEADS_BYTES, TAG_BYTES, INTERVAL_BYTES = 0x28, 0x58, 72, 80
TAG_ITEM, INTERVAL_ITEM = 0xFFFF0001, 2          # word +0x38 of an item; an interval's number is above it
NO_ARRAY = 1                                     # a self-relative offset that means "none"
GUID_TYPE, INTEGER_TYPE, HASH_TYPE, BOOL_TYPE = 14, 2, 12, 3
SMALL_FORMATS = {INTEGER_TYPE: '<i', HASH_TYPE: '<I', BOOL_TYPE: '<I'}
GUID, FRAME_RATE, CLIP_KIND = 0x9A7B6E6D, 0x10BF2F94, 0x69497CB4
CAMERA_KIND, ACTOR_KIND = 0x8B356001, 0x5C2B206E
# UNEXPLAINED, written as in stock camera clips: a tag 0xBE7BEB6D that looks like a time of export (seconds
# since 1970), a tag 0x6D7255E7 of 0, a tag 0x7B6A09AD of two zeros, an interval 0xB43C36E5.
CAMERA_TAGS = ((0x6D7255E7, ((0x6D7255E7, BOOL_TYPE, 0),)),)
COMMON_TAGS = ((0xBE7BEB6D, ((0xBE7BEB6D, INTEGER_TYPE, 1776887487),)), (0x7B6A09AD, ((0x606068C4, INTEGER_TYPE, 0), (0xFE30E6F3, INTEGER_TYPE, 0))),)
CAMERA_INTERVALS = ((0xB43C36E5, ((0xB43C36E5, INTEGER_TYPE, 0),)),)


@dataclass
class TrackData:
    bone: int                   # joaat of the lower-case bone name, 0 for none
    kind: int
    value_format: int
    values: np.ndarray          # (frames, components)


@dataclass
class Clip:
    name: str
    frame_rate: float
    tracks: list
    kind: int
    tags: tuple = ()
    intervals: tuple = ()

    @property
    def frames(self):
        return len(self.tracks[0].values)

    @property
    def duration(self):
        return (self.frames - 1) / self.frame_rate


# --- what a clip is made of ----------------------------------------------------------------------------------------
def values_of(source, frames, value_format, what):
    """source: one value for all frames, or one for each"""
    size = FORMAT_COMPONENTS[value_format]
    values = np.asarray(source, dtype=np.float64)
    if values.size == size:
        values = np.tile(values.reshape(1, size), (frames, 1))
    values = values.reshape(-1, size)
    if len(values) != frames:
        raise ValueError('%s has %d frames, not %d' % (what, len(values), frames))
    if not np.isfinite(values).all():
        raise ValueError('%s has a value that is no number' % what)
    if value_format == QUATERNION:
        lengths = np.linalg.norm(values, axis=1, keepdims=True)
        if lengths.min() < 1e-3:
            raise ValueError('%s has a rotation of length 0' % what)
        values = values / lengths
    return values


def in_file_order(tracks):
    """The game looks tracks up by kind, then bone"""
    keys = [(t.kind, t.bone) for t in tracks]
    if len(set(keys)) != len(keys):
        raise ValueError('two tracks have the same kind and bone')
    return sorted(tracks, key=lambda t: (t.kind, t.bone))


def camera_clip(name, places, rotations, fields_of_view, frame_rate):
    """The camera looks along its +y with +z up; fields_of_view in degrees"""
    frames = len(places)
    tracks = [TrackData(0, CAMERA_POSITION, VECTOR, values_of(places, frames, VECTOR, 'the camera place')),
              TrackData(0, CAMERA_ROTATION, QUATERNION, values_of(rotations, frames, QUATERNION, 'the camera rotation')),
              TrackData(0, CAMERA_FIELD_OF_VIEW, FLOAT, values_of(fields_of_view, frames, FLOAT, 'the field of view'))]
    tracks += [TrackData(bone, kind, form, values_of(value, frames, form, 'a constant')) for bone, kind, form, value in CAMERA_CONSTANTS]
    return Clip(name, frame_rate, in_file_order(tracks), CAMERA_KIND, CAMERA_TAGS + COMMON_TAGS, CAMERA_INTERVALS)


def actor_clip(name, bone_rotations, bone_positions, places, rotations, frame_rate, bone_ids=None):
    """bone_rotations, bone_positions: {bone name: values}, from the parent bone, for the bones that are to move.
    places, rotations: the way of the actor's own origin, about 1 m above the ground for a standing person.
    No tag 0x9EB5EC63 is written: with it the game multiplies the places (sub_140C35620), without it they are metres."""
    frames, bone_ids = len(places), bone_ids or {}

    def bone_id(bone):
        return bone_ids.get(bone, joaat(bone.lower()))
    tracks = [TrackData(0, MOVER_POSITION, VECTOR, values_of(places, frames, VECTOR, 'the way of ' + name)),
              TrackData(0, MOVER_ROTATION, QUATERNION, values_of(rotations, frames, QUATERNION, 'the heading of ' + name))]
    tracks += [TrackData(bone_id(b), BONE_ROTATION, QUATERNION, values_of(v, frames, QUATERNION, b)) for b, v in bone_rotations.items()]
    tracks += [TrackData(bone_id(b), BONE_POSITION, VECTOR, values_of(v, frames, VECTOR, b)) for b, v in bone_positions.items()]
    return Clip(name, frame_rate, in_file_order(tracks), ACTOR_KIND, COMMON_TAGS)


# --- one block of frames -------------------------------------------------------------------------------------------
def block_hash(data):
    """Of a block's data without its header (all 862 stock blocks looked at agree)"""
    h = 0
    for byte in data:
        h = (h + byte - (byte > 127) * 256) * 1025 & 0xFFFFFFFF
        h ^= h >> 6
    h = 9 * h & 0xFFFFFFFF
    h ^= h >> 11
    return 32769 * h & 0xFFFFFFFF


def one_way_round(rotations):
    """The same rotations, each on the side of the one before: q and -q are the same, but not halfway between two frames"""
    turns = np.sign((rotations[1:] * rotations[:-1]).sum(axis=1))
    turns[turns == 0] = 1
    return rotations * np.concatenate([[1.0], np.cumprod(turns)])[:, None]


class BlockWriter:
    """Constant values go to the static stream, moving ones to bits in a row for each frame."""

    def __init__(self, tracks):
        self.frames = len(tracks[0].values)
        self.channels = {kind: [] for kind in range(TYPE_COUNT)}       # type: [(id, record, values as numbers of the record's steps)]
        for number, track in enumerate(tracks):
            {QUATERNION: self.rotation, VECTOR: self.vector, FLOAT: self.number}[track.value_format](number, track)
        self.mover = {kind: number for number, t in enumerate(tracks) if t.bone == 0
                      for kind in (MOVER_POSITION, MOVER_ROTATION) if t.kind == kind}

    def number(self, number, track):
        self.component(number, 0, track.values[:, 0], FLOAT_STEP)

    def vector(self, number, track):
        if np.ptp(track.values, axis=0).max() < STEADY:
            self.channels[STATIC_VEC3].append((number << 2, struct.pack('<3f', *track.values[0]), None))
            return
        for axis in range(3):
            self.component(number, axis, track.values[:, axis], POSITION_STEP)

    def rotation(self, number, track):
        values = one_way_round(track.values)
        if np.ptp(values, axis=0).max() < STEADY:
            x, y, z, w = values[0] if values[0][3] >= 0 else -values[0]
            self.channels[STATIC_QUAT].append((number << 2, struct.pack('<3f', x, y, z), None))
            return
        smallest = np.abs(values).min(axis=0) * (np.sign(values).min(axis=0) == np.sign(values).max(axis=0))
        rebuilt = int(smallest.argmax())
        if smallest[rebuilt] < LEAST_REBUILT:
            for axis in range(4):
                self.component(number, axis, values[:, axis], ROTATION_STEP)
            self.channels[NORMALIZE_QUAT].append((number << 2, b'', None))
            return
        if values[0, rebuilt] < 0:
            values = -values
        for slot, axis in enumerate(a for a in range(4) if a != rebuilt):
            self.component(number, slot, values[:, axis], ROTATION_STEP)
        self.channels[CACHED_QUAT].append((number << 2 | rebuilt, b'', None))

    def component(self, number, slot, values, step):
        low, spread = float(values.min()), float(np.ptp(values))
        if spread < STEADY:
            self.channels[STATIC_FLOAT].append((number << 2 | slot, struct.pack('<f', values[0]), None))
            return
        bits = min(MOST_BITS, max(1, math.ceil(math.log2(spread / step + 1))))
        quantum = spread / ((1 << bits) - 1)
        steps = np.rint((values - low) / quantum).astype(np.int64).clip(0, (1 << bits) - 1)
        self.channels[QUANT_FLOAT].append((number << 2 | slot, struct.pack('<Iff', bits, quantum, low), steps))

    def data(self):
        """(the block's bytes without checksum, its root references)"""
        stream, places, bit = bytearray(), {}, 0
        for kind in (STATIC_QUAT, STATIC_VEC3, STATIC_FLOAT, QUANT_FLOAT):
            for ident, record, steps in self.channels[kind]:
                places[kind, ident] = len(stream) // 4, bit if steps is not None else 0
                stream += record
                if steps is not None:
                    bit += struct.unpack_from('<I', record)[0]
        row_bytes = (bit + 31) // 32 * 4
        rows = self.rows(row_bytes)
        lists = struct.pack('<%dH' % TYPE_COUNT, *(len(self.channels[kind]) for kind in range(TYPE_COUNT)))
        for kind in range(TYPE_COUNT):
            idents = [ident for ident, _, _ in self.channels[kind]]
            idents += [0] * (-len(idents) % 4)
            lists += struct.pack('<%dH' % len(idents), *idents)
        end = len(stream) // 4, bit                                    # where the types without data of their own point to
        position, heading = (self.references(kind, places, end) for kind in (MOVER_POSITION, MOVER_ROTATION))
        roots = b''.join(ROOT_REF.pack(*r) for r in position + heading)
        root_at = len(stream) + len(rows) + len(lists)
        body = bytes(stream) + rows + lists + roots
        head = HEADER.pack(block_hash(body), len(body), 0, len(stream), root_at + HEADER_SIZE, BLOCK_FLAGS, self.frames, row_bytes, 0, bit,
                           TYPE_COUNT, len(position) << 4 | len(heading))
        return head.ljust(HEADER_SIZE, b'\0') + body

    def rows(self, row_bytes):
        totals, bit = [0] * self.frames, 0
        for _, record, steps in self.channels[QUANT_FLOAT]:
            for frame, value in enumerate(steps.tolist()):
                totals[frame] |= value << bit
            bit += struct.unpack_from('<I', record)[0]
        return b''.join(total.to_bytes(row_bytes, 'little') for total in totals)

    def references(self, track_kind, places, end):
        """Where the channels of the mover are, for the game to read it alone"""
        if track_kind not in self.mover:
            return []
        track = self.mover[track_kind]
        return [(kind, ident & 3) + places.get((kind, ident), end) for kind in range(TYPE_COUNT)
                for ident, _, _ in self.channels[kind] if ident >> 2 == track]


def blocks_of(tracks):
    """(frames in a block less one, [bytes]): as many frames in a block as fit; a block's last frame is the next one's first"""
    frames = len(tracks[0].values)
    step = (frames - 1 + FRAMES_STEP) // FRAMES_STEP * FRAMES_STEP
    while True:
        limit = step - 1
        starts = range(0, max(frames - 1, 1), limit)
        blocks = [BlockWriter([TrackData(t.bone, t.kind, t.value_format, t.values[s:s + limit + 1]) for t in tracks]).data() for s in starts]
        if max(map(len, blocks)) <= MOST_BLOCK:
            return limit, blocks
        if step == FRAMES_STEP:
            raise ValueError('a block of %d frames is larger than %d bytes' % (step, MOST_BLOCK))
        step = max(FRAMES_STEP, step // 2 // FRAMES_STEP * FRAMES_STEP)


# --- the file ------------------------------------------------------------------------------------------------------
class Image:
    """Parts of a resource and the pointers between them. No part may lie across the file's last multiple of CHUNK."""

    def __init__(self):
        self.parts, self.pointers = [], []       # [bytearray, alignment]; (part, offset in it, part it points to, offset there)

    def add(self, content, alignment=16):
        self.parts.append([bytearray(content), alignment])
        return len(self.parts) - 1

    def point(self, part, offset, target, target_offset=0):
        self.pointers.append((part, offset, target, target_offset))

    def put(self, part, offset, form, *values):
        struct.pack_into('<' + form, self.parts[part][0], offset, *values)

    def places(self, pushed):
        at, places = 0, []
        for number, (content, alignment) in enumerate(self.parts):
            at = (at + alignment - 1) // alignment * alignment
            if number in pushed:
                at = (at + CHUNK - 1) // CHUNK * CHUNK
            places.append(at)
            at += len(content)
        return places, (at + 15) // 16 * 16

    def layout(self):
        pushed = set()
        while True:
            places, size = self.places(pushed)
            border = size // CHUNK * CHUNK
            across = [n for n, at in enumerate(places) if at < border < at + len(self.parts[n][0])]
            if not across:
                return places, size
            pushed.add(across[0])

    def finish(self, page_map):
        """page_map: the part whose u32 at +8 is the number of pieces that the game loads the file in"""
        places, size = self.layout()
        self.put(page_map, 8, 'I', (size >= CHUNK) + (size % CHUNK != 0))
        for part, offset, target, target_offset in self.pointers:
            self.put(part, offset, 'Q', VIRTUAL_BASE + places[target] + target_offset)
        out = bytearray(size)
        for at, (content, _) in zip(places, self.parts):
            out[at:at + len(content)] = content
        return bytes(out)


def bucket_count(entries):
    return next((n for n in BUCKET_COUNTS if n > entries), BUCKET_COUNTS[-1])


def add_text(image, part, offset, text):
    """A string of 16 bytes: pointer, length, room, 1"""
    raw = text.encode('ascii')
    image.point(part, offset, image.add(raw + b'\0'))
    image.put(part, offset + 8, 'HHI', len(raw), len(raw) + 1, 1)


def add_map(image, part, offset, entries, value_at, next_at):
    """A hash map at part + offset. entries: [(hash, second word, part of the value or None)]
    Both words together are the key: in 535 of 535 clips and 425 of 425 animations of stock files the bucket is this one."""
    buckets = bucket_count(len(entries))
    table = image.add(bytes(8 * buckets))
    image.point(part, offset, table)
    image.put(part, offset + 8, 'IIII', buckets, 0, len(entries), 0x01000000)
    last = {}
    for key, second, value in entries:
        entry = image.add(struct.pack('<II', key, second).ljust(ENTRY_BYTES, b'\0'))
        if value is not None:
            image.point(entry, value_at, value)
        bucket = (second << 32 | key) % buckets
        image.point(*last.get(bucket, (table, 8 * bucket)), entry)
        last[bucket] = (entry, next_at)


def tag_items(items, item_bytes, base):
    """Property items and their values as bytes, for the place `base` in their part"""
    out = bytearray(item_bytes * len(items))
    for number, (name, attributes) in enumerate(items):
        at = item_bytes * number
        big = [a for a in attributes if a[1] == GUID_TYPE]
        small = [a for a in attributes if a[1] != GUID_TYPE]
        for field, group in ((at + 0x10, small), (at + 0x20, big)):
            struct.pack_into('<IIq', out, field, len(group), len(group), NO_ARRAY)
            if not group:
                continue
            out += bytes(-(base + len(out)) % 16)
            struct.pack_into('<q', out, field + 8, len(out) - (field + 8))
            for key, kind, value in group:
                head = struct.pack('<IHH', key, kind, 0xFFFF)
                out += head.ljust(16, b'\0') + value if kind == GUID_TYPE else head + struct.pack(SMALL_FORMATS[kind], value)
        content = b''.join(struct.pack('<II', a[0], a[1]) + (a[2] if a[1] == GUID_TYPE else struct.pack(SMALL_FORMATS[a[1]], a[2])) for a in attributes)
        is_interval = item_bytes == INTERVAL_BYTES
        struct.pack_into('<III', out, at + 0x38, number << 16 | INTERVAL_ITEM if is_interval else TAG_ITEM, block_hash(content), name)
        if is_interval:
            struct.pack_into('<ff', out, at + 0x48, 0.0, 1.0)          # from the clip's start to its end
    return out


def fill_tags(image, part, clips, clip_parts):
    """All clips' property sets in one part, as stock files have them: the file's head says where it is and its size.
    Each clip has both sets: the game reads a clip's intervals (sub_144DD6E40) without asking whether there are any."""
    content = image.parts[part][0]
    for clip, clip_part in zip(clips, clip_parts):
        guid = hashlib.md5(('%s %d %f' % (clip.name, clip.frames, clip.frame_rate)).encode()).digest()
        tags = ((GUID, ((GUID, GUID_TYPE, guid),)), (FRAME_RATE, ((FRAME_RATE, INTEGER_TYPE, round(clip.frame_rate)),)),
                (CLIP_KIND, ((CLIP_KIND, HASH_TYPE, clip.kind),))) + clip.tags
        content += bytes(-len(content) % 16)
        heads, items_at = len(content), len(content) + HEADS_BYTES             # both heads side by side, then the tags, then the intervals
        content += bytes(HEADS_BYTES)
        for number, (field, items, item_bytes) in enumerate(((0x48, tags, TAG_BYTES), (0x40, clip.intervals, INTERVAL_BYTES))):
            head = heads + number * SET_BYTES
            items_at += -items_at % 8
            content += bytes(items_at - len(content))
            struct.pack_into('<QQQIIq', content, head, 0, 0, 0, len(items), len(items), items_at - (head + 0x20) if items else NO_ARRAY)
            content += tag_items(items, item_bytes, items_at)
            image.point(clip_part, field, part, head)
            image.point(part, head + 0x10, clip_part)
            for item in range(len(items)):
                image.point(part, items_at + item_bytes * item + 0x30, part, head)
            items_at = len(content)


def add_animation(image, dictionary, clip):
    limit, blocks = blocks_of(clip.tracks)
    animation = image.add(bytes(ANIMATION_BYTES))
    image.point(animation, 0x18, dictionary)
    tracks = b''.join(TRACK.pack(t.bone, t.kind, t.value_format) for t in clip.tracks)
    image.put(animation, 0x10, 'I', ANIMATION_TYPE)
    image.put(animation, 0x20, 'IHHfI', ANIMATION_FLAGS, clip.frames, limit, clip.duration, block_hash(tracks))      # the last names the track list
    image.point(animation, 0x30, image.add(('pack:/%s.anim' % clip.name).encode('ascii') + b'\0'))
    image.put(animation, 0x48, 'I', max(map(len, blocks)))
    table = image.add(bytes(8 * len(blocks)))
    image.point(animation, 0x50, table)
    image.put(animation, 0x58, 'HH', len(blocks), len(blocks))
    for number, block in enumerate(blocks):
        image.point(table, 8 * number, image.add(block))
    image.point(animation, 0x60, image.add(tracks))
    image.put(animation, 0x68, 'HH', len(clip.tracks), len(clip.tracks))
    return animation


def add_clip(image, root, dictionary_hash, clip, animation):
    part = image.add(bytes(CLIP_BYTES))
    image.put(part, 0x10, 'I', 1)
    image.point(part, 0x18, root)
    image.put(part, 0x20, 'I', CLIP_TYPE_LIST)
    add_text(image, part, 0x28, 'pack:/%s.clip' % clip.name)
    image.put(part, 0x58, 'II', joaat(clip.name.lower()), dictionary_hash)
    # Unexplained word: in stock files one value never stands for two different timings, so ours is made of the timing too.
    image.put(part, 0x38, 'I', block_hash(struct.pack('<2f', clip.duration, 1.0)))
    layers, layer = image.add(bytes(24)), image.add(bytes(56))
    image.point(part, 0x68, layers)
    image.put(part, 0x70, 'HHIf', 1, 1, 0, clip.duration)
    image.point(layers, 0, layer)
    image.put(layers, 8, 'HHIf', 1, 1, 0, clip.duration)
    image.point(layer, 0, animation)
    image.put(layer, 8, 'I', joaat(clip.name.lower()))
    image.put(layer, 0x2C, 'ff', clip.duration, 1.0)                   # the animation's end and its rate; its start, at +0x28, is 0
    return part


def clip_dictionary(name, clips):
    """The bytes of a .zcd. The file is to be named name64(name) in its archive; scenes ask for joaat(name)."""
    if not clips:
        raise ValueError('%s has no clips' % name)
    names = [clip.name.lower() for clip in clips]
    if len(set(names)) != len(names) or len({joaat(n) for n in names}) != len(names):
        raise ValueError('%s has two clips of the same name' % name)
    if any(clip.frames < 2 or clip.frames > 0xFFFF for clip in clips):
        raise ValueError('%s: a clip needs 2 to 65535 frames' % name)
    image, own_hash, inside = Image(), joaat(name.lower()), name + '-0'
    root = image.add(bytes(ROOT_BYTES))
    tags = image.add(b'')
    page_map = image.add(bytes(0x30))
    image.point(root, 0x08, page_map)
    add_text(image, root, 0x38, name)
    image.put(root, 0x68, 'II', own_hash, 2)

    dictionary = image.add(bytes(DICTIONARY_BYTES))
    image.put(dictionary, 0x10, 'I', 1)
    add_text(image, dictionary, 0x38, inside)
    image.put(dictionary, 0x68, 'I', joaat(inside.lower()))
    animations = [add_animation(image, dictionary, clip) for clip in clips]
    keys = [joaat(n) for n in names]
    add_map(image, dictionary, 0x48, [(key, 0, part) for key, part in zip(keys, animations)], 8, 0x10)

    clip_parts = [add_clip(image, root, own_hash, clip, animation) for clip, animation in zip(clips, animations)]
    add_map(image, root, 0x48, [(key, own_hash, part) for key, part in zip(keys, clip_parts)], 8, 0x10)
    listed = image.add(bytes(16))
    image.point(root, 0x70, listed)
    image.put(root, 0x78, 'HH', 1, 1)
    image.point(listed, 0, dictionary)
    image.put(listed, 8, 'II', joaat(inside.lower()), 1)               # 1: it is in this file
    add_map(image, root, 0x80, [(key, 0, None) for key in keys], 8, 8)      # 0: the first dictionary of the list has them

    fill_tags(image, tags, clips, clip_parts)
    image.point(root, 0xA0, tags)
    image.put(root, 0xA8, 'I', len(image.parts[tags][0]))
    return image.finish(page_map)
