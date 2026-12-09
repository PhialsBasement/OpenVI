"""Animation blocks (v67 clip dictionaries): evaluate every channel of a block for every frame.

Layout and decoding follow the title's block evaluator (sub_144F3B060 and the per-type routines it calls).
A block is a 0x20-byte header, then its data: the static stream, the frame rows, the channel lists.
Channel ids are (track << 2 | component); the track indexes the animation's track list.
"""
import os
import struct

import numpy as np

BONE_NAMES = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'data', 'bone_names.tsv')

HEADER = struct.Struct('<IIIIIHHHHHBB')
HEADER_SIZE = 0x20
COMPONENTS = 4
LINEAR_CHUNK, LINEAR_GROUP, LINEAR_HEADER_BITS = 64, 8, 128
LINEAR_8_LANES_FLAGS = 0xFFE   # header +0x14 bits that enable the 8-lane linear records
INDIRECT_PAD_SHIFT, INDIRECT_PAD_MASK = 12, 7   # header +0x14: extra u32s after the indirect channels
INDIRECT_HEADER_WORDS = 5
# Root-motion reference (after the channel lists; header +0x1f: translations << 4 | rotations): channel type,
# component, offset of its static data in u32s, its frame bit. An index for evaluating the mover alone.
ROOT_REF = struct.Struct('<BBHH')

(STATIC_QUAT, STATIC_VEC3, STATIC_FLOAT, RAW_FLOAT, QUANT_FLOAT, INDIRECT_FLOAT, UNUSED_6, CACHED_QUAT,
 NORMALIZE_QUAT, LINEAR_4_LANES, LINEAR_8_LANES) = range(11)


def zigzag(x):
    return (x >> 1) ^ -(x & 1)


def bits_of(value, start, width):
    return (value >> start) & ((1 << width) - 1) if width else 0


class LinearRecord:
    """Linear-float record (sub_144F3C8C0): [u32 length, offset bits | value bits << 8 | lane rows << 16,
    quantum, offset], then per 64-frame chunk a lane offset and a start value, then per chunk the unary bit
    widths of its 8-frame groups (chunk k at its offset + 8 k). Deltas sit in the last 8 x rows u32s as 8
    interleaved lanes, zigzag coded; velocity += delta, value += velocity."""

    def __init__(self, data, at):
        self.length, packed, self.quantum, self.offset = struct.unpack_from('<IIff', data, at)
        self.offset_bits, self.value_bits, self.rows = packed & 0xFF, (packed >> 8) & 0xFF, packed >> 16
        if self.length < 4 or at + 4 * self.length > len(data) or LINEAR_GROUP * self.rows > self.length:
            raise ValueError('linear record at %#x runs past its block' % at)
        raw = data[at:at + 4 * self.length]
        self.bits = int.from_bytes(raw, 'little')
        words = struct.unpack_from('<%dI' % (LINEAR_GROUP * self.rows), raw, 4 * (self.length - LINEAR_GROUP * self.rows))
        self.lanes = [sum(words[LINEAR_GROUP * r + i] << (32 * r) for r in range(self.rows))
                      for i in range(LINEAR_GROUP)]

    def decode(self, frames):
        chunks = (frames + LINEAR_CHUNK - 1) // LINEAR_CHUNK
        offsets = [bits_of(self.bits, LINEAR_HEADER_BITS + k * self.offset_bits, self.offset_bits) for k in range(chunks)]
        starts_at = LINEAR_HEADER_BITS + chunks * self.offset_bits
        starts = [bits_of(self.bits, starts_at + k * self.value_bits, self.value_bits) for k in range(chunks)]
        unary_base = starts_at + chunks * self.value_bits
        values = []
        for k in range(chunks):
            chunk, last = self._chunk(k, frames, offsets[k],
                                      unary_base + offsets[k] + (LINEAR_CHUNK // LINEAR_GROUP) * k, starts[k])
            values += chunk
        values = values[:frames]
        if len(values) < frames:
            values.append(last)   # the last frame is the value after the final delta
        return np.array(values, dtype=np.float32) * np.float32(self.quantum) + np.float32(self.offset)

    def _chunk(self, k, frames, lane_bit, unary_bit, value):
        """(quantized values of chunk k's frames that start a delta, value after its last delta)."""
        out, velocity = [], 0
        for g in range(LINEAR_CHUNK // LINEAR_GROUP):
            if k * LINEAR_CHUNK + g * LINEAR_GROUP >= frames - 1:   # no group starts on the last frame
                break
            width = 0
            while not bits_of(self.bits, unary_bit + width, 1):
                width += 1
                if width > 32:
                    raise ValueError('linear record: unary width without terminator')
            unary_bit += width + 1
            for lane in range(LINEAR_GROUP):
                out.append(value)
                velocity += zigzag(bits_of(self.lanes[lane], lane_bit, width))
                value += velocity
            lane_bit += width
        return out, value


def quaternion_from_xyz(xyz, missing):
    """Cached quaternion: components 0-2 hold the stored three; rebuild the dropped one and move it to
    `missing` (xyz length clamped to 1, as the game does)."""
    xyz = np.asarray(xyz, dtype=np.float64)
    squared = (xyz ** 2).sum(axis=-1, keepdims=True)
    xyz = xyz / np.sqrt(np.maximum(squared, 1.0))
    rest = np.sqrt(np.clip(1.0 - squared, 0.0, None))
    return np.insert(xyz, missing, rest[..., 0], axis=-1)


class Channel:
    """One channel: its type, id (track << 2 | component), byte offset of its static data, first frame bit."""

    def __init__(self, kind, ident, data_at, frame_bit):
        self.kind, self.ident, self.data_at, self.frame_bit = kind, ident, data_at, frame_bit
        self.track, self.component = ident >> 2, ident & 3


class Block:
    def __init__(self, raw):
        if len(raw) < HEADER_SIZE:
            raise ValueError('block header past the resource')
        (_, self.length, self.extra_words, self.frame_offset, root_offset, self.flags, self.frames, self.frame_length,
         self.indirect_words, self.quantize_bits, type_count, root_counts) = HEADER.unpack_from(raw, 0)
        self.data = raw[HEADER_SIZE:HEADER_SIZE + self.length]
        lists_at = self.frame_offset + self.frames * self.frame_length
        if len(self.data) != self.length or lists_at + 2 * type_count > self.length or type_count < 11:
            raise ValueError('block layout runs past its data')
        self.counts = struct.unpack_from('<%dH' % type_count, self.data, lists_at)
        self.ids, at = [], lists_at + 2 * type_count
        for count in self.counts:
            self.ids.append(struct.unpack_from('<%dH' % count, self.data, at))
            at += 2 * ((count + 3) & ~3)
        if at + HEADER_SIZE != root_offset:
            raise ValueError('channel lists do not end at the root-motion data')
        translations, rotations = root_counts >> 4, root_counts & 0xF
        if at + ROOT_REF.size * (translations + rotations) > self.length:
            raise ValueError('root-motion references run past the block')
        refs = [ROOT_REF.unpack_from(self.data, at + ROOT_REF.size * i) for i in range(translations + rotations)]
        self.root_translation, self.root_rotation = refs[:translations], refs[translations:]
        self.channels = self._layout()

    def _layout(self):
        """Channels in evaluation order, with where their data sits; checks the stream bookkeeping."""
        channels, at = [], 0
        for kind, size in ((STATIC_QUAT, 12), (STATIC_VEC3, 12), (STATIC_FLOAT, 4)):
            for ident in self.ids[kind]:
                channels.append(Channel(kind, ident, at, None))
                at += size
        channels += [Channel(RAW_FLOAT, ident, None, 32 * i) for i, ident in enumerate(self.ids[RAW_FLOAT])]
        bit = 32 * self.counts[RAW_FLOAT]
        for ident in self.ids[QUANT_FLOAT]:
            channels.append(Channel(QUANT_FLOAT, ident, at, bit))
            bit += struct.unpack_from('<I', self.data, at)[0] & 0x1F
            at += 12
        if bit != 32 * self.counts[RAW_FLOAT] + self.quantize_bits:
            raise ValueError('quantized widths do not add up to the header')
        indirect_at = at
        for ident in self.ids[INDIRECT_FLOAT]:
            channels.append(Channel(INDIRECT_FLOAT, ident, at, bit))
            index_bits, _, words = struct.unpack_from('<III', self.data, at)
            bit += index_bits
            at += 4 * (INDIRECT_HEADER_WORDS + words)
        if bit > 8 * self.frame_length:
            raise ValueError('frame bits exceed the frame length')
        linear_at = indirect_at + 4 * (self.indirect_words + ((self.flags >> INDIRECT_PAD_SHIFT) & INDIRECT_PAD_MASK)
                                       + self.extra_words)
        if at > linear_at:
            raise ValueError('indirect channels overrun their area')
        if self.counts[LINEAR_4_LANES] or (self.counts[LINEAR_8_LANES] and not self.flags & LINEAR_8_LANES_FLAGS):
            raise ValueError('linear records the 8-lane evaluator would not read')
        at = linear_at
        for ident in self.ids[LINEAR_8_LANES]:
            if at + 4 > self.frame_offset:
                raise ValueError('linear records run into the frame data')
            channels.append(Channel(LINEAR_8_LANES, ident, at, None))
            at += 4 * struct.unpack_from('<I', self.data, at)[0]
        if at != self.frame_offset:
            raise ValueError('linear records end at %#x, frame data at %#x' % (at, self.frame_offset))
        channels += [Channel(kind, ident, None, None) for kind in (CACHED_QUAT, NORMALIZE_QUAT) for ident in self.ids[kind]]
        return channels

    def frame_rows(self):
        rows = self.data[self.frame_offset:self.frame_offset + self.frames * self.frame_length]
        return [int.from_bytes(rows[f * self.frame_length:(f + 1) * self.frame_length], 'little')
                for f in range(self.frames)]

    def evaluate(self, track_count):
        """Array (track, frame, component), NaN where the block writes nothing."""
        out = np.full((track_count, self.frames, COMPONENTS), np.nan)
        rows = self.frame_rows()
        for channel in self.channels:
            if channel.track >= track_count:
                raise ValueError('channel names track %d of %d' % (channel.track, track_count))
            self._evaluate(channel, out, rows)
        return out

    def _evaluate(self, channel, out, rows):
        kind, at, bit, track, component = channel.kind, channel.data_at, channel.frame_bit, channel.track, channel.component
        if kind == STATIC_QUAT:   # stored x, y, z; w rebuilt at component 3, xyz not rescaled
            xyz = struct.unpack_from('<3f', self.data, at)
            out[track] = (*xyz, np.sqrt(max(1.0 - sum(c * c for c in xyz), 0.0)))
        elif kind == STATIC_VEC3:
            out[track, :, :3] = struct.unpack_from('<3f', self.data, at)
        elif kind == STATIC_FLOAT:
            out[track, :, component] = struct.unpack_from('<f', self.data, at)[0]
        elif kind == RAW_FLOAT:
            out[track, :, component] = np.array([bits_of(r, bit, 32) for r in rows], dtype=np.uint32).view(np.float32)
        elif kind == QUANT_FLOAT:
            width, quantum, offset = struct.unpack_from('<Iff', self.data, at)
            out[track, :, component] = [bits_of(r, bit, width & 0x1F) * quantum + offset for r in rows]
        elif kind == INDIRECT_FLOAT:
            index_bits, value_bits, words, quantum, offset = struct.unpack_from('<IIIff', self.data, at)
            start = at + 4 * INDIRECT_HEADER_WORDS
            table = int.from_bytes(self.data[start:start + 4 * words], 'little')
            out[track, :, component] = [bits_of(table, bits_of(r, bit, index_bits) * value_bits, value_bits) * quantum
                                        + offset for r in rows]
        elif kind == LINEAR_8_LANES:
            out[track, :, component] = LinearRecord(self.data, at).decode(self.frames)
        elif kind == CACHED_QUAT:
            out[track] = quaternion_from_xyz(out[track, :, :3], component)
        elif kind == NORMALIZE_QUAT:
            out[track] /= np.linalg.norm(out[track], axis=-1, keepdims=True)

    def root_channels(self):
        """(translation, rotation) channels the root-motion references point at; the cached and normalize
        entries operate on the evaluated result and point at no data."""
        by_place = {(c.kind, c.data_at // 4 if c.data_at is not None else None, c.frame_bit): c for c in self.channels}
        found = []
        for refs in (self.root_translation, self.root_rotation):
            picked = []
            for kind, component, word, frame_bit in refs:
                if kind in (CACHED_QUAT, NORMALIZE_QUAT):
                    continue
                key = (kind, None if kind == RAW_FLOAT else word,
                       frame_bit if kind in (RAW_FLOAT, QUANT_FLOAT, INDIRECT_FLOAT) else None)
                channel = by_place.get(key)
                if channel is None or channel.component != component:
                    raise ValueError('root-motion reference matches no channel')
                picked.append(channel)
            found.append(picked)
        return found


CLIP_DICTIONARY_VERSION, CUTSCENE_VERSION = 67, 78
DICTIONARIES_AT = 0x70        # root: {ptr, u16 count} of 16-byte {dictionary ptr, u32 hash}
DICTIONARY_STRIDE = 16
DICTIONARY_BUCKETS_AT = 0x48  # dictionary: {ptr, u16 count} of bucket heads
ENTRY_VALUE_AT, ENTRY_NEXT_AT = 8, 0x10   # bucket entry: u32 hash, value ptr, next ptr
TRACK = struct.Struct('<III')  # bone id hash (0 = none), track kind hash, value format
FORMAT_COMPONENTS = {0: 4, 2: 3, 3: 2, 4: 1}   # value format -> components: quaternion, vec3, vec2, float


class Track:
    def __init__(self, bone, kind, value_format):
        self.bone, self.kind, self.value_format = bone, kind, value_format


class Animation:
    """Animation object: +0x24 u16 frames, +0x28 f32 duration, +0x30 name, +0x50 blocks, +0x60 tracks.
    Consecutive blocks share one frame (the last of one is the first of the next)."""

    def __init__(self, res, at):
        self.frames = res.u16(at + 0x24)
        self.duration = struct.unpack_from('<f', res.data, at + 0x28)[0]
        name_at = res.deref(at + 0x30)
        self.name = res.data[name_at:res.data.index(b'\0', name_at)].decode('ascii', 'replace') if name_at else ''
        self.blocks = [Block(res.data[block:]) for block in res.array(at + 0x50)]
        tracks_at, count = res.deref(at + 0x60), res.u16(at + 0x68)
        if count and (tracks_at is None or tracks_at + TRACK.size * count > len(res.data)):
            raise ValueError('track list runs past the resource')
        self.tracks = [Track(*TRACK.unpack_from(res.data, tracks_at + TRACK.size * i)) for i in range(count)]
        if any(track.value_format not in FORMAT_COMPONENTS for track in self.tracks):
            raise ValueError('unknown track value format')
        if sum(block.frames - 1 for block in self.blocks) + 1 != self.frames:
            raise ValueError('block frame counts do not add up to the animation')

    def evaluate(self):
        """Array (track, frame, component); NaN for components no channel writes."""
        out = np.full((len(self.tracks), self.frames, COMPONENTS), np.nan)
        start = 0
        for block in self.blocks:
            out[:, start:start + block.frames] = block.evaluate(len(self.tracks))
            start += block.frames - 1
        return out


def dictionary_animations(res, dictionary):
    """Animations of one animation dictionary (a hash map at +0x48), in bucket order."""
    found = []
    for entry in res.array(dictionary + DICTIONARY_BUCKETS_AT):
        while entry is not None:
            found.append(Animation(res, res.deref(entry + ENTRY_VALUE_AT)))
            entry = res.deref(entry + ENTRY_NEXT_AT)
    return found


def animations(res, version=CLIP_DICTIONARY_VERSION):
    """Every animation of a clip dictionary (v67: the dictionaries listed at root +0x70) or a cutscene
    animation dictionary (v78: the root is the dictionary)."""
    if version == CUTSCENE_VERSION:
        return dictionary_animations(res, 0)
    found = []
    dictionaries, count = res.deref(DICTIONARIES_AT), res.u16(DICTIONARIES_AT + 8)
    for i in range(count if dictionaries is not None else 0):
        dictionary = res.deref(dictionaries + DICTIONARY_STRIDE * i)
        if dictionary is not None:   # None: stored in another resource, referenced by hash only
            found += dictionary_animations(res, dictionary)
    return found


def load_bone_names(path=BONE_NAMES):
    """{bone id hash: name} from data/bone_names.tsv (built by bone_names.py); empty if absent."""
    if not os.path.exists(path):
        return {}
    table = {}
    with open(path) as source:
        for line in source:
            value, name = line.rstrip('\n').split('\t', 1)
            table[int(value, 16)] = name
    return table
