"""Compute schemes (RPF9 resource version 99, ComputeSchemeStore = compute graph store + 0x160).

A scheme says how a compute graph (v95) gets its input. Root (place sub_141855600): +0x10 u32 graph name
hash (requested by sub_140FE97C0), two 0xD0-byte blocks at +0x18 and +0xE8 (placed by sub_141855690).
Each block holds twelve arrays {u32 count, u32 capacity, pointer}; sub_1406E9900 turns the first block
into the input builder run by sub_1406E9390, which writes each value into graph input slot(s):
  controls   (+0x00 ids, +0x10 u16 slots, +0x20 u8 component count; sub_1453856F0): 8-byte ids {name
             hash, set hash} looked up by sub_1401CFE60 (the named ones are face rig CTRL_* controls); a
             control takes `components` consecutive slots.
  rotations  (+0x40 ids {bone hash, set hash}, +0x50 u16 slot pool, +0x60 u16 first slot, +0x70 u8 axis mask; sub_1406EA850,
             sub_1406EA2A0): up to three angle components (mask bits 1, 2, 4).
  properties (+0x80 ids, +0x90 u16 slots, +0xA0 u8 type; sub_145385490): typed property lookups.
  transform  (+0xB0 u16 slots, +0xC0 u8 kind; sub_1406E9F70).
+0x30..+0x3C: four u32 table sizes reserved by sub_1453856F0.
"""
import struct

from rpf9_model import Resource

GRAPH_HASH_AT = 0x10
BLOCKS_AT = (0x18, 0xE8)
BLOCK_BYTES = 0xD0
RESERVED_AT = 0x30

# Property type -> slots written (sub_145385490).
PROPERTY_SLOTS = {1: 1, 3: 1, 5: 1, 7: 2, 8: 3, 9: 4, 10: 4}
# Transform kind -> slots written (sub_1406E9F70): scalar, position, rotation quaternion, offset triple.
TRANSFORM_SLOTS = {0: 1, 1: 3, 2: 4, 3: 3}
TRANSFORM_NAMES = {0: 'scalar', 1: 'position', 2: 'rotation', 3: 'scale'}
ROTATION_AXES = (1, 2, 4)


class Reader:
    def __init__(self, data, system_size):
        self.res, self.data = Resource(data, system_size), data

    def array(self, at, element_format):
        count = struct.unpack_from('<I', self.data, at)[0]
        start = self.res.deref(at + 8)
        if count == 0:
            return []
        size = struct.calcsize('<' + element_format)
        if start is None or start + size * count > len(self.data):
            raise ValueError('array at %#x out of range' % at)
        return [struct.unpack_from('<' + element_format, self.data, start + size * i) for i in range(count)]

    def controls(self, block):
        ids, slots, counts = self.array(block, 'II'), self.array(block + 0x10, 'H'), self.array(block + 0x20, 'B')
        if len(ids) != len(counts) or sum(c for c, in counts) != len(slots):
            raise ValueError('control arrays disagree')
        out, cursor = [], 0
        for (low, high), (components,) in zip(ids, counts):
            out.append({'id': (low, high), 'slots': [s for s, in slots[cursor:cursor + components]]})
            cursor += components
        return out

    def rotations(self, block):
        ids = self.array(block + 0x40, 'II')
        pool = [s for s, in self.array(block + 0x50, 'H')]
        firsts, masks = self.array(block + 0x60, 'H'), self.array(block + 0x70, 'B')
        if not (len(ids) == len(firsts) == len(masks)):
            raise ValueError('rotation arrays disagree')
        out = []
        for (low, high), (first,), (mask,) in zip(ids, firsts, masks):
            axes = [bit for bit in ROTATION_AXES if mask & bit]
            out.append({'id': (low, high), 'axes': axes, 'slots': pool[first:first + len(axes)]})
        return out

    def typed(self, block, ids_at, slots_at, kinds_at, slots_per_kind):
        ids = self.array(block + ids_at, 'II') if ids_at is not None else None
        slots, kinds = [s for s, in self.array(block + slots_at, 'H')], [k for k, in self.array(block + kinds_at, 'B')]
        out, cursor = [], 0
        for i, kind in enumerate(kinds):
            if kind not in slots_per_kind:
                raise ValueError('kind %d has no slot count' % kind)
            entry = {'kind': kind, 'slots': slots[cursor:cursor + slots_per_kind[kind]]}
            if ids is not None:
                entry['id'] = ids[i]
            out.append(entry)
            cursor += slots_per_kind[kind]
        if cursor != len(slots) or (ids is not None and len(ids) != len(kinds)):
            raise ValueError('typed arrays disagree')
        return out

    def block(self, at):
        return {'controls': self.controls(at), 'rotations': self.rotations(at),
                'properties': self.typed(at, 0x80, 0x90, 0xA0, PROPERTY_SLOTS),
                'transform': self.typed(at, None, 0xB0, 0xC0, TRANSFORM_SLOTS),
                'reserved': list(struct.unpack_from('<4I', self.data, at + RESERVED_AT))}

    def scheme(self):
        return {'graph_hash': struct.unpack_from('<I', self.data, GRAPH_HASH_AT)[0],
                'blocks': [self.block(at) for at in BLOCKS_AT]}


def read_scheme(data, system_size):
    return Reader(data, system_size).scheme()


def input_slots(block):
    """Every graph input slot the block writes."""
    groups = ('controls', 'rotations', 'properties', 'transform')
    return [slot for group in groups for entry in block[group] for slot in entry['slots']]
