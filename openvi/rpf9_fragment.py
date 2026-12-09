"""Fragments (RPF9 resource version 3, FragmentStore), from the title's placement code.

Store: FragmentStore (version 3, store vtable off_1461CEB40, place sub_1407945C0 -> callback
sub_140794690 -> class sub_1407946F0 / sub_1407947A0). Root fields the title places:
  +0x10 physics archetype (sub_14044E500): u32 class at +0x10 (0 base, 1 physical, 2 damped), +0x18 name,
        +0x20 bound (rpf9_bounds; read by rpf9_bounds.holder_physics).
  +0x18 fragment drawables, 272 bytes each (sub_140673A00), u16 count at +0x30: a drawable (rpf9_model)
        followed by +0xC0 pointer, +0xC9 flags, +0xD0 node tree (sub_140673AF0), +0xE8 name, +0xF0 {ptr, u16
        count} of attachment pointers (sub_14269A8C0: +0x08 pointer, +0x18 name), +0x108 (flag bit 0).
  +0x20 112-byte groups, i16 count at +0x34: u64 flags +0, u32 hash +8, i16 bone index +0x10 (its world
        matrix places the group's children, sub_144FCB040), i16 +0x12, first child group +0x14, parent group
        +0x16 (-1 root), child-group count +0x18, children [+0x1A, +0x1E) (+0x1C ends a leading sub-range,
        +0x20 repeats the end), i16 +0x22..+0x26,
        f16 parameters from +0x28 (+0x28/+0x40 >= 0, +0x2E > 0, +0x32, +0x42 >= 0, +0x48 > 0 set fragment
        flags in sub_1455B1870; +0x6A defaulted to 1.0 on load). A group with a built object gets flag 0x8000
        (sub_1453E13A0 / sub_1407E5C60).
  +0x28 80-byte children, u16 count at +0x36 (sub_14269BFB0): +0x00 rotation quaternion, +0x10 translation,
        +0x20 inertia xyz, +0x2C mass (sub_144FCAFD0), +0x30 bound, +0x48 u16 group, +0x4A u16 matrix index
        (0xFFFF: from the group's bone).
  +0x38 {ptr, u16 count} of 64-byte items (sub_140A17390): +0x20 bound.
  +0x48 object (sub_14269D870): +0x118 u8-counted (+0x129) list of typed objects (type byte +0x15).
  +0x50 {ptr, u16 count} of 24-byte items (sub_1412DEB40). +0x58 object with a pointer at +0x08.
  +0xA0 object (sub_140F9E400): ten arrays at +0x20..+0xB0 (+0x40 vec3 vertices, +0x60 32-byte records of
        u16 vertex indices padded with 0xFFFF), buffer at +0xC0, pointer +0xD0,
        112-byte items +0xE0 (u16 count +0xE8), 360-byte items +0xF0 (+0xF8), 120-byte items +0x128 (+0x130).
  +0xE8 object (sub_141286650): arrays at +0x10, +0x20, +0x30. +0xF0 glass block (Reader.glass). +0xF8 pointer (sub_1452FC440).
  +0x60 vec4, +0x90 small struct (u16 pair at +0x10 unpacked on load), +0x98 u8-counted (+0xDA) pointer
  list, +0xA8 name, +0xB8 u32 flags, +0xBC f32.
"""
import struct

import rpf9_bounds
from rpf9_model import Resource

ARCHETYPE_AT, DRAWABLES_AT, ITEMS112_AT, ITEMS80_AT, ITEMS64_AT = 0x10, 0x18, 0x20, 0x28, 0x38
DRAWABLE_COUNT_AT, ITEMS112_COUNT_AT, ITEMS80_COUNT_AT = 0x30, 0x34, 0x36
SPHERE_AT, SMALL_AT, POINTERS_AT, POINTER_COUNT_AT, NAME_AT, FLAGS_AT = 0x60, 0x90, 0x98, 0xDA, 0xA8, 0xB8
OBJECTS_AT = (0x48, 0x50, 0x58, 0xA0, 0xE8, 0xF0, 0xF8)
FRAG_DRAWABLE_BYTES, ITEM112_BYTES, ITEM80_BYTES, ITEM64_BYTES = 272, 112, 80, 64
ITEM80_BOUND_AT, ITEM64_BOUND_AT = 0x30, 0x20
DRAWABLE_NAME_AT, DRAWABLE_TREE_AT, DRAWABLE_ATTACHMENTS_AT = 0xE8, 0xD0, 0xF0
NODE_NAME_AT, NODE_CHILDREN_AT = 0x30, (0x40, 0x48)
ATTACHMENT_NAME_AT = 0x18
MAX_TREE_DEPTH = 64
GLASS_AT = 0xF0
GLASS_MIN_HEADER = 96            # sub_140794730 uses at least 96 bytes of entry header
GLASS_DATA_COUNT_AT = 0x4C       # in an entry header: non-zero when data follows the header


class Reader:
    def __init__(self, data, system_size):
        self.res, self.data = Resource(data, system_size), data

    def ptr(self, at):
        return self.res.deref(at)

    def cstr(self, at):
        text = self.ptr(at)
        if text is None:
            return None
        return self.data[text:self.data.index(b'\0', text)].decode('latin-1')

    def items(self, base, count, stride):
        if base is None:
            return []
        if count < 0 or base + stride * count > len(self.data):
            raise ValueError('item array at %#x runs past the resource' % base)
        return [base + stride * i for i in range(count)]

    def bound(self, at):
        target = self.ptr(at)
        return None if target is None else rpf9_bounds.read_bound(self.res, target)

    def tree(self, at, depth=0):
        """Names of the drawable's node tree, pre-order."""
        node = self.ptr(at)
        if node is None:
            return []
        if depth > MAX_TREE_DEPTH:
            raise ValueError('node tree at %#x is too deep' % at)
        names = [self.cstr(node + NODE_NAME_AT)]
        for child in NODE_CHILDREN_AT:
            names += self.tree(node + child, depth + 1)
        return names

    def group(self, at):
        flags, name_hash = struct.unpack_from('<QI', self.data, at)
        bone, unknown, first_group, parent, group_count, first, split, end = struct.unpack_from(
            '<8h', self.data, at + 0x10)
        params = struct.unpack_from('<%de' % ((ITEM112_BYTES - 0x28) // 2), self.data, at + 0x28)
        return {'flags': flags, 'hash': name_hash, 'bone': bone, 'field_12': unknown, 'parent': parent,
                'child_groups': range(first_group, first_group + group_count), 'children': range(first, end),
                'children_split': split, 'parameters': params}

    def child(self, at):
        rotation = struct.unpack_from('<4f', self.data, at)
        translation = struct.unpack_from('<3f', self.data, at + 0x10)
        inertia_mass = struct.unpack_from('<4f', self.data, at + 0x20)
        group, matrix = struct.unpack_from('<HH', self.data, at + 0x48)
        return {'rotation': rotation, 'translation': translation, 'inertia': inertia_mass[:3],
                'mass': inertia_mass[3], 'bound': self.bound(at + ITEM80_BOUND_AT), 'group': group,
                'matrix': matrix}

    def drawable(self, at):
        attachments = self.ptr(at + DRAWABLE_ATTACHMENTS_AT)
        count = struct.unpack_from('<H', self.data, at + DRAWABLE_ATTACHMENTS_AT + 8)[0]
        return {'at': at, 'name': self.cstr(at + DRAWABLE_NAME_AT),
                'nodes': self.tree(at + DRAWABLE_TREE_AT),
                'attachments': [self.cstr(self.ptr(p) + ATTACHMENT_NAME_AT)
                                for p in self.items(attachments, count, 8) if self.ptr(p) is not None]}

    def glass(self):
        """+0xF0 block (placed by sub_140794730; magic 'HWGV' in all 740 shipped): u16 entry header size +4,
        u16 entry count +6, u32 total size +8, then {u32 child index, u32 offset} entries from +0x0C. Each
        entry at block + offset is a header of that size (u32 +0x4C non-zero when data follows), then data.
        Every child named is a glass part (window / windscreen / sunroof bones in 5,811 of 5,876)."""
        block = self.ptr(GLASS_AT)
        if block is None:
            return []
        header, count, total = struct.unpack_from('<HHI', self.data, block + 4)
        header = max(header, GLASS_MIN_HEADER)
        if block + total > len(self.data):
            raise ValueError('glass block at %#x runs past the resource' % block)
        entries = []
        for k in range(count):
            child, offset = struct.unpack_from('<II', self.data, block + 0x0C + 8 * k)
            if offset + header > total:
                raise ValueError('glass entry %d runs past its block' % k)
            has_data = struct.unpack_from('<I', self.data, block + offset + GLASS_DATA_COUNT_AT)[0] != 0
            entries.append({'child': child, 'header_at': block + offset,
                            'data_at': block + offset + header if has_data else None})
        return entries

    def fragment(self):
        u16 = lambda at: struct.unpack_from('<H', self.data, at)[0]
        archetype = self.ptr(ARCHETYPE_AT)
        drawables = self.items(self.ptr(DRAWABLES_AT), u16(DRAWABLE_COUNT_AT), FRAG_DRAWABLE_BYTES)
        items112 = self.items(self.ptr(ITEMS112_AT), struct.unpack_from('<h', self.data, ITEMS112_COUNT_AT)[0],
                              ITEM112_BYTES)
        items80 = self.items(self.ptr(ITEMS80_AT), u16(ITEMS80_COUNT_AT), ITEM80_BYTES)
        list64 = self.ptr(ITEMS64_AT)
        items64 = self.items(self.ptr(list64), u16(list64 + 8), ITEM64_BYTES) if list64 is not None else []
        pointers = [self.ptr(p) for p in self.items(self.ptr(POINTERS_AT), self.data[POINTER_COUNT_AT], 8)]
        return {
            'name': self.cstr(NAME_AT), 'flags': struct.unpack_from('<I', self.data, FLAGS_AT)[0],
            'sphere': struct.unpack_from('<4f', self.data, SPHERE_AT),
            'archetype': None if archetype is None else {
                'class': struct.unpack_from('<I', self.data, archetype + 0x10)[0],
                'name': self.cstr(archetype + 0x18), 'bound': self.bound(archetype + 0x20)},
            'drawables': [self.drawable(at) for at in drawables],
            'groups': [self.group(at) for at in items112],
            'children': [self.child(at) for at in items80],
            'items64': [{'raw': self.data[at:at + ITEM64_BYTES], 'bound': self.bound(at + ITEM64_BOUND_AT)}
                        for at in items64],
            'small': self.ptr(SMALL_AT), 'pointers': pointers,
            'objects': {at: self.ptr(at) for at in OBJECTS_AT},
            'glass': self.glass(),
        }


def read_fragment(data, system_size):
    return Reader(data, system_size).fragment()
