"""Particle effect assets (RPF9 resource version 72, PtFxAssetStore), from the title's placement code.

Root (sub_141038A00): +0x10 name, +0x20 object (16-byte items), +0x28 effect rules, +0x30 emitter rules,
+0x38 particle rules (each a dictionary: vtable, +0x20 hashes, +0x30 {ptr, u16 count} of pointers), +0x40
and +0x58 hash maps (entries chained at +0x10).
Keyframe property (sub_140AEB560, 0x40 bytes): +0x08 {ptr, u16 count} of 32-byte entries (two vec4: time,
value), +0x28 u32 property id (copied to +0x2c on load).
Effect rule (sub_141038F90; its five properties are ptxEffectRule:m_*KFP): +0x20 name, +0x28 pointer, +0x30 domains (sub_1409862A0), +0x48 pointer,
keyframe properties at +0xc0, +0x100, +0x140, +0x180, +0x1c0, +0x200 {ptr, u16 count} of property pointers.
Emitter rule (sub_141039370; ten ptxEmitterRule:m_*KFP properties): +0x20 name, +0x30, +0x38, +0x40 typed references (type at +0x18c of the
target, sub_1408313F0), ten keyframe properties from +0x48 every 0x40, +0x2c8 property pointer list.
Particle rule (sub_141039740): blocks at +0x18, +0x88, +0xf8 (sub_144ADB8A0), +0x178 name, +0x180 u64 behaviour mask,
+0x188 {ptr, u16 count} of behaviours, one per set mask bit in bit order (bit = behaviour type, placed
through the table sub_141C29AD0 fills; names registered in sub_145915250 and sub_14577C680), +0x1b8 texture, +0x1c0 88-byte items (+0x40 array), +0x1e0 block (sub_144ADCE80),
+0x3b0 32-byte items, +0x3c0 and +0x3d0 pointers.
"""
import os
import struct

from rpf9_model import Resource

PROPERTY_NAMES = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'data', 'ptfx_property_names.tsv')
BEHAVIOUR_MEMBERS = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'data',
                                 'ptfx_behaviour_members.tsv')
NAMED_STATUSES = ('confirmed', 'resolved')
# Parser member type code -> struct format (sub_1440647C0 reads these): 0 bool byte (0 / 1), 1/2 8-bit, 3/4 16-bit,
# 5/6 32-bit integers, 7 f32, 30 f16, 35 two f32, 40 three f32, 21 four f32 (signedness of the integer
# pairs is not distinguished by that code; they are read unsigned here).
MEMBER_FORMATS = {0: '<B', 1: '<B', 2: '<B', 3: '<H', 4: '<H', 5: '<I', 6: '<I', 7: '<f', 30: '<e',
                  35: '<2f', 40: '<3f', 21: '<4f'}
KEYFRAME_TYPE, KEYFRAME_BYTES = 12, 0x40

KEYFRAME_ENTRY_BYTES = 32
KEYFRAME_ID_AT = 0x28
EFFECT_PROPERTIES = (0xC0, 0x100, 0x140, 0x180, 0x1C0)
EMITTER_PROPERTIES = tuple(0x48 + 0x40 * i for i in range(10))
BEHAVIOUR_MASK_AT, BEHAVIOURS_AT = 0x180, 0x188
KEYFRAME_STRIDE = 0x40


def series(count, first=0x08):
    return tuple(first + KEYFRAME_STRIDE * i for i in range(count))


# Behaviour type -> (name, keyframe property offsets), from each type's placement constructor.
BEHAVIOURS = {
    0: ('ptxu_CameraEvolution', series(1)), 1: ('ptxu_Age', ()), 2: ('ptxu_Acceleration', series(2)),
    3: ('ptxu_Attractor', series(1)), 4: ('ptxu_Velocity', series(1)), 5: ('ptxu_Rotation', series(4)),
    6: ('ptxu_Noise', series(1)), 7: ('ptxu_Size', series(4)), 8: ('ptxu_Dampening', series(2)),
    9: ('ptxu_MatrixWeight', series(1)), 10: ('ptxu_River', ()), 11: ('ptxu_Wind', series(1)),
    12: ('ptxu_ZCull', series(2)), 13: ('ptxu_ModifierCull', ()), 14: ('ptxu_ModifierForce', ()),
    15: ('ptxu_ModifierRestrict', ()), 16: ('ptxu_Collision', (0x28, 0x68)), 17: ('ptxu_AnimateTexture', series(1)),
    18: ('ptxu_UvDistortion', series(2)), 19: ('ptxu_Colour', series(6)), 20: ('ptxu_ModifierTint', ()),
    21: ('ptxu_Decal', series(1)), 22: ('ptxu_Liquid', ()), 23: ('ptxu_Light', series(9)),
    24: ('ptxu_FogVolume', series(7)), 25: ('ptxu_CloudVolume', series(11)), 26: ('ptxu_GameObject', ()),
    27: ('ptxd_Sprite', ()), 28: ('ptxd_Trail', series(1)), 29: ('ptxd_Model', ()),
}


def load_behaviour_members(path=BEHAVIOUR_MEMBERS):
    """{class: (size, [(offset, type, name or '#hash')])} from the extracted parser descriptors."""
    members, sizes = {}, {}
    for line in open(path):
        if line.startswith('#'):
            continue
        cls, offset, kind, name_hash, name, status = line.rstrip('\n').split('\t')
        if offset == 'size':
            sizes[cls] = int(name)
            continue
        label = name if name and status.startswith(NAMED_STATUSES) else '#' + name_hash
        members.setdefault(cls, []).append((int(offset), int(kind), label))
    return {cls: (sizes[cls], sorted(fields)) for cls, fields in members.items()}


class Reader:
    def __init__(self, data, system_size, schema=None):
        self.res, self.data = Resource(data, system_size), data
        self.keyframes = 0
        self.schema = schema if schema is not None else load_behaviour_members()

    def u16(self, at):
        return struct.unpack_from('<H', self.data, at)[0]

    def u32(self, at):
        return struct.unpack_from('<I', self.data, at)[0]

    def ptr(self, at):
        return self.res.deref(at)

    def cstr(self, at):
        text = self.ptr(at)
        return self.data[text:self.data.index(b'\0', text)].decode('latin-1') if text is not None else None

    def array(self, at, stride, element=None):
        base, count = self.ptr(at), self.u16(at + 8)
        if base is None:
            return []
        if base + stride * count > len(self.data):
            raise ValueError('array at %#x runs past the resource' % at)
        return [element(base + stride * i) if element else self.data[base + stride * i:base + stride * (i + 1)]
                for i in range(count)]

    def keyframe_property(self, at):
        identifier = self.u32(at + KEYFRAME_ID_AT)   # +0x2c is overwritten with it on load
        entries = self.array(at + 8, KEYFRAME_ENTRY_BYTES, lambda i: struct.unpack_from('<8f', self.data, i))
        self.keyframes += 1
        return {'id': identifier, 'entries': [(e[:4], e[4:]) for e in entries]}

    def property_list(self, at):
        return [self.keyframe_property(p) for p in self.array(at, 8, self.ptr) if p is not None]

    def dictionary(self, at):
        dictionary = self.ptr(at)
        if dictionary is None:
            return []
        self.ptr(dictionary + 0x20)
        return [p for p in self.array(dictionary + 0x30, 8, self.ptr) if p is not None]

    def effect_rule(self, at):
        for o in (0x28, 0x48):
            self.ptr(at + o)
        domains = self.array(at + 0x38, 8, self.ptr)
        return {'name': self.cstr(at + 0x20), 'domains': len(domains),
                'properties': [self.keyframe_property(at + o) for o in EFFECT_PROPERTIES],
                'property_list': self.property_list(at + 0x200)}

    def emitter_rule(self, at):
        return {'name': self.cstr(at + 0x20), 'references': [self.ptr(at + o) for o in (0x30, 0x38, 0x40)],
                'properties': [self.keyframe_property(at + o) for o in EMITTER_PROPERTIES],
                'property_list': self.property_list(at + 0x2C8)}

    def behaviours(self, at):
        mask = struct.unpack_from('<Q', self.data, at + BEHAVIOUR_MASK_AT)[0]
        kinds = [bit for bit in range(64) if mask >> bit & 1]
        pointers = self.array(at + BEHAVIOURS_AT, 8, self.ptr)
        if len(pointers) != len(kinds):
            raise ValueError('particle rule at %#x: %d behaviours for %d mask bits' % (at, len(pointers), len(kinds)))
        out = []
        for kind, behaviour in zip(kinds, pointers):
            if kind not in BEHAVIOURS:
                raise ValueError('behaviour type %d is not registered' % kind)
            name, offsets = BEHAVIOURS[kind]
            out.append({'type': name, 'properties': [self.keyframe_property(behaviour + o) for o in offsets],
                        'members': self.members(name, behaviour)})
        return out

    def members(self, cls, at):
        """Every reflected member of a behaviour: keyframe properties as such, scalars as values, other types
        (strings, arrays, enums, bitsets, small structs) as raw bytes up to the next member."""
        size, fields = self.schema[cls]
        out = {}
        for i, (offset, kind, label) in enumerate(fields):
            end = fields[i + 1][0] if i + 1 < len(fields) else size
            if kind == KEYFRAME_TYPE and end - offset >= KEYFRAME_BYTES:
                continue    # already returned under 'properties'
            fmt = MEMBER_FORMATS.get(kind)
            if fmt:
                value = struct.unpack_from(fmt, self.data, at + offset)
                out[label] = value[0] if len(value) == 1 else value
            else:
                out[label] = self.data[at + offset:at + end]
        return out

    def particle_rule(self, at):
        for o in (0x18 + 0x50, 0x88 + 0x50, 0xF8 + 0x50, 0x1B8, 0x3C0, 0x3D0):
            self.ptr(at + o)
        self.array(at + 0x1C0, 88, lambda i: self.ptr(i + 0x40))
        self.array(at + 0x3B0, 32, lambda i: (self.ptr(i), self.ptr(i + 8)))
        return {'name': self.cstr(at + 0x178), 'behaviours': self.behaviours(at), 'texture': self.ptr(at + 0x1B8)}

    def asset(self):
        return {'name': self.cstr(0x10),
                'effect_rules': [self.effect_rule(p) for p in self.dictionary(0x28)],
                'emitter_rules': [self.emitter_rule(p) for p in self.dictionary(0x30)],
                'particle_rules': [self.particle_rule(p) for p in self.dictionary(0x38)]}


def read_ptfx(data, system_size):
    reader = Reader(data, system_size)
    return reader.asset(), reader.keyframes


def load_property_names(path=PROPERTY_NAMES):
    """{property id: name} (joaat of e.g. 'ptxu_Colour:m_emissiveIntensityKFP'); names verified against the
    ids in the game's particle assets."""
    if not os.path.exists(path):
        return {}
    with open(path) as source:
        return {int(h, 16): name for h, name in (line.rstrip('\n').split('\t', 1) for line in source)}
