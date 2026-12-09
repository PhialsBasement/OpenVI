"""Small animation stores, from each store's placement code (RPF9 resource versions 69, 77, 86, 109).

  86 FrameFilterStore (place 0x14583ED00): a dictionary (+0x20 hashes, +0x30 {ptr, u16 count} of
     pointers) of frame filters, polymorphic on the u32 at +0x10 (registry sub_14157D410). Type 14 (the
     only one shipped; class sub_14157D470): +0x18 name string, +0x0c u32 stored xor 0x55F5B477, +0x28
     {ptr, u16 count} of 48-byte items {u32 bone hash, f32 weight, string +0x08, string +0x18, u32 track
     kind hash +0x28}.
  77 JointLimitDictStore (place 0x145966D80, class sub_141C84AC0): the same dictionary of joint limit sets
     (sub_140AD0810): +0x1c u32 count, +0x20 pointer to count 144-byte items, pointers at +0x30, +0x40,
     +0x50, +0x58 name string. Item: +0x00 quaternion, +0x10 f32 pair (min, max), +0x18 up to 8 f32
     triples, +0x78 u32 triple count, +0x7c u32, +0x80 u32 bone hash.
  109 RigStore (place 0x14591ACC0, class sub_141C2EED0) and 69 PoseMatcherStore (place 0x145AEB570,
     class sub_141D3E5D0): +0x38 name, +0x48 hash map ({buckets, u32 count}, entries {u32 hash, value,
     next}). Rig values (sub_140FB7680): +0x20 {ptr, u16 count} of rig nodes. Pose matcher values
     (sub_141D82F40): +0x18 parent, +0x20 {ptr, u16 count} of pointers, +0x30 pointer, +0x40 name.
A string is 16 bytes: a pointer, unless byte +15 has its top bit set (then the text is stored inline).
"""
import struct

from rpf9_model import Resource

FILTER_TYPE_AT, FILTER_ITEM_BYTES, FILTER_KEY = 0x10, 48, 0x55F5B477
FILTER_ITEM = struct.Struct('<If')
JOINT_LIMIT_ITEM_BYTES = 144
JOINT_LIMIT_TRIPLES_AT, JOINT_LIMIT_MAX_TRIPLES = 0x18, 8
INLINE_STRING = 0x80
RIG_MAGIC, RIG_CONTAINER_AT = 0x30474952, 0x100   # 'RIG0' at rig block +0x100 (sub_14152CA60)
# Two equivalent chunk tag sets (program, operands, inputs, outputs) tried by sub_14152CA60.
RIG_PROGRAM_TAGS = ((0x99613BEB, 0x10E0742F, 0xB688B77E, 0x2D5FB8D6), (0xE636C3E9, 0xB00F0959, 0x2316833F, 0x7224F987))
RIG_PROGRAM_HEADER, RIG_END = 8, 0xFF
POSE_BONE_BYTES = 16
# File opcode -> operation, from the evaluator's handlers (sub_145141100; registers are f32 slots, a = operand
# register +0, b = +2, c = +4, result in the next operand). 0x84 returns early; the trailing 0xFF word is not run.
RIG_OPCODES = {
    0x20: 'set_scalar', 0x21: 'set_vec3', 0x22: 'set_vec4', 0x23: 'copy_scalar', 0x24: 'copy_vec3',
    0x25: 'copy_vec4', 0x40: 'add', 0x41: 'add_vec3', 0x42: 'multiply_add',          # a + b*c
    0x43: 'multiply_add_vec3',                                                        # a + b*c (vec3, scalar c)
    0x44: 'sub', 0x45: 'sub_vec3', 0x46: 'mul', 0x47: 'scale_vec3', 0x48: 'mul_vec3',
    0x49: 'scale_by_one_plus',                                                        # a * (1 + b*c)
    0x4A: 'scale_vec3_by_one_plus',                                                   # a * (1 + c*b)
    0x4B: 'div_vec3', 0x4C: 'normalize_quat', 0x50: 'rotate_vec3', 0x51: 'quat_mul',  # q0 * q1
    0x52: 'quat_mul_weighted',                                                        # q0 * nlerp(identity, q1, c)
    0x53: 'inverse_rotate_vec3',                                                      # rotate by conj(q)
    0x54: 'quat_conj_mul',                                                            # conj(q0) * q1
    0x55: 'lerp_vec3', 0x56: 'nlerp_quat', 0x57: 'distance',
    0x60: 'direction',                                                                # normalize(b - a), else +x
    0x61: 'quat_from_to',                                                             # shortest arc a -> b
    0x62: 'quat_from_frame',                                                          # aim a->b, up toward c
    0x63: 'axis_angle_quat', 0x68: 'two_bone_ik',
    0x70: 'direction_reader',                                                         # max(0, 1 + k(1 - d.t))
    0x71: 'direction_reader_sqrt',                         # max(0, 1 - k sqrt|2 - sqrt|2 d.t + 2||)
    0x80: 'blend_transforms', 0x81: 'curve_scalar', 0x82: 'curve_vec3', 0x83: 'curve_quat',
    0x84: 'return', 0x85: 'blend_transforms_x8', 0x86: 'set_registers',
}
RIG_SIZE_AT, RIG_COUNT_AT, RIG_OFFSETS_AT = 0x08, 0x10, 0x14


class Reader:
    def __init__(self, data, system_size):
        self.res, self.data = Resource(data, system_size), data

    def u16(self, at):
        return struct.unpack_from('<H', self.data, at)[0]

    def u32(self, at):
        return struct.unpack_from('<I', self.data, at)[0]

    def ptr(self, at):
        return self.res.deref(at)

    def string(self, at):
        if self.data[at + 15] & INLINE_STRING:
            return self.data[at:at + 15].split(b'\0')[0].decode('latin-1')
        text = self.ptr(at)
        return self.data[text:self.data.index(b'\0', text)].decode('latin-1') if text is not None else None

    def pointers(self, at):
        """{ptr, u16 count} of pointers."""
        base, count = self.ptr(at), self.u16(at + 8)
        if base is None:
            return []
        if base + 8 * count > len(self.data):
            raise ValueError('pointer list at %#x runs past the resource' % at)
        return [self.ptr(base + 8 * i) for i in range(count)]

    def dictionary(self):
        self.ptr(0x20)
        return self.pointers(0x30)

    def hash_map(self):
        base, count = self.ptr(0x48), self.u32(0x50)
        values = []
        for i in range(count if base is not None else 0):
            entry = self.ptr(base + 8 * i)
            while entry is not None:
                values.append((self.u32(entry), self.ptr(entry + 8)))
                entry = self.ptr(entry + 0x10)
        return values

    def frame_filter(self, at):
        kind = self.u32(at + FILTER_TYPE_AT)
        if kind != 14:
            raise ValueError('frame filter type %d at %#x is not read' % (kind, at))
        base, count = self.ptr(at + 0x28), self.u16(at + 0x30)
        items = []
        for i in range(count if base is not None else 0):
            item = base + FILTER_ITEM_BYTES * i
            bone, weight = FILTER_ITEM.unpack_from(self.data, item)
            items.append({'bone': bone, 'weight': weight, 'track_kind': self.u32(item + 0x28),
                          'bone_name': self.string(item + 0x08), 'track_name': self.string(item + 0x18)})
        return {'name': self.string(at + 0x18), 'value_0c': self.u32(at + 0x0C) ^ FILTER_KEY, 'items': items}

    def joint_limits(self, at):
        count, base = self.u32(at + 0x1C), self.ptr(at + 0x20)
        if base is not None and base + JOINT_LIMIT_ITEM_BYTES * count > len(self.data):
            raise ValueError('joint limits at %#x run past the resource' % at)
        items = [self.joint_limit(base + JOINT_LIMIT_ITEM_BYTES * i) for i in range(count)] if base is not None else []
        return {'name': self.string(at + 0x58), 'items': items,
                'pointers': [self.ptr(at + o) for o in (0x30, 0x40, 0x50)]}

    def joint_limit(self, at):
        triples = self.u32(at + 0x78)
        if triples > JOINT_LIMIT_MAX_TRIPLES:
            raise ValueError('joint limit at %#x has %d triples' % (at, triples))
        return {'rotation': struct.unpack_from('<4f', self.data, at), 'range': struct.unpack_from('<2f', self.data, at + 0x10),
                'triples': [struct.unpack_from('<3f', self.data, at + JOINT_LIMIT_TRIPLES_AT + 12 * i) for i in range(triples)],
                'value_7c': self.u32(at + 0x7C), 'bone': self.u32(at + 0x80)}

    def rig(self, at):
        block = self.ptr(at + 0x20)
        return {'block_at': block, 'chunks': self.rig_chunks(block) if block is not None else {}}

    def rig_chunks(self, block):
        """{tag hash: payload} of the 'RIG0' chunk container; chunks are {u32 tag, u32 size, payload} and
        tile the container exactly."""
        container = block + RIG_CONTAINER_AT
        if self.u32(container) != RIG_MAGIC:
            raise ValueError('rig block at %#x has no RIG0 container' % block)
        total, count = self.u32(container + RIG_SIZE_AT), self.u32(container + RIG_COUNT_AT)
        offsets = struct.unpack_from('<%dI' % count, self.data, container + RIG_OFFSETS_AT)
        chunks, end = {}, None
        for offset in offsets:
            tag, size = struct.unpack_from('<II', self.data, container + offset)
            if end is not None and offset != end:
                raise ValueError('rig chunks at %#x do not tile' % container)
            chunks[tag] = self.data[container + offset + 8:container + offset + size]
            end = offset + size
        if end is not None and end + RIG_CONTAINER_AT != total:
            raise ValueError('rig chunks at %#x end at %#x, size says %#x' % (container, end, total))
        return chunks

    def rig_program(self, chunks):
        """Decode a rig's expression program (sub_145360920 / evaluator sub_145141100): each u32 is
        {operand byte offset: 24, opcode: 8}; operands live in the operand chunk. Returns (instructions,
        input table, output table) or None when the rig carries no program."""
        for program_tag, operand_tag, input_tag, output_tag in RIG_PROGRAM_TAGS:
            if program_tag in chunks:
                break
        else:
            return None
        program, operands = chunks[program_tag], chunks.get(operand_tag, b'')
        count = struct.unpack_from('<I', program, 0)[0]
        if len(program) != RIG_PROGRAM_HEADER + 4 * (count - 1):
            raise ValueError('rig program size disagrees with its count')
        words = struct.unpack_from('<%dI' % (count - 1), program, RIG_PROGRAM_HEADER)
        instructions = []
        for word in words:
            opcode, offset = word >> 24, word & 0xFFFFFF
            if opcode == RIG_END:
                break
            if opcode not in RIG_OPCODES:
                raise ValueError('rig opcode %#x is not in the title remap table' % opcode)
            if offset >= len(operands):
                raise ValueError('rig operand offset %#x outside the operand chunk' % offset)
            instructions.append({'op': opcode, 'name': RIG_OPCODES[opcode], 'operands_at': offset})
        return {'instructions': instructions, 'inputs': self.rig_table(chunks.get(input_tag)),
                'outputs': self.rig_table(chunks.get(output_tag))}

    @staticmethod
    def rig_table(payload):
        """Rig input/output table: u32 count, then 8-byte entries {u16 kind, u16 index, u32 id}."""
        if payload is None:
            return []
        count = struct.unpack_from('<I', payload, 0)[0]
        return [dict(zip(('kind', 'index', 'id'), struct.unpack_from('<HHI', payload, 4 + 8 * i)))
                for i in range(count)]

    def pose_matcher(self, at):
        """Pose matcher (class sub_141D82F40): +0x20 samples, +0x30 matched bones {u32 bone hash, f32 weight,
        f32 1/weight, pad}, +0x40 name, +0x50 a skeleton (sub_1405364F0, the drawable skeleton layout)."""
        bones = self.array_of(at + 0x30, POSE_BONE_BYTES, lambda i: struct.unpack_from('<I2f', self.data, i))
        samples = [self.pose_sample(p, len(bones)) for p in self.pointers(at + 0x20) if p is not None]
        return {'name': self.string(at + 0x40), 'skeleton_pointer_at': at + 0x50,
                'bones': [{'bone': h, 'weight': w, 'inverse_weight': iw} for h, w, iw in bones], 'samples': samples}

    def pose_sample(self, at, bone_count):
        """48-byte sample (sub_141BD6F80): u32 set hash, u32 clip hash, f32, u32 flags; with flag bit 0, +0x20
        points to features (sub_141A07CB0): {ptr, u16 count} vec4 positions, {ptr, u16 count} f32 weights,
        vec4 min, vec4 max. The features hold two slots of the matched bones."""
        set_hash, clip, value, flags = struct.unpack_from('<IIfI', self.data, at)
        sample = {'set': set_hash, 'clip': clip, 'value': value, 'flags': flags}
        features = self.ptr(at + 0x20) if flags & 1 else None
        if features is None:
            return sample
        positions = self.array_of(features, 16, lambda i: struct.unpack_from('<3f', self.data, i))
        weights = self.array_of(features + 0x10, 4, lambda i: struct.unpack_from('<f', self.data, i)[0])
        if len(positions) != len(weights) or len(positions) % bone_count:
            raise ValueError('pose sample at %#x: %d features for %d bones' % (at, len(positions), bone_count))
        sample.update(positions=positions, weights=weights,
                      box=(struct.unpack_from('<3f', self.data, features + 0x20),
                           struct.unpack_from('<3f', self.data, features + 0x30)))
        return sample

    def array_of(self, at, stride, element):
        base, count = self.ptr(at), self.u16(at + 8)
        if base is None:
            return []
        if base + stride * count > len(self.data):
            raise ValueError('array at %#x runs past the resource' % at)
        return [element(base + stride * i) for i in range(count)]


def read(data, system_size, version):
    reader = Reader(data, system_size)
    if version == 86:
        return [reader.frame_filter(at) for at in reader.dictionary()]
    if version == 77:
        return [reader.joint_limits(at) for at in reader.dictionary()]
    if version == 109:
        return {h: reader.rig(at) for h, at in reader.hash_map()}
    if version == 69:
        return {h: reader.pose_matcher(at) for h, at in reader.hash_map()}
    raise ValueError('version %d is not an animation data store read here' % version)
