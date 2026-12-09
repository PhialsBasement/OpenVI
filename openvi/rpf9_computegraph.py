"""Compute graphs (RPF9 resource version 95, ComputeGraphStore), from the title's interpreter.

Root (placement 0x141FCA920): +0x10 u32, +0x14 u32 program bytes, +0x18 program pointer; +0x20..+0x2f are
filled at run time. +0x30..+0x5f are plain fields read by the scheduler (sub_1406EAE90, sub_1406EAD40).
The paired constants (v114, same name hash; same 64-bit id at graph +0x48 and constants +0x20) are fetched
together by sub_1406EAC40.

The program is an fp16 tensor instruction stream run by sub_141055E90: byte +0 opcode (0 ends the
program), byte +1 a scheduling level (sub_144E89160); lengths come from sub_144E892F0. An operand word is
(byte offset << 3) | base. Destination and source bases index one frame array three slots apart, filled by
sub_141055E90 from its caller sub_141055530.
"""
import struct

from rpf9_model import Resource

PROGRAM_SIZE_AT, PROGRAM_AT = 0x14, 0x18
ROOT_FIELDS = {'state_bytes': 0x30, 'scratch_bytes': 0x34, 'id': 0x48}

SOURCE_BASES = ('node_input', 'graph_input', 'constants', 'scratch', 'state', 'output', 'scratch', 'state')
DESTINATION_BASES = ('scratch', 'state', 'output', 'scratch', 'state', 'output', 'constants?', 'scratch?')

# Field kinds: d destination operand, s source operand, u u32, h u16, b u8, f f32, uN/hN arrays.
UNARY = (('d', 4), ('s', 8), ('u', 12, 'count'))
BINARY = (('d', 4), ('s', 8), ('s', 12), ('u', 16, 'count'))
MASKED = (('d', 4), ('s', 8), ('s', 12), ('s', 16, 'mask'), ('u', 20, 'count'))
BROADCAST = (('d', 4), ('s', 8), ('s', 12), ('u4', 16, 'a_strides'), ('u4', 32, 'b_strides'), ('h4', 48, 'dims'),
             ('h', 56, 'inner'), ('b', 58, 'scalar_side'))
REDUCE = (('d', 4), ('s', 8), ('u', 12, 'length'), ('u', 16, 'outer'), ('u', 20, 'outer_stride'),
          ('u', 24, 'element_stride'))
RANGE = (('d', 4), ('s', 8), ('u', 12, 'count'), ('f', 16, 'low'), ('f', 20, 'high'))
MATMUL_SHAPE = (('u', 0, 'm'), ('u', 4, 'k'), ('u', 8, 'n'), ('u', 12, 'rank'), ('u', 16, 'batches'),
                ('u3', 20, 'batch_dims'), ('u3', 32, 'a_dims'), ('u3', 44, 'a_strides'), ('u3', 56, 'b_dims'),
                ('u3', 68, 'b_strides'))


def shifted(fields, by):
    return tuple((kind, at + by, *rest) for kind, at, *rest in fields)


CONV = (('u4', 0, 'input_dims'), ('u4', 16, 'output_dims'), ('u2', 32, 'kernel'), ('u2', 40, 'padding'),
        ('u2', 48, 'stride'), ('u', 56, 'group_a'), ('u', 60, 'group_b'), ('u', 64, 'flag'))

OPCODES = {
    1: ('zero', (('d', 4), ('u', 12, 'count'))),
    2: ('square', UNARY), 3: ('exp', UNARY), 4: ('sqrt', UNARY), 5: ('scale_bias_2x_minus_1', UNARY),
    6: ('sigmoid', UNARY), 7: ('tanh', UNARY), 8: ('relu', UNARY),
    9: ('leaky_relu', UNARY + (('f', 16, 'slope'),)), 0xA: ('silu', UNARY),
    0xB: ('clamp', RANGE), 0xC: ('quantize_u8', RANGE), 0xD: ('quantize_u16', RANGE),
    0xE: ('top_k_u8', (('d', 4), ('s', 8), ('d', 12, 'histogram'), ('u', 16, 'count'), ('b', 20, 'k'),
                       ('b', 21, 'floor'))),
    0xF: ('top_k_u16', (('d', 4), ('s', 8), ('d', 12, 'histogram'), ('u', 16, 'count'), ('h', 20, 'k'),
                        ('h', 22, 'floor'))),
    0x10: ('gather', (('d', 4), ('s', 8), ('s', 12, 'indices'), ('u', 16, 'count'))),
    0x11: ('add', BINARY), 0x12: ('sub', BINARY), 0x13: ('mul', BINARY), 0x14: ('div', BINARY),
    0x15: ('masked_add', MASKED), 0x16: ('masked_sub', MASKED), 0x17: ('masked_mul', MASKED),
    0x18: ('masked_div', MASKED),
    0x19: ('broadcast_add', BROADCAST), 0x1A: ('broadcast_sub', BROADCAST), 0x1B: ('broadcast_mul', BROADCAST),
    0x1C: ('broadcast_div', BROADCAST), 0x1D: ('broadcast_less', BROADCAST),
    0x1E: ('broadcast_greater', BROADCAST),
    0x1F: ('trap', ()),
    0x20: ('reduce_sum', REDUCE), 0x21: ('reduce_product', REDUCE), 0x22: ('reduce_l2', REDUCE),
    0x23: ('reduce_max', REDUCE), 0x24: ('reduce_min', REDUCE), 0x25: ('reduce_mean', REDUCE),
    0x26: ('reduce_variance', REDUCE), 0x27: ('reduce_std', REDUCE), 0x28: ('reduce_argmax', REDUCE),
    0x29: ('reduce_argmin', REDUCE),
    0x2A: ('dot', BINARY),
    0x2B: ('dot_plus', (('d', 4), ('s', 8, 'initial'), ('s', 12), ('s', 16), ('u', 20, 'count'))),
    0x2C: ('sparse_dot', (('d', 4), ('s', 8), ('s', 12, 'indices'), ('s', 16), ('u', 20, 'count'))),
    0x2D: ('sparse_dot_plus', (('d', 4), ('s', 8, 'initial'), ('s', 12), ('s', 16, 'indices'), ('s', 20),
                               ('u', 24, 'count'))),
    0x2E: ('matmul', (('d', 4), ('s', 8), ('s', 12)) + shifted(MATMUL_SHAPE, 16)),
    0x2F: ('matmul_permuted_b', (('d', 4), ('s', 8), ('s', 12)) + shifted(MATMUL_SHAPE, 16) +
           (('u5', 96, 'b_permutation'), ('u5', 116, 'b_shape'), ('u5', 136, 'b_strides'))),
    0x30: ('gemm', (('d', 4), ('s', 8, 'c'), ('s', 12), ('s', 16)) + shifted(MATMUL_SHAPE, 20)),
    0x31: ('matmul_gathered_a', (('d', 4), ('s', 8), ('s', 12, 'indices'), ('s', 16), ('u', 20, 'm'),
                                 ('u', 24, 'k'), ('u', 28, 'n'))),
    0x32: ('gemm_gathered_a', (('d', 4), ('s', 8, 'c'), ('s', 12), ('s', 16, 'indices'), ('s', 20),
                               ('u', 24, 'm'), ('u', 28, 'k'), ('u', 32, 'n'))),
    0x33: ('squared_distance', (('d', 4), ('s', 8), ('s', 12), ('u', 16, 'm'), ('u', 20, 'k'), ('u', 24, 'n'))),
    0x34: ('squared_distance_gathered_a', (('d', 4), ('s', 8), ('s', 12, 'indices'), ('s', 16), ('u', 20, 'm'),
                                           ('u', 24, 'k'), ('u', 28, 'n'))),
    0x35: ('concat', None),
    0x36: ('transpose', (('d', 4), ('s', 8), ('u', 12, 'count'), ('u', 96, 'rank'), ('u5', 100, 'dims'),
                         ('u5', 120, 'permutation'), ('u5', 140, 'strides'))),
    0x39: ('copy', UNARY),
    0x3B: ('strided_copy', (('d', 4), ('s', 8), ('u', 12, 'rank'), ('u5', 16, 'a'), ('u5', 36, 'b'),
                            ('u5', 56, 'c'), ('u5', 76, 'd'))),
    0x3C: ('gather_axis', (('d', 4), ('s', 8), ('s', 12, 'indices'), ('u', 16, 'rank'), ('u5', 20, 'data_dims'),
                           ('u', 40, 'axis'), ('u5', 44, 'index_dims'), ('u', 64, 'index_rank'),
                           ('u5', 68, 'output_dims'), ('u', 88, 'output_rank'), ('u', 92, 'count'),
                           ('u', 96, 'inner'))),
    0x3D: ('scatter', (('d', 4), ('s', 8), ('s', 12, 'indices'), ('s', 16, 'values'), ('u', 20, 'rank'),
                       ('u5', 24, 'dims'), ('u', 44, 'axis'), ('u5', 48, 'index_dims'), ('u', 68, 'index_rank'),
                       ('u', 72, 'count'), ('u', 76, 'total'))),
    0x3E: ('conv2d', (('d', 4), ('s', 8), ('s', 12, 'weights')) + shifted(CONV, 16)),
    0x3F: ('conv_transpose2d', (('d', 4), ('s', 8), ('s', 12, 'weights')) + shifted(CONV, 16)),
    0x40: ('conv2d_bias', (('d', 4), ('s', 8), ('s', 12, 'weights'), ('s', 16, 'bias')) + shifted(CONV, 20)),
    0x41: ('conv_transpose2d_bias', (('d', 4), ('s', 8), ('s', 12, 'weights'), ('s', 16, 'bias')) +
           shifted(CONV, 20)),
    0x43: ('copy_range', (('d', 4), ('s', 8), ('u', 12, 'to'), ('u', 16, 'from'), ('u', 20, 'count'))),
    0x44: ('add_range', (('d', 4), ('s', 8), ('u', 12, 'to'), ('u', 16, 'from'), ('u', 20, 'count'))),
    0x45: ('weighted_sum', None), 0x46: ('base_plus_weighted_sum', None),
    0x47: ('less', BINARY), 0x48: ('greater', BINARY), 0x49: ('and', BINARY), 0x4A: ('or', BINARY),
    0x4B: ('not', UNARY),
    0x4C: ('range_masked_sum', (('d', 4), ('s', 8), ('s', 12, 'low'), ('s', 16, 'high'), ('u', 20, 'count'))),
    0x4D: ('gathered_product', (('d', 4), ('s', 8), ('s', 12, 'indices'), ('u', 16, 'count'))),
    0x4E: ('expression', (('d', 4), ('s', 8, 'a'), ('s', 12, 'b'), ('s', 16, 'program'), ('d', 20, 'work'))),
    0x5A: ('batched_range_masked_sum', (('d', 4), ('s', 12), ('s', 16), ('s', 20), ('s', 24), ('s', 28),
                                        ('s', 32), ('s', 36), ('u', 40, 'batches'))),
    0x5B: ('batched_gather', (('d', 4), ('s', 8, 'offsets'), ('s', 12), ('s', 20), ('s', 24), ('s', 28, 'counts'),
                              ('u', 32, 'batches'))),
    0x5C: ('batched_gathered_product', (('d', 4), ('s', 8, 'offsets'), ('s', 12), ('s', 20), ('s', 24),
                                        ('s', 28, 'counts'), ('u', 32, 'batches'))),
}
# 0x4F..0x60 run through the same handlers as these opcodes.
for alias, original in ((0x4F, 2), (0x50, 3), (0x51, 4), (0x52, 5), (0x53, 6), (0x54, 8), (0x55, 9), (0x56, 0xA),
                        (0x57, 0xB), (0x58, 0xC), (0x59, 0xD), (0x5D, 0x11), (0x5E, 0x12), (0x5F, 0x13),
                        (0x60, 0x14)):
    OPCODES[alias] = OPCODES[original]

FIXED_LENGTHS = {}
for _ops, _n in (((1, 2, 3, 4, 5, 6, 7, 8, 0xA, 0x39, 0x4B, 0x4F, 0x50, 0x51, 0x52, 0x53, 0x54, 0x56), 16),
                 ((9, 0x10, 0x11, 0x12, 0x13, 0x14, 0x2A, 0x47, 0x48, 0x49, 0x4A, 0x4D, 0x55, 0x5D, 0x5E, 0x5F,
                   0x60), 20),
                 ((0xB, 0xC, 0xD, 0xE, 0xF, 0x15, 0x16, 0x17, 0x18, 0x2B, 0x2C, 0x43, 0x44, 0x4C, 0x4E, 0x57, 0x58,
                   0x59), 24),
                 ((0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E), 60), ((0x1F,), 104),
                 ((0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2D), 28),
                 ((0x2E, 0x33, 0x3B), 96), ((0x2F,), 156), ((0x30, 0x31, 0x34, 0x3C), 100),
                 ((0x32, 0x5B, 0x5C), 36), ((0x36,), 160), ((0x3D,), 80), ((0x3E, 0x3F), 84), ((0x40, 0x41), 88),
                 ((0x5A,), 44)):
    for _op in _ops:
        FIXED_LENGTHS[_op] = _n

CONCAT, WEIGHTED = 0x35, (0x45, 0x46)


def u32(data, at):
    return struct.unpack_from('<I', data, at)[0]


def instruction_length(data, at):
    """Bytes of the instruction at `at` (sub_144E892F0), or None for an opcode the title has no length for."""
    op = data[at]
    if op in FIXED_LENGTHS:
        return FIXED_LENGTHS[op]
    if op == CONCAT:
        return 4 * ((u32(data, at + 12) & 0xF) + 2 * data[at + 8]) + 24
    if op in WEIGHTED:
        return 4 * data[at + 8] + 16
    return None


def operand(word, bases):
    return {'base': bases[word & 7], 'offset': word >> 3}


def read_field(data, at, kind):
    if kind in ('d', 's'):
        return operand(u32(data, at), DESTINATION_BASES if kind == 'd' else SOURCE_BASES)
    if kind == 'u':
        return u32(data, at)
    if kind == 'h':
        return struct.unpack_from('<H', data, at)[0]
    if kind == 'b':
        return data[at]
    if kind == 'f':
        return struct.unpack_from('<f', data, at)[0]
    count = int(kind[1:])
    return list(struct.unpack_from('<%d%s' % (count, 'I' if kind[0] == 'u' else 'H'), data, at))


def variable_operands(data, at, op):
    count = data[at + 8]
    if op == CONCAT:
        sources = [operand(u32(data, at + 24 + 4 * i), SOURCE_BASES) for i in range(count)]
        sizes_at = at + 24 + 4 * count
        sizes = [u32(data, sizes_at + 4 * i) for i in range(count + (u32(data, at + 12) & 0xF))]
        return {'out': operand(u32(data, at + 4), DESTINATION_BASES), 'inputs': sources,
                'size_skip': u32(data, at + 12) & 0xF, 'inner': u32(data, at + 16), 'outer': u32(data, at + 20),
                'sizes': sizes}
    sources = [operand(u32(data, at + 16 + 4 * i), SOURCE_BASES) for i in range(count)]
    return {'out': operand(u32(data, at + 4), DESTINATION_BASES), 'count': u32(data, at + 12),
            'inputs': sources[:-1], 'weights': sources[-1] if sources else None}


def decode(data, at):
    op = data[at]
    name, fields = OPCODES[op]
    out = {'at': at, 'op': op, 'name': name, 'level': data[at + 1]}
    if fields is None:
        out.update(variable_operands(data, at, op))
        return out
    unnamed = 0
    for kind, offset, *label in fields:
        key = label[0] if label else ('out' if kind == 'd' else 'in%d' % unnamed)
        unnamed += not label and kind == 's'
        out[key] = read_field(data, at + offset, kind)
    return out


def disassemble(program):
    """Instructions of a program; raises ValueError where the stream does not end exactly."""
    at, instructions = 0, []
    while at < len(program):
        if program[at] == 0:
            return instructions, at
        length = instruction_length(program, at)
        if length is None or at + length > len(program):
            raise ValueError('opcode %#x at %#x has no length or runs past the end' % (program[at], at))
        instructions.append(decode(program, at))
        at += length
    raise ValueError('program has no terminator')


def read_graph(data, system_size):
    res = Resource(data, system_size)
    start, size = res.deref(PROGRAM_AT), u32(data, PROGRAM_SIZE_AT)
    if start is None or start + size > len(data):
        raise ValueError('program pointer or size out of range')
    instructions, end = disassemble(data[start:start + size])
    root = {name: u32(data, at) for name, at in ROOT_FIELDS.items()}
    root['id'] = struct.unpack_from('<Q', data, ROOT_FIELDS['id'])[0]
    return {'root': root, 'instructions': instructions, 'terminator_at': end}


CONSTANTS_BUFFER_AT, CONSTANTS_CPU_AT, CONSTANTS_ID_AT, CONSTANTS_SIZE_AT = 0x10, 0x18, 0x20, 0x28
BUFFER_DATA_AT = 0x18


def read_constants(data, system_size):
    """(64-bit id, constants bytes) of a v114 resource (placement sub_141621460). The bytes are a CPU array
    at +0x18 or the data of the GPU buffer object at +0x10 (sub_144EC5390); +0x28 is their size either way."""
    res = Resource(data, system_size)
    size = u32(data, CONSTANTS_SIZE_AT)
    start = res.deref(CONSTANTS_CPU_AT)
    if start is None:
        buffer = res.deref(CONSTANTS_BUFFER_AT)
        start = res.deref(buffer + BUFFER_DATA_AT) if buffer is not None else None
    if start is None or start + size > len(data):
        raise ValueError('constants data out of range')
    return struct.unpack_from('<Q', data, CONSTANTS_ID_AT)[0], data[start:start + size]


# Embedded expression program of opcode 0x4E (sub_143EF2230); arity per sub-op from sub_143EF2540.
EXPRESSION_OPS = {2: ('output', 0), 3: ('add', 2), 4: ('sub', 2), 5: ('mul', 2), 6: ('div', 2), 7: ('abs', 1),
                  8: ('neg', 1), 9: ('min', 2), 10: ('max', 2), 11: ('sin', 1), 12: ('cos', 1), 13: ('tan', 1),
                  14: ('sqrt', 1)}
EXPRESSION_LANES, EXPRESSION_CURSORS_AT = 32, 8


def read_expression(words):
    """Decode a 0x4E program given as a list of u16. Work slots: input a at 0, input b at align4(len a)."""
    def u16_at_byte(byte):
        return (words[byte // 2] >> 8 | words[byte // 2 + 1] << 8) & 0xFFFF if byte & 1 else words[byte // 2]

    lanes = []
    for lane in range(EXPRESSION_LANES):
        cursor = words[EXPRESSION_CURSORS_AT + lane]
        levels = words[cursor]
        cursor += 1
        steps = []
        for _ in range(levels):
            groups = words[cursor]
            cursor += 1
            for _ in range(groups):
                cursor = (cursor + 7) & ~7
                kind = words[cursor] & 0xFF
                first, count = u16_at_byte(2 * cursor + 1), u16_at_byte(2 * cursor + 3)
                cursor |= 2
                name, arity = EXPRESSION_OPS.get(kind, ('op%d' % kind, 0))
                if kind == 2:
                    pairs = [(u16_at_byte(2 * (cursor + 2 * i) + 1), u16_at_byte(2 * (cursor + 2 * i) + 3))
                             for i in range(count)]
                    cursor += 2 * count
                    steps.append({'op': name, 'copies': pairs})
                    continue
                args = []
                for _ in range(count):
                    args.append([u16_at_byte(2 * (cursor + j) + 1) for j in range(arity)])
                    cursor += arity
                steps.append({'op': name, 'first_result': first, 'stride': 4, 'arguments': args})
            cursor += 1 if groups else 0
        lanes.append(steps)
    return {'a_count': words[0], 'b_count': words[1], 'lanes': lanes}
