"""Decode GTA VI files in the GTA V PSO dialect (PSIN + PMAP + PSCH + PSIG + STNS + CHKS, big-endian).

62 game files use it (data, anim, packs). Layouts were read from those files:
- PMAP: u32 root block (1-based), u32, u16 block count, then 16-byte entries {type, PSIN offset, 0, length}.
- PSCH: u32 count, {hash, offset} index; a struct is {u8 0, u8, u16 members, u32 size, u32}, then 12-byte
  members {hash, u8 type, u8 subtype, u16 offset, u32 refkey}; an enum is {u8 1, u8, u16 count} + 16-byte
  values {u32 name hash, u32 0, s64 value}.
- Pointer: u32 block (low 20 bits, 1-based) | offset << 20.
Unrecognised type/subtype pairs decode as {"type", "sub", "raw"} so a census can find them.

usage: pso_v.py FILE [names.json]
"""
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pso6  # noqa: E402
from pso_decode import Pso  # noqa: E402  (pairs_to_map)

SPEC_MARKER = 0x100
REF_BLOCK_BITS = 20
STRUCT_HEADER, MEMBER_SIZE, ENUM_VALUE = 12, 12, 16  # enum value: {u32 name hash, u32 0, s64 value}
GROUP_WIDTH, EMPTY_SLOT_BIT = 16, 0x80
SCALARS = {  # (type, subtype or None for any) -> (big-endian format, label)
    0x00: ('>B', 'bool'), 0x01: ('>b', 's8'), 0x02: ('>B', 'u8'), 0x03: ('>h', 's16'), 0x04: ('>H', 'u16'),
    0x05: ('>i', 's32'), 0x06: ('>I', 'u32'), 0x07: ('>f', 'float'), 0x08: ('>2f', 'vec2'),
    0x09: ('>3f', 'vec3'), 0x0A: ('>4f', 'vec4'), 0x13: ('>4f', 'vec4?'), 0x14: ('>3f', 'vec3a'),
    0x24: ('>4f', 'quat?'),
}
FLAG_FORMATS = {0: '>I', 1: '>H', 2: '>B'}
HASH_STRING_SUBTYPES = (7, 8, 0x0A)   # 32-bit hash
HASH64_STRING_SUBTYPE = 0x0E          # 64-bit hash
STRING_SIZES = {2: 8, 3: 16, HASH64_STRING_SUBTYPE: 8}  # others: 4
STRUCT_POINTER_SUBTYPES = (3, 4)      # {u32 pointer, pad}


class VPso:
    def __init__(self, data, names=None):
        secs = pso6.sections(data)
        if not {'PSIN', 'PMAP', 'PSCH'} <= secs.keys():
            raise ValueError('not a V-dialect PSO (needs PSIN, PMAP, PSCH)')
        self.data, self.names = data, names or {}
        self.root_block, self.blocks = self._pmap(*secs['PMAP'])
        self.structs, self.enums = self._psch(*secs['PSCH'])
        self.visiting = set()  # (struct type, position) on the current decode path (cycle guard)

    def _pmap(self, off, _size):
        root, _, count = struct.unpack_from('>IIH', self.data, off + 8)
        blocks = []
        for i in range(count):
            btype, pos, _, length = struct.unpack_from('>IIII', self.data, off + 24 + 16 * i)
            blocks.append({'type': btype, 'pos': pos, 'size': length})
        return root, blocks

    def _psch(self, off, _size):
        count = struct.unpack_from('>I', self.data, off + 8)[0]
        structs, enums = {}, {}
        for i in range(count):
            name, rel = struct.unpack_from('>II', self.data, off + 12 + 8 * i)
            pos = off + rel
            kind, _, n = struct.unpack_from('>BBH', self.data, pos)
            if kind == 0:
                size = struct.unpack_from('>I', self.data, pos + 4)[0]
                members = [struct.unpack_from('>IBBHI', self.data, pos + STRUCT_HEADER + MEMBER_SIZE * k)
                           for k in range(n)]
                structs[name] = {'size': size, 'members': members}
            else:
                values = [struct.unpack_from('>Ixxxxq', self.data, pos + 4 + ENUM_VALUE * k) for k in range(n)]
                enums[name] = {value: value_name for value_name, value in values}
        return structs, enums

    def name(self, h):
        return self.names.get(hex(h), hex(h))

    def position(self, pointer):
        """File position of a pointer, or None for null / out of range."""
        block, offset = pointer & ((1 << REF_BLOCK_BITS) - 1), pointer >> REF_BLOCK_BITS
        if not block or block > len(self.blocks) or offset >= self.blocks[block - 1]['size']:
            return None
        return self.blocks[block - 1]['pos'] + offset

    def block_type(self, pointer):
        return self.blocks[(pointer & ((1 << REF_BLOCK_BITS) - 1)) - 1]['type']

    def pointer_target(self, pointer):
        """(struct type, position) a struct pointer refers to, or None. Pointers may address an embedded
        struct member (seen: offset 0x68 + k * 0x118 in a block of 0x118-byte structs), so the type is
        found by descending into embedded members until the offset is a struct start."""
        pos = self.position(pointer)
        if pos is None:
            return None
        stype = self.block_type(pointer)
        offset = (pointer >> REF_BLOCK_BITS) % self.structs[stype]['size'] if stype in self.structs else 0
        while offset and stype in self.structs:
            inner = [m for m in self.structs[stype]['members']
                     if m[0] != SPEC_MARKER and m[1] == 0x0C and m[2] == 0 and m[3] <= offset
                     and m[4] in self.structs and offset < m[3] + self.structs[m[4]]['size']]
            if not inner:
                return None
            member = max(inner, key=lambda m: m[3])
            stype, offset = member[4], offset - member[3]
        return stype, pos

    def root(self):
        block = self.blocks[self.root_block - 1]
        return self.struct_at(block['type'], block['pos'])

    def struct_at(self, stype, pos):
        sdef = self.structs.get(stype)
        if sdef is None:
            return {'type': hex(stype), 'raw': 'unknown struct'}
        if (stype, pos) in self.visiting:
            return {'_ref': f'{self.name(stype)}@{pos:#x}'}
        self.visiting.add((stype, pos))
        try:
            out = {'_type': self.name(stype)}
            for member in sdef['members']:
                if member[0] == SPEC_MARKER:
                    continue
                out[self.name(member[0])] = self.value(member, sdef['members'], pos + member[3])
            return out
        finally:
            self.visiting.discard((stype, pos))

    def value(self, member, members, pos):
        _, mtype, sub, _, refkey = member
        decoder = DECODERS.get(mtype)
        if decoder is not None:
            result = decoder(self, sub, refkey, members, pos)
            if result is not NotImplemented:
                return result
        elif mtype in SCALARS:
            fmt, _ = SCALARS[mtype]
            values = struct.unpack_from(fmt, self.data, pos)
            return values[0] if len(values) == 1 else [round(v, 6) for v in values]
        return {'type': hex(mtype), 'sub': sub, 'raw': self.data[pos:pos + 16].hex()}

    def element_size(self, member):
        mtype, sub, refkey = member[1], member[2], member[4]
        if mtype == 0x0C:
            return self.structs[refkey]['size'] if sub == 0 and refkey in self.structs else 8
        if mtype in SCALARS:
            return struct.calcsize(SCALARS[mtype][0])
        if mtype == 0x0B:
            return STRING_SIZES.get(sub, 4)
        if mtype == 0x0E:
            return 4
        return None

    def elements(self, start, count, member, members):
        size = self.element_size(member)
        if start is None or not count:
            return []
        if not size:
            return {'type': hex(member[1]), 'sub': member[2], 'raw': 'array of unknown element size', 'count': count}
        return [self.value(member, members, start + i * size) for i in range(count)]

    def spec_pairs(self, start, count, key, value, members):
        """Map pairs laid out from the key/value specs: value aligned to its size (8 or 4)."""
        key_size, value_size = self.element_size(key), self.element_size(value)
        if not key_size or not value_size:
            return {'type': 'map', 'raw': 'pair of unknown size', 'count': count}
        align = 8 if value_size >= 8 else 4
        value_at = -(-key_size // align) * align
        pair_size = -(-(value_at + value_size) // align) * align
        out = {}
        for i in range(count):
            at = start + i * pair_size
            out[str(self.value(key, members, at))] = self.value(value, members, at + value_at)
        return out

    # --- type decoders (return NotImplemented for an unknown subtype) ---

    def string(self, sub, refkey, members, pos):
        if sub in HASH_STRING_SUBTYPES:
            return self.name(struct.unpack_from('>I', self.data, pos)[0])
        if sub == HASH64_STRING_SUBTYPE:
            return hex(struct.unpack_from('>Q', self.data, pos)[0])
        if sub in (2, 3):
            start = self.position(struct.unpack_from('>I', self.data, pos)[0])
            if start is None:
                return None
            if sub == 3:
                length = struct.unpack_from('>H', self.data, pos + 8)[0]
                return self.data[start:start + length].decode('utf-8', 'replace')
            end = self.data.find(b'\0', start)
            return self.data[start:end].decode('utf-8', 'replace')
        return NotImplemented

    def structure(self, sub, refkey, members, pos):
        if sub == 0:
            return self.struct_at(refkey, pos)
        if sub in STRUCT_POINTER_SUBTYPES:
            pointer = struct.unpack_from('>I', self.data, pos)[0]
            target = self.pointer_target(pointer)
            if target is not None:
                return self.struct_at(*target)
            return self.field_reference(pointer) if pointer else None
        return NotImplemented

    def field_reference(self, pointer):
        """A pointer into the middle of an object (not a struct start): kept as a reference, not decoded.
        Seen: an array of pointers to +0x20 (a flags field) of consecutive 0x158-byte structs."""
        block = pointer & ((1 << REF_BLOCK_BITS) - 1)
        if not block or block > len(self.blocks):
            return {'_ptr': hex(pointer), '_ref': 'invalid block'}
        btype, offset = self.blocks[block - 1]['type'], pointer >> REF_BLOCK_BITS
        size = self.structs.get(btype, {}).get('size')
        if not size:
            return {'_ptr': hex(pointer), '_ref': f'{self.name(btype)}+{offset:#x}'}
        index, inside = divmod(offset, size)
        members = [m for m in self.structs[btype]['members'] if m[0] != SPEC_MARKER and m[3] <= inside]
        member = max(members, key=lambda m: m[3]) if members else None
        return {'_ptr': hex(pointer), '_ref': f'{self.name(btype)}[{index}]+{inside:#x}',
                '_member': self.name(member[0]) if member and member[3] == inside else None}

    def array(self, sub, refkey, members, pos):
        if sub == 0:
            pointer, count = struct.unpack_from('>IxxxxH', self.data, pos)
            return self.elements(self.position(pointer), count, members[refkey], members)
        if sub == 0x0A:
            count, _cap, pointer = struct.unpack_from('>III', self.data, pos)
            return self.elements(self.position(pointer), count, members[refkey], members)
        if sub in (1, 4):
            return self.elements(pos, refkey >> 16, members[refkey & 0xFFFF], members)
        return NotImplemented

    def enum(self, sub, refkey, members, pos):
        value = struct.unpack_from('>i', self.data, pos)[0]
        names = self.enums.get(refkey, {})
        return self.name(names[value]) if value in names else value

    def flags(self, sub, refkey, members, pos):
        if sub == 4:
            bits = refkey >> 16
            words = (bits + 31) // 32
            raw = struct.unpack_from(f'>{words}I', self.data, pos)
            return [i for i in range(bits) if raw[i // 32] >> (i % 32) & 1]
        if sub in FLAG_FORMATS:
            return struct.unpack_from(FLAG_FORMATS[sub], self.data, pos)[0]
        return NotImplemented

    def map(self, sub, refkey, members, pos):
        if sub == 1:
            pointer, count = struct.unpack_from('>IxxxxH', self.data, pos + 8)
            start = self.position(pointer)
            if start is None:
                return {}
            pair = self.block_type(pointer)
            if pair in self.structs:
                size = self.structs[pair]['size']
                return Pso.pairs_to_map([self.struct_at(pair, start + i * size) for i in range(count)])
            return self.spec_pairs(start, count, members[refkey >> 16], members[refkey & 0xFFFF], members)
        if sub == 3:
            groups, count, pointer = struct.unpack_from('>III', self.data, pos)
            start = self.position(pointer)
            if start is None:
                return {}
            pair = self.block_type(pointer)
            slot = self.structs[pair]['size']
            group_size = GROUP_WIDTH + GROUP_WIDTH * slot
            entries = [self.struct_at(pair, start + g * group_size + GROUP_WIDTH + i * slot)
                       for g in range(groups) for i in range(GROUP_WIDTH)
                       if not self.data[start + g * group_size + i] & EMPTY_SLOT_BIT]
            if len(entries) != count:
                return {'type': 'map count mismatch', 'expected': count, 'found': len(entries)}
            return Pso.pairs_to_map(entries)
        return NotImplemented


DECODERS = {0x0B: VPso.string, 0x0C: VPso.structure, 0x0D: VPso.array, 0x0E: VPso.enum,
            0x0F: VPso.flags, 0x10: VPso.map}


def main(path, names_path=None):
    names = json.load(open(names_path)) if names_path and os.path.exists(names_path) else {}
    print(json.dumps(VPso(open(path, 'rb').read(), names).root(), indent=1))


if __name__ == '__main__':
    main(*sys.argv[1:3])
