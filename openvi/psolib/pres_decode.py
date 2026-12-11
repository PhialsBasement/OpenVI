"""Decode a GTA VI parsed resource ('0DRP' tag; rpf9_content type pres.v<N>) into a JSON tree.

A parsed resource is a PSO laid out as a resource: instead of PSIN/LSCH/LENM sections, a header holds
pointers (virtual base 0x50000000) to the same tables. Members, values and block | offset << 20
references are exactly as in PSO, so decoding is pso_decode.Pso's.
Header: +0x20 the root's block number (1-based; equal to the one unreferenced struct block in all 400
vehicle_metadata members checked), +0x28 struct defs, +0x30 enum defs, +0x38 data blocks; their counts
are u16 at +0x48, +0x4a, +0x4c. The first struct def has no instance.

usage: pres_decode.py FILE [names.json]
"""
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pso_decode import Pso  # noqa: E402

VIRTUAL_BASE = 0x50000000   # system part
GRAPHICS_BASE = 0x60000000  # graphics part, stored after the system part
TAG, TAG_OFFSET = b'0DRP', 0x10
ROOT_BLOCK, STRUCTS_PTR, ENUMS_PTR, BLOCKS_PTR, COUNTS = 0x20, 0x28, 0x30, 0x38, 0x48
STRUCT_DEF, ENUM_DEF, BLOCK_DEF, MEMBER, ENUM_VALUE = 32, 24, 16, 16, 16


class ParsedResource(Pso):
    def __init__(self, data, names=None, system_size=None):
        """system_size: bytes of the system part (RPF9 resource location record); needed for graphics data."""
        if data[TAG_OFFSET:TAG_OFFSET + 4] != TAG:
            raise ValueError('not a parsed resource (no 0DRP tag)')
        self.data, self.names, self.int14 = data, names or {}, False
        self.system_size = system_size
        struct_count, enum_count, block_count = struct.unpack_from('<3H', data, COUNTS)
        structs = self._structs(struct_count)
        if not structs:
            raise ValueError('parsed resource has no struct definitions')
        self.structs = {s['name']: s for s in structs}
        self.root_type = structs[0]['name']
        self.enums = self._enums(enum_count)
        self.blocks = self._blocks(block_count)
        self.visiting, self.referenced = set(), set()

    def root_block(self):
        """The root's block (header +0x20, 1-based)."""
        number = struct.unpack_from('<I', self.data, ROOT_BLOCK)[0]
        if not 1 <= number <= len(self.blocks):
            raise ValueError('root block %d out of range (%d blocks)' % (number, len(self.blocks)))
        return self.blocks[number - 1]

    def root(self):
        block = self.root_block()
        return self.struct_at(block['type'], block['pos'])

    def _position(self, address, size=0):
        """File position of a virtual address; raises on anything outside the file.
        System addresses (0x5...) index the file; graphics addresses (0x6...) start after the system part.
        An empty table (size 0) may have a null pointer."""
        if not address and not size:
            return 0
        if address >= GRAPHICS_BASE:
            if self.system_size is None:
                raise ValueError(f'graphics address {address:#x} but the system size is unknown')
            pos = self.system_size + address - GRAPHICS_BASE
        else:
            pos = address - VIRTUAL_BASE
        if not 0 <= pos <= len(self.data) - size:
            raise ValueError(f'address {address:#x} outside the resource')
        return pos

    def _pointer_at(self, offset, size=0):
        return self._position(struct.unpack_from('<Q', self.data, offset)[0], size)

    def _structs(self, count):
        table = self._pointer_at(STRUCTS_PTR, count * STRUCT_DEF)
        out = []
        for i in range(count):
            name, sig, flags, _, members, size, _, member_count = struct.unpack_from(
                '<IIIIQIHH', self.data, table + i * STRUCT_DEF)
            start = self._position(members, member_count * MEMBER)
            out.append({'name': name, 'sig': sig, 'flags': flags, 'size': size, 'count': member_count,
                        'members': [self.data[start + k * MEMBER:start + (k + 1) * MEMBER]
                                    for k in range(member_count)]})
        return out

    def _enums(self, count):
        """{enum hash: {value: name hash}}; a value entry is {u64 value, u32 name hash, pad} as in PSIN."""
        table = self._pointer_at(ENUMS_PTR, count * ENUM_DEF)
        out = {}
        for i in range(count):
            name, _sig, values, value_count = struct.unpack_from('<IIQQ', self.data, table + i * ENUM_DEF)
            start = self._position(values, value_count * ENUM_VALUE)
            pairs = [struct.unpack_from('<QI', self.data, start + k * ENUM_VALUE) for k in range(value_count)]
            out[name] = dict(pairs)
        return out

    def _blocks(self, count):
        """Data blocks in table order; PSO references number them from 1."""
        table = self._pointer_at(BLOCKS_PTR, count * BLOCK_DEF)
        out = []
        for i in range(count):
            btype, size, address = struct.unpack_from('<IIQ', self.data, table + i * BLOCK_DEF)
            out.append({'type': btype, 'size': size, 'pos': self._position(address, size)})
        return out



def main(path, names_path=None):
    names = {}
    if names_path and os.path.exists(names_path):
        raw = json.load(open(names_path))
        names = {k: (v['name'] if isinstance(v, dict) else v) for k, v in raw.items()}
    print(json.dumps(ParsedResource(open(path, 'rb').read(), names).root(), indent=1))


if __name__ == '__main__':
    main(*sys.argv[1:3])
