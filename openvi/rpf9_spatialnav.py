"""SpatialNav tiles (RPF9 resource version 100, navmeshes archive): a sparse octree of open space per tile.

From the title's SpatialNav store (constructor sub_14257B340, resource class sub_1412E8320) and its
queries (sub_142579510 key -> cell, sub_143A720A0 lookup, sub_14257A120 leaf classes):
  root +0x10 u32 group count, u32 node count, +0x18 groups, +0x20 payloads (u32 per node), +0x28 u32 cube
  size x, y, z, +0x40 f32 origin xyz.
  Group (0x110 bytes): 16 control bytes (0x80 = empty) and 16 slots {u64 key, u64 payload index}; a key is
  found from hash(key): control byte = hash & 0x7f, probing groups from (hash >> 7) & (groups - 1).
  Key: octree location code, a sentinel 1 bit then 3 bits per level from the root; in each triplet bit 1
  is x, bit 0 is y, bit 2 is z, and a clear bit selects the upper half.
  Payload: bit 0 leaf (else an interior node whose children are key << 3 | i), bit 2 blocked, bit 1 and
  bit 8 select the leaf's class, bits 11-14 a height fraction in sixteenths, bits 17-18 n: 2 << n metres
  of extra clearance (none when n is 0).
"""
import struct
from dataclasses import dataclass

import numpy as np

from rpf9_model import Resource

GROUPS_AT, NODES_AT, PAYLOADS_AT, SIZE_AT, ORIGIN_AT = 0x10, 0x14, 0x20, 0x28, 0x40
GROUP_BYTES, SLOTS, EMPTY = 0x110, 16, 0x80
LEAF, SURFACE, BLOCKED, SIDE = 1, 2, 4, 0x100
FRACTION_SHIFT, FRACTION_MASK, FRACTION_STEPS = 11, 0xF, 16
CLEARANCE_SHIFT, CLEARANCE_MASK = 17, 3
MASK64 = (1 << 64) - 1


def key_hash(key):
    """The title's hash of a key (sub_143A720A0)."""
    m = (0xFF51AFD7ED558CCD * (key ^ (key >> 33))) & MASK64
    x = (0xC4CEB9FE1A85EC53 * (m ^ (m >> 33))) & MASK64
    return (x & 0xFFFFFFFF) ^ (x >> 33)


@dataclass
class Tile:
    origin: np.ndarray      # world position of the cube's minimum corner
    size: np.ndarray        # cube size x, y, z in metres
    groups: int             # hash map groups (a power of two)
    nodes: dict             # key -> payload
    placed: dict            # key -> (group, slot) where the file stores it


def read_tile(data, system_size):
    res = Resource(data, system_size)
    groups, count = struct.unpack_from('<II', data, GROUPS_AT)
    if groups & (groups - 1):
        raise ValueError('group count %d is not a power of two' % groups)
    group_at, payload_at = res.deref(0x18), res.deref(PAYLOADS_AT)
    if group_at + groups * GROUP_BYTES > len(data) or payload_at + 4 * count > len(data):
        raise ValueError('octree tables run past the resource')
    payloads = struct.unpack_from('<%dI' % count, data, payload_at)
    nodes, placed = {}, {}
    for g in range(groups):
        base = group_at + g * GROUP_BYTES
        for slot in range(SLOTS):
            if data[base + slot] & EMPTY:
                continue
            key, index = struct.unpack_from('<QQ', data, base + SLOTS + 16 * slot)
            if index >= count:
                raise ValueError('payload index %d >= %d nodes' % (index, count))
            nodes[key], placed[key] = payloads[index], (g, slot)
    if len(nodes) != count:
        raise ValueError('%d keys for %d nodes' % (len(nodes), count))
    return Tile(np.array(struct.unpack_from('<3f', data, ORIGIN_AT)),
                np.array(struct.unpack_from('<3I', data, SIZE_AT), dtype=float), groups, nodes, placed)


def depth(key):
    return (key.bit_length() - 1) // 3


def cell_bounds(tile, key):
    """(minimum, maximum) world corners of a key's cell (sub_142579510)."""
    low, size = np.zeros(3), tile.size.copy()
    for level in range(depth(key) - 1, -1, -1):
        bits = (key >> (3 * level)) & 7
        size /= 2
        for axis, bit in ((0, 2), (1, 1), (2, 4)):
            if not bits & bit:
                low[axis] += size[axis]
    return tile.origin + low, tile.origin + low + size


def leaf_class(payload):
    """The class bit a query filters leaves by (sub_14257A120); 0 for interior nodes and blocked leaves."""
    if not payload & LEAF or payload & BLOCKED:
        return 0
    fraction = payload & (FRACTION_MASK << FRACTION_SHIFT)
    if payload & SURFACE:
        if fraction == FRACTION_MASK << FRACTION_SHIFT:
            return 8
        return 32 if payload & SIDE else 16
    if payload & SIDE:
        return 4 if fraction else 2
    return 1


def height_fraction(payload):
    return ((payload >> FRACTION_SHIFT) & FRACTION_MASK) / FRACTION_STEPS


def clearance(payload):
    """Extra open height above the cell in metres."""
    n = (payload >> CLEARANCE_SHIFT) & CLEARANCE_MASK
    return 2 << n if n else 0
