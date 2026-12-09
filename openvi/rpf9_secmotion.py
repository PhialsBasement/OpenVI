"""Secondary-motion assets (RPF9 resource version 88, SecMotionStore): every object the title places.

The class is chosen by the byte at +0x1a (sub_140B58C40, the SecMotionStore place function
sub_142BAEC50's constructor); +0x1c is the solver system hash. Every pointer field here is one the title's
placement code fixes up, so the reader checks each lands inside the resource.
Subtype 3 (most files): +0x70 a buffer object (u32 elements in the graphics part), +0x98 u32 bone count,
+0xa0 bone hashes (joaat of the lower-case bone name), +0xa8 u32 record count, +0xb0 12-byte records,
+0xb8 four bone hashes.
"""
import struct

from rpf9_model import Resource

SUBTYPE_AT, SYSTEM_AT = 0x1A, 0x1C
DEFAULT_SYSTEM = 0x7D8F3DB3
MAP_GROUP_BYTES, MAP_SLOTS, MAP_SLOT_BYTES, MAP_EMPTY = 400, 16, 24, 0x80
RECORD = struct.Struct('<HHHBBI')
SUBTYPE5_ITEM_BYTES = 144


class Reader:
    def __init__(self, data, system_size):
        self.res, self.data = Resource(data, system_size), data

    def u32(self, at):
        return struct.unpack_from('<I', self.data, at)[0]

    def ptr(self, at):
        return self.res.deref(at)

    def pointers(self, at, *offsets):
        return {'%#x' % o: self.ptr(at + o) for o in offsets}

    def items(self, ptr_at, count_at, stride, inner):
        """Array whose pointer is at ptr_at and u32 count at count_at; checks the pointer at `inner` of
        each item."""
        base, count = self.ptr(ptr_at), self.u32(count_at)
        if base is None:
            return 0
        if base + stride * count > len(self.data):
            raise ValueError('array at %#x runs past the resource' % ptr_at)
        for i in range(count):
            self.ptr(base + stride * i + inner)
        return count

    def block_a(self, at):
        """sub_140B596F0."""
        out = self.pointers(at, 0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0)
        return out

    def block_b(self, at):
        """sub_140B59550: block A, then more pointers, 24-byte items and a 400-byte-group map."""
        out = self.block_a(at)
        out.update(self.pointers(at, 0x138, 0x148, 0x158, 0x168, 0x178, 0x188, 0x198, 0x1A8, 0x1C0, 0x1D0,
                                 0x1E0, 0x1F8, 0x208, 0x218, 0x240, 0x250, 0x260, 0x280))
        out['items_230'] = self.items(at + 0x230, at + 0x22C, 24, 16)
        out['map_268'] = self.map400(at + 0x268)
        return out

    def map400(self, at):
        """sub_140B597D0: {u32 group count, ptr} of 400-byte groups (16 control bytes, 16 slots of 24 bytes
        whose pointer is at +16)."""
        groups, base = self.u32(at), self.ptr(at + 8)
        if base is None:
            return 0
        if base + groups * MAP_GROUP_BYTES > len(self.data):
            raise ValueError('map at %#x runs past the resource' % at)
        used = 0
        for g in range(groups):
            group = base + g * MAP_GROUP_BYTES
            for slot in range(MAP_SLOTS):
                if self.data[group + slot] & MAP_EMPTY:
                    continue
                self.ptr(group + MAP_SLOTS + MAP_SLOT_BYTES * slot + 16)
                used += 1
        return used

    def subtype1(self):
        out = {'block_28': self.block_a(0x28)}
        out.update(self.pointers(0, 0x150, 0x160, 0x1C0, 0x1D0, 0x1E0, 0x210, 0x218))
        for name, ptr_at, count_at, stride, inner in (('items_170', 0x170, 0x16C, 32, 8),
                                                      ('items_180', 0x180, 0x17C, 112, 72),
                                                      ('items_190', 0x190, 0x18C, 40, 8),
                                                      ('items_1a0', 0x1A0, 0x19C, 128, 88),
                                                      ('items_1b0', 0x1B0, 0x1AC, 208, 152)):
            out[name] = self.items(ptr_at, count_at, stride, inner)
        out['map_1e8'], out['map_1f8'] = self.map400(0x1E8), self.map400(0x1F8)
        return out

    def subtype2(self):
        out = {'block_28': self.block_b(0x28), 'block_2c8': self.block_b(0x2C8), 'block_588': self.block_a(0x588)}
        out.update(self.pointers(0, 0x570, 0x580, 0x6C0, 0x6D0, 0x6E0, 0x6F0, 0x700, 0x710, 0x728, 0x748))
        out['items_738'] = self.items(0x738, 0x734, 24, 16)
        return out

    def subtype3(self):
        bones_at, records_at = self.ptr(0xA0), self.ptr(0xB0)
        bones = struct.unpack_from('<%dI' % self.u32(0x98), self.data, bones_at) if bones_at is not None else ()
        records = [RECORD.unpack_from(self.data, records_at + RECORD.size * i) for i in range(self.u32(0xA8))] \
            if records_at is not None else []
        return {'buffer': self.ptr(0x70), 'bones': bones, 'records': records,
                'key_bones': struct.unpack_from('<4I', self.data, 0xB8)}

    def subtype4(self):
        return self.pointers(0, 0x28, 0x38, 0x78, 0x88)

    def subtype5(self):
        base, count = self.ptr(0x30), self.u32(0x2C)
        if base is not None and base + SUBTYPE5_ITEM_BYTES * count > len(self.data):
            raise ValueError('subtype 5 items run past the resource')
        return {'items': count, 'items_at': base}

    def read(self):
        subtype = self.data[SUBTYPE_AT]
        handler = {1: self.subtype1, 2: self.subtype2, 3: self.subtype3, 4: self.subtype4, 5: self.subtype5}.get(subtype)
        if handler is None:
            raise ValueError('secondary-motion subtype %d is not one the title places' % subtype)
        system = self.u32(SYSTEM_AT) or DEFAULT_SYSTEM
        return subtype, system, handler()


def read_asset(data, system_size):
    return Reader(data, system_size).read()


# Asset maps (resource version 110, SecMotionAssetMapStore; class sub_1458C1B30): root +0x10 a hash map
# of 528-byte groups (16 control bytes, 16 slots {u64 key, A, B, record}) keyed by a model's TOC name
# hash; then four maps of 400-byte groups (24-byte slots, pointer at +16) at +0x20, +0x30, +0x40, +0x50.
# A record is {u32 header, u64 asset name hashes}: (header >> 3) + (header & 7) hashes, then a zero.
ASSET_GROUP_BYTES, ASSET_SLOT_BYTES = 528, 32
ASSET_MAPS_AT = (0x20, 0x30, 0x40, 0x50)
RECORD_COUNT_SHIFT, RECORD_EXTRA_MASK = 3, 7


def record_hashes(data, at):
    header = struct.unpack_from('<I', data, at)[0]
    count = (header >> RECORD_COUNT_SHIFT) + (header & RECORD_EXTRA_MASK)
    if at + 4 + 8 * count > len(data):
        raise ValueError('asset record at %#x runs past the resource' % at)
    return list(struct.unpack_from('<%dQ' % count, data, at + 4))


def read_asset_map(data, system_size):
    """({model name hash: (A, B, [asset name hashes])}, [used slots of each 400-byte-group map])."""
    reader = Reader(data, system_size)
    groups, count = struct.unpack_from('<II', data, 0x10)
    base = reader.ptr(0x18)
    if base is None or base + groups * ASSET_GROUP_BYTES > len(data):
        raise ValueError('asset map groups run past the resource')
    assets = {}
    for g in range(groups):
        group = base + g * ASSET_GROUP_BYTES
        for slot in range(MAP_SLOTS):
            if data[group + slot] & MAP_EMPTY:
                continue
            at = group + MAP_SLOTS + ASSET_SLOT_BYTES * slot
            record = reader.ptr(at + 24)
            assets[struct.unpack_from('<Q', data, at)[0]] = (
                reader.ptr(at + 8), reader.ptr(at + 16), record_hashes(data, record) if record is not None else [])
    if len(assets) != count:
        raise ValueError('%d keys for %d entries' % (len(assets), count))
    return assets, [reader.map400(at) for at in ASSET_MAPS_AT]
