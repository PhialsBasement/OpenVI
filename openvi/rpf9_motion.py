"""Motion dictionaries (RPF9 resource version 70, MotionStore): every object of every motion, by type.

Layouts are the title's placement code, so every pointer field read here is one the title fixes up:
  dictionary sub_14088AC10: +0x30 name, +0x48 hash map {buckets, u32 count} of motions (entries {u32 hash,
    motion ptr, next ptr}), +0x70 {ptr, u16 count} 16-byte animation dictionary references, +0x80 a second
    hash map (entries chained at +8).
  motion: base sub_14037CAA0 + sub_145224580, then by the u32 type at +0x58 (registry qword_149E4F5C8):
    1 (0x148 bytes, sub_14037C810), 2 (0x140 bytes, sub_1452244D0).
  Members dispatch on the u32 at +8 through three more registries (all registered in sub_145A2C020):
    R2 (motion type 1 +0x130), R3 (+0x138), R4 (motion type 2 +0x130 list).
"""
import struct
from dataclasses import dataclass, field

from rpf9_model import Resource

MOTION_TYPE_AT = 0x58
MEMBER_TYPE_AT = 8
SELF_RELATIVE_NONE = 1          # a self-relative array offset of 1 means no array
COUNT_MASK = 0x7FFFFFFF         # property counts keep a flag in bit 31
TAG_ITEM_BYTES = 72             # motion +0x20 property items (sub_144811A70 stride)
KD_NODE_BYTES = 20
KD_SPLIT = 240                  # kd node +0x0E value of split nodes
INTERVAL_ITEM_BYTES = 80        # +0x120 property items: a property plus a start / end phase
# Attribute type (byte +4) -> value read by the typed getters (sub_144DEBEE0 f32, i32, sub_1453D3CA0 u8,
# sub_140092760 hash); types 6 / 8 / 14 keep 16 bytes at +0x10 of a 32-byte entry; 13 is an inline array.
SMALL_ATTRIBUTE_FORMAT = {1: '<f', 2: '<i', 3: '<B', 12: '<I'}


@dataclass
class Node:
    kind: str                   # class label, e.g. 'motion.1', 'R3.4', 'array'
    at: int                     # file offset
    fields: dict = field(default_factory=dict)


class Reader:
    """Walks one resource; collects every object and checks every pointer the title would fix up."""

    def __init__(self, data, system_size):
        self.res = Resource(data, system_size)
        self.data = data
        self.objects = 0

    def u16(self, at):
        return struct.unpack_from('<H', self.data, at)[0]

    def u32(self, at):
        return struct.unpack_from('<I', self.data, at)[0]

    def ptr(self, at):
        """File offset a pointer field points to, None when null; raises when it points outside."""
        return self.res.deref(at)

    def raw(self, at, length):
        return self.data[at:at + length]

    # Arrays: {ptr, u16 count} unless the count is given elsewhere.
    def array(self, at, stride, element=None, count_at=None, wide=False):
        base = self.ptr(at)
        count = (self.u32 if wide else self.u16)(at + 8 if count_at is None else count_at)
        if base is None:
            if count:
                raise ValueError('array at %#x has %d items and no pointer' % (at, count))
            return []
        if base + stride * count > len(self.data):
            raise ValueError('array at %#x runs past the resource' % at)
        items = []
        for i in range(count):
            item = base + stride * i
            items.append(element(item) if element else self.raw(item, stride))
        return items

    def node(self, kind, at, **fields):
        self.objects += 1
        return Node(kind, at, fields)

    # --- members ---------------------------------------------------------------------------------
    def r2(self, at):
        if at is None:
            return None
        kind = self.u32(at + MEMBER_TYPE_AT)
        if kind == 1:
            return self.node('R2.1', at, data=self.ptr(at + 0x10))
        if kind == 2:
            return self.node('R2.2', at, curves=self.array(at + 0x10, 32, self.phase_curve))
        raise ValueError('R2 type %d at %#x is not registered' % (kind, at))

    def keys(self, at, count_at):
        """{ptr, u16 count} list of 8-byte {f32, f32} keys."""
        return self.array(at, 8, lambda i: struct.unpack_from('<ff', self.data, i), count_at=count_at)

    def f32(self, at):
        return struct.unpack_from('<f', self.data, at)[0]

    def binding(self, at):
        """Parameter binding {u32 hash, u16 slot, u16 component}: reads context[16 * slot + 4 * component]."""
        return struct.unpack_from('<IHH', self.data, at)

    def parameter_curve(self, at):
        """Motion +0x80 [clip][binding] entry (32 bytes): the parameter's value over clip time, scored by
        sub_1450C0980 as weight * |target - value| (squared with binding flag 0x40; with flag 0x20 the
        difference is wrapped into [low, high] with period |period|, sub_1450C0A20). Stored keys are
        {f32 value, f32 time}; returned as (time, value)."""
        stored = self.keys(at, at + 8)
        weight, low, high, period = struct.unpack_from('<4f', self.data, at + 0x10)
        return {'keys': [(time, value) for value, time in stored], 'weight': weight, 'low': low, 'high': high,
                'period': period}

    def time_curve(self, at):
        """Motion +0x70 entry (40 bytes; sub_1452A4E20 maps time to warped time, sub_1452A5050 back; both
        wrap with fmod when the motion loops, +0x54 bit 0). Keys are (time, warped time) from (0, 0) to
        (duration, warped duration)."""
        duration, warped = struct.unpack_from('<ff', self.data, at)
        return {'duration': duration, 'warped_duration': warped, 'keys': self.keys(at + 8, at + 0x10),
                'field_18': self.ptr(at + 0x18)}

    def phase_curve(self, at):
        """R2.2 entry per child (32 bytes, sub_1452A59F0): piecewise-linear child time -> sync phase. Stored
        keys are {f32 phase, f32 time}; returned as (time, phase). The phase wraps from cycle to 0."""
        stored = self.keys(at, at + 8)
        before, cycle, duration = struct.unpack_from('<fff', self.data, at + 0x10)
        return {'keys': [(time, phase) for phase, time in stored], 'before_start': before, 'cycle': cycle,
                'duration': duration}

    def counted(self, at, stride, element=None):
        """{u32 capacity, u32 count, ptr} array."""
        return self.array(at + 8, stride, element, count_at=at + 4, wide=True)

    def kd_node(self, at):
        """20-byte kd-tree node (sub_140E11980): u16 +0x0E == 240 marks a split {f32 value, u32 relative
        node offsets +4 (value <= query) / +8, u16 dimension +0x0C (vec4 row * 4 + lane)}; otherwise a
        leaf {u32 first point row +4, u32 first id +8, u16 point count +0x10} (sub_140E11C50)."""
        value, first, second, dimension, kind, count = struct.unpack_from('<fIIHHH', self.data, at)
        if kind == KD_SPLIT:
            return {'split': value, 'dimension': dimension, 'below': first, 'above': second}
        return {'first_row': first, 'first_id': second, 'count': count}

    def nearest_search(self, at):
        """120-byte k-nearest search (sub_140E115B0): points (rows of vec4, f16 when flag bit 0), u32 child
        id per point, kd-tree nodes, three per-dimension vec4 rows, u32 rows per point, u8 dimensions."""
        rows, dimensions, flags = struct.unpack_from('<IBB', self.data, at + 0x60)
        return {'points': self.counted(at, 16), 'ids': self.counted(at + 0x10, 4, self.u32),
                'nodes': self.counted(at + 0x20, KD_NODE_BYTES, self.kd_node),
                'row_30': self.counted(at + 0x30, 16, lambda i: struct.unpack_from('<4f', self.data, i)),
                'row_40': self.counted(at + 0x40, 16, lambda i: struct.unpack_from('<4f', self.data, i)),
                'row_50': self.counted(at + 0x50, 16, lambda i: struct.unpack_from('<4f', self.data, i)),
                'rows_per_point': rows, 'dimensions': dimensions, 'half_points': bool(flags & 1)}

    def grid(self, at):
        """Baked blend grid header (80 bytes; sub_14086D0B0 / sub_14086D430 / sub_14110C7F0): u32 cells, u32
        cells per layer, i32 index ranges [x0, x1) [y0, y1) [z0, z1), f32 input clamp low / high per axis,
        f32 cell step per axis, f32 inverse steps. Grid point i sits at (range start + i) * step."""
        cells, per_layer = struct.unpack_from('<II', self.data, at)
        ranges = struct.unpack_from('<6i', self.data, at + 0x08)
        clamp = struct.unpack_from('<6f', self.data, at + 0x20)
        steps = struct.unpack_from('<3f', self.data, at + 0x38)
        return {'cells': cells, 'cells_per_layer': per_layer, 'ranges': [ranges[0:2], ranges[2:4], ranges[4:6]],
                'clamp': [clamp[0:2], clamp[2:4], clamp[4:6]], 'steps': steps}

    def cell_corners(self, at, corners, per_corner):
        """Corners of u16 entries (child << 7 | weight * 127) -> [[(child, weight)]]."""
        entries = struct.unpack_from('<%dH' % (corners * per_corner), self.data, at)
        return [[(e >> 7, (e & 0x7F) / 127) for e in entries[c * per_corner:(c + 1) * per_corner]]
                for c in range(corners)]

    def cells_2d(self, at):
        """{ptr, u16 count} of 24-byte cells: 4 corners x 3 entries, blended bilinearly."""
        return self.array(at, 24, lambda i: self.cell_corners(i, 4, 3))

    def cells_3d(self, at):
        """{ptr, u16 count} of 32-byte halves (two per cell: lower and upper layer), 4 corners x 4 entries."""
        return self.array(at, 32, lambda i: self.cell_corners(i, 4, 4))

    def tetrahedron(self, at):
        """R3.5 +0x20 element (112 bytes, copy sub_14480BDC0): four u16 children and a 3D input point for
        each (vec4 at +0x10, w 0); the last 32 bytes are zero in every shipped element."""
        children = struct.unpack_from('<4H', self.data, at)
        points = [struct.unpack_from('<3f', self.data, at + 0x10 + 16 * k) for k in range(4)]
        return {'children': children, 'points': points}

    def r3(self, at):
        """R3 members map their inputs (+0x10 list, u16 count +0x18) to child weights."""
        if at is None:
            return None
        kind = self.u32(at + MEMBER_TYPE_AT)
        base = {'inputs': self.array(at + 0x10, 8, lambda i: struct.unpack_from('<IHH', self.data, i))}
        if kind == 1:
            return self.node('R3.1', at, children=self.u32(at + 0x20), **base)
        if kind == 2:
            # Regular grid over the children: input k (0..1) * (size k - 1), multilinear, row-major child
            # index (sub_14480CF60); with +0x30 entries each input is first remapped by a piecewise-linear
            # curve of 16-byte keys {f32 in, f32 out, 8 bytes} (sub_14480D740 / sub_14480D7D0).
            return self.node('R3.2', at, axis_sizes=tuple(self.data[at + 0x20:at + 0x20 + self.data[at + 0x24]]),
                             remaps=self.array(at + 0x30, 24, lambda i: [
                                 (self.f32(k), self.f32(k + 4)) for k in
                                 [self.ptr(i) + 16 * j for j in range(self.u16(i + 8))]] if self.ptr(i) else []),
                             **base)
        if kind == 3:
            return self.node('R3.3', at, thresholds=self.array(
                at + 0x20, 8, lambda i: struct.unpack_from('<If', self.data, i)),
                range=struct.unpack_from('<2f', self.data, at + 0x30),
                fade=struct.unpack_from('<2f', self.data, at + 0x38), fade_enabled=self.data[at + 0x40], **base)
        if kind == 4:
            return self.node('R3.4', at, list_20=self.array(at + 0x20, 36), cells=self.cells_2d(at + 0x30),
                             grid=self.grid(at + 0x40), rectangle=struct.unpack_from('<4f', self.data, at + 0x94),
                             **base)
        if kind == 5:
            return self.node('R3.5', at, tetrahedra=self.array(at + 0x20, 112, self.tetrahedron), cells=self.cells_3d(at + 0x30),
                             grid=self.grid(at + 0x40), bounds=struct.unpack_from('<6f', self.data, at + 0x94),
                             **base)
        if kind == 6:
            return self.node('R3.6', at, layer_cells=self.array(at + 0x20, 16, self.cells_3d),
                             layer_grids=self.array(at + 0x30, 80, self.grid),
                             layer_positions=self.array(at + 0x40, 4, self.f32), **base)
        if kind == 7:
            return self.node('R3.7', at, search=self.nearest_search(at + 0x20),
                             weights=self.array(at + 0x98, 16, lambda i: struct.unpack_from('<4f', self.data, i)),
                             metric=self.u32(at + 0xA8), k=self.u32(at + 0xAC), **base)
        if kind == 8:
            return self.node('R3.8', at, layer_cells=self.array(at + 0x20, 16, self.cells_3d),
                             layer_grids=self.array(at + 0x30, 80, self.grid), cells=self.cells_2d(at + 0x40),
                             grid=self.grid(at + 0x50), **base)
        raise ValueError('R3 type %d at %#x is not registered' % (kind, at))

    def r4(self, at):
        """R4 members choose the active children of variant v (type 2 motions, +0x130 list)."""
        if at is None:
            return None
        kind = self.u32(at + MEMBER_TYPE_AT)
        base = {'inputs': self.array(at + 0x10, 8, lambda i: struct.unpack_from('<IHH', self.data, i))}
        if kind == 1:
            # Group v: thresholds {f32, u8 flags (bit 0: >=)}; the first threshold above the parameter picks
            # one of len + 1 children, after the children of earlier groups (sub_140E11F40 / sub_140E11FD0).
            return self.node('R4.1', at, groups=self.array(at + 0x20, 16, lambda g: self.array(
                g, 8, lambda i: (self.f32(i), bool(self.data[i + 4] & 1)))), **base)
        if kind == 2:
            # Metric: 1 Euclidean, 2 squared Euclidean, else L1 (sub_140E11980 / sub_140E11C50).
            return self.node('R4.2', at, searches=self.array(at + 0x20, 120, self.nearest_search),
                             weights=self.array(at + 0x30, 16, lambda i: struct.unpack_from('<4f', self.data, i)),
                             metric=self.u32(at + 0x40), k=self.u32(at + 0x44), **base)
        if kind == 3:
            return self.node('R4.3', at, ranges=self.array(at + 0x20, 4, lambda i: (
                self.data[i], self.data[i + 1])), **base)
        if kind == 4:
            # Variant v: children first[v] .. + len(keys[v]); with by_parameter set, the integer parameter is
            # binary-searched in the sorted keys and selects one child (sub_140E11170).
            return self.node('R4.4', at, keys=self.array(at + 0x20, 16, lambda g: self.array(g, 4, self.u32)),
                             first=self.array(at + 0x30, 4, self.u32), by_parameter=self.data[at + 0x40], **base)
        raise ValueError('R4 type %d at %#x is not registered' % (kind, at))

    def relative(self, at, count_at, stride):
        """Start of a self-relative array (offset at `at`, 1 = none) of count (bit 31 masked) items."""
        count = self.u32(count_at) & COUNT_MASK
        offset, = struct.unpack_from('<q', self.data, at)
        if count == 0 or offset == SELF_RELATIVE_NONE:
            return []
        start = at + offset
        if start < 0 or start + stride * count > len(self.data):
            raise ValueError('self-relative array at %#x runs outside the resource' % at)
        return [start + stride * i for i in range(count)]

    def small_attribute(self, at):
        name_hash, kind = struct.unpack_from('<IB', self.data, at)
        fmt = SMALL_ATTRIBUTE_FORMAT.get(kind)
        value = struct.unpack_from(fmt, self.data, at + 8)[0] if fmt else self.raw(at + 8, 4)
        return name_hash, kind, value

    def large_attribute(self, at):
        name_hash, kind = struct.unpack_from('<IB', self.data, at)
        if kind == 13:
            return name_hash, kind, {'count': self.u32(at + 0x14) & COUNT_MASK}
        return name_hash, kind, self.raw(at + 0x10, 16)

    def property(self, at, item_bytes):
        """Property item (sub_144D9E2F0 binary-searches both attribute tables by hash): +0x14 / +0x18 sorted
        12-byte attributes {u32 hash, u8 type, u32 value at +8}, +0x24 / +0x28 32-byte attributes, +0x30
        owning container, +0x3C u32 key, +0x40 u32 property hash (sub_144811A70 selects by it); 80-byte
        items add +0x48 start and +0x4C end phase (defaults 0 and 1, scaled by clip duration)."""
        found = {'key': self.u32(at + 0x3C), 'hash': self.u32(at + 0x40),
                 'attributes': [self.small_attribute(a) for a in self.relative(at + 0x18, at + 0x14, 12)]
                 + [self.large_attribute(a) for a in self.relative(at + 0x28, at + 0x24, 32)]}
        if item_bytes == INTERVAL_ITEM_BYTES:
            found['start'], found['end'] = struct.unpack_from('<ff', self.data, at + 0x48)
        return found

    def property_set(self, at, item_bytes):
        """Property container (base off_14669EE78; placed by sub_144E77640 with 72-byte items for motion +0x20,
        sub_1400FEF20 with 80-byte items for +0x120): +0x10 pointer, +0x1C count, +0x20 self-relative items."""
        if at is None:
            return None
        items = [self.property(i, item_bytes) for i in self.relative(at + 0x20, at + 0x1C, item_bytes)]
        return self.node('properties', at, data=self.ptr(at + 0x10), items=items)

    # --- motions ---------------------------------------------------------------------------------
    def motion(self, at):
        kind = self.u32(at + MOTION_TYPE_AT)
        if kind not in (1, 2):
            raise ValueError('motion type %d at %#x is not registered' % (kind, at))
        name_at = self.ptr(at + 0x30)
        fields = {
            'parent': self.ptr(at + 0x18),
            'tags': self.property_set(self.ptr(at + 0x20), TAG_ITEM_BYTES),
            'name': self.data[name_at:self.data.index(b'\0', name_at)].decode('latin-1') if name_at else '',
            'animations': self.array(at + 0x60, 16, lambda i: struct.unpack_from('<II', self.data, i + 8)),
            'clips': self.array(at + 0x70, 40, self.time_curve),
            'parameter_curves': self.array(at + 0x80, 16, lambda i: self.array(i, 32, self.parameter_curve)),
            'bindings': self.array(at + 0xA0, 8, self.binding),
            'binding_flags': self.array(at + 0xB0, 4, self.u32),
            'binding_min': self.array(at + 0xC0, 4, self.f32),
            'binding_max': self.array(at + 0xD0, 4, self.f32),
            'value_bindings': self.array(at + 0xE8, 8, self.binding, count_at=at + 0xE4, wide=True),
            'clip_values': self.array(at + 0xF8, 16, lambda i: self.array(
                i + 8, 4, self.f32, count_at=i + 4, wide=True), count_at=at + 0xF4, wide=True),
            'value_min': self.array(at + 0x108, 4, self.f32, count_at=at + 0x104, wide=True),
            'value_max': self.array(at + 0x118, 4, self.f32, count_at=at + 0x114, wide=True),
            'clip_animations': self.array(at + 0x90, 16, lambda i: self.array(
                i, 12, lambda j: struct.unpack_from('<Iff', self.data, j))),
        }
        if kind == 1:
            fields.update(intervals=self.property_set(self.ptr(at + 0x120), INTERVAL_ITEM_BYTES), r2=self.r2(self.ptr(at + 0x130)),
                          r3=self.r3(self.ptr(at + 0x138)))
        else:
            fields.update(sources=self.array(at + 0x120, 56, lambda i: {
                'intervals': self.property_set(self.ptr(i), INTERVAL_ITEM_BYTES), 'r2': self.r2(self.ptr(i + 0x10)),
                'r3': self.r3(self.ptr(i + 0x18)),
                'clips': range(self.u32(i + 0x20), self.u32(i + 0x20) + self.u32(i + 0x24))}),
                          members=self.array(at + 0x130, 8, lambda i: self.r4(self.ptr(i))))
        return self.node('motion.%d' % kind, at, **fields)

    def chain(self, buckets_at, value_at, next_at):
        found = []
        for head in self.array(buckets_at, 8, lambda i: self.ptr(i), count_at=buckets_at + 8, wide=True):
            entry = head
            while entry is not None:
                found.append((self.u32(entry), entry + value_at))
                entry = self.ptr(entry + next_at)
        return found

    def dictionary(self):
        motions = [(h, self.motion(self.ptr(v))) for h, v in self.chain(0x48, 8, 0x10)]
        references = self.array(0x70, 16, lambda i: (self.ptr(i),) + struct.unpack_from('<IB', self.data, i + 8))
        second = [h for h, _ in self.chain(0x80, 0, 8)]
        return {'motions': motions, 'animation_dictionaries': references, 'map_80': second}


def read_motions(data, system_size):
    reader = Reader(data, system_size)
    return reader.dictionary(), reader.objects


# Motion matchers (resource version 102, MotionMatcherStore; dictionary class sub_141697D30, matcher class
# sub_14155A200; the layout was confirmed on objects the title placed, captured by larp).
# Dictionary: +0x38 name, +0x48 matcher map ({buckets, u32 count}, entries {u32 hash, matcher, next}),
# +0x70 16-byte clip dictionary references, +0x80 map (entries chained at +8), +0xa0 16-byte motion
# dictionary references (embedded ones are v70 dictionaries), +0xb0 map (chained at +8).
# Matcher: +0x18 parent, +0x20 tag object, +0x38 name, +0x48 object, {ptr, u32 count, u32 capacity}
# lists at +0x58, +0x68, +0x78, +0x98 (16-byte animation references), +0xa8, +0xb8, +0xc8, +0xd8 (16-byte
# items, pointer at +8), +0xe8, +0xf8, +0x108, +0x118, +0x128, +0x158 (16-byte items whose first qword is
# a list pointer), +0x168; +0x178 a hash map of 144-byte groups (u32 group count at +0x170).
MATCHER_LISTS = (0x58, 0x68, 0x78, 0xA8, 0xB8, 0xC8, 0xE8, 0xF8, 0x108, 0x118, 0x128, 0x168)
MATCHER_MAP_GROUP_BYTES = 144


class MatcherReader(Reader):
    def matcher(self, at):
        fields = {'parent': self.ptr(at + 0x18), 'object_20': self.ptr(at + 0x20),
                  'properties': self.property_set(self.ptr(at + 0x48), TAG_ITEM_BYTES),   # placed by sub_144E774F0
                  'animations': self.array(at + 0x98, 16, lambda i: struct.unpack_from('<II', self.data, i + 8),
                                           count_at=at + 0x94, wide=True),
                  'items_d8': self.array(at + 0xD8, 16, lambda i: self.ptr(i + 8), count_at=at + 0xD4, wide=True),
                  'items_158': self.array(at + 0x158, 16, lambda i: self.ptr(i), count_at=at + 0x154, wide=True)}
        if self.data[at + 0x38 + 15] < 0x80:
            fields['name'] = self.ptr(at + 0x38)
        for list_at in MATCHER_LISTS:
            fields['list_%x' % list_at] = self.ptr(list_at + at)
        groups, base = self.u32(at + 0x170), self.ptr(at + 0x178)
        if base is not None and base + groups * MATCHER_MAP_GROUP_BYTES > len(self.data):
            raise ValueError('matcher map at %#x runs past the resource' % at)
        fields['map_groups'] = groups
        return self.node('matcher', at, **fields)

    def dictionary(self):
        matchers = [(h, self.matcher(self.ptr(v))) for h, v in self.chain(0x48, 8, 0x10)]
        clips = self.array(0x70, 16, lambda i: (self.ptr(i),) + struct.unpack_from('<IB', self.data, i + 8))
        motions = self.array(0xA0, 16, lambda i: (self.ptr(i),) + struct.unpack_from('<IB', self.data, i + 8))
        return {'matchers': matchers, 'clip_dictionaries': clips, 'motion_dictionaries': motions,
                'map_80': [h for h, _ in self.chain(0x80, 0, 8)], 'map_b0': [h for h, _ in self.chain(0xB0, 0, 8)]}


def read_motion_matchers(data, system_size):
    reader = MatcherReader(data, system_size)
    return reader.dictionary(), reader.objects
