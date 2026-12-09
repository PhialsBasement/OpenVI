"""Prebuilt ray-tracing structures (resource versions 15 BvhDrawable, 16 BvhDwd, 17 BvhFragment).

Read from the title's code and the console builder's CPU rehydrate (XboxBvhBuilder.dll, Xbox 1.0.2.1):
- Root (v15 / v17; sub_140037B90): +0x18 {u64 per entry, count +0x10}: bits 54-55 the drawable LOD
  (sub_1455CEB20); +0x20 the dehydrated structure (graphics part); +0x38 a 3x4 transform; +0x40 the hash
  of that LOD's ray-traced geometries plus 6 (sub_1408655B0, sub_1453FA300; the title refuses the
  structure when it differs). +0x08, +0x28, +0x30 point to 16 bytes each, not read by that code.
- Dictionary (v16; sub_145565EE0): +0x20 {u32 drawable name hashes}, +0x30 {32-byte items}; an item's
  +0x10 names a v15 member (its 64-bit entry name hash), +0x18 is set at run time.
- Dehydrated structure (sub_142490A20): at graphics +0x20 - graphics +0x28. Its header, leaves and box
  streams are what the builder's CPU rehydrate reads (sub_180015C60, sub_180018160, sub_1800173E0).
- Geometry descriptions: checked by a CRC32C in header +8 (ValidateRehydrateAccelerationStructureBuildDesc);
  the title's order of them is per shader class at run time, so it is solved here and proven by that CRC.
Vertices are not stored: a leaf names a geometry and its triangles, taken from the paired drawable.
"""
import struct
import warnings
from dataclasses import dataclass

import numpy as np

import rpf9_model

# --- root / dictionary -------------------------------------------------------------------------------
ROOT_COUNT_AT, ROOT_SELECTIONS_AT, ROOT_STRUCTURE_AT, ROOT_TRANSFORM_AT, ROOT_HASH_AT = 0x10, 0x18, 0x20, 0x38, 0x40
MOST_SELECTIONS = 64
LOD_SHIFT, LOD_MASK = 54, 3
HASH_BIAS = 6                                     # the title compares the root hash with its own hash + 6
DICTIONARY_HASHES_AT, DICTIONARY_ITEMS_AT, ITEM_NAME_AT = 0x20, 0x30, 0x10
PREFIX_END_AT, PREFIX_START_AT, PREFIX_FALLBACK = 0x20, 0x28, 56   # structure offset in the graphics part

# --- dehydrated structure ----------------------------------------------------------------------------
HEADER = struct.Struct('<16I')
DEHYDRATED_FLAG, PARENT_LINKS_FLAG = 1 << 24, 1 << 18
HEADER_BLOCK = 64
LEAF_GROUP, LEAF_GROUP_STRIDE = 2048, 0x20000
LEAF_BYTES = 64                                   # a rehydrated triangle node
NO_INDEX = 0xFFFFFF
BOTH_TRIANGLES = 0x80                             # leaf flag: a kind-0 child covers both triangles
VERTEX_SLOT = np.array([2, 0, 1])                 # a pair's rotation fields pick vertex slots through this
CHUNK_NODES = 64
F16_BOX, F32_BOX = 4, 5                           # node pointer kinds (low 3 bits)
NODE_BYTES = {F16_BOX: 64, F32_BOX: 128}
NO_CHILD = 0xFFFFFFFF
CHILDREN, PLANES = 4, 6                           # planes: min x, y, z, max x, y, z
MOST_LEAVES = 1 << 22


@dataclass
class Header:
    flags: int
    header_bytes: int
    geometry_crc: int
    leaf_count: int
    low: tuple
    high: tuple
    nodes_at: int
    word_11: int
    root: int
    leaves_at: int
    word_14: int
    word_15: int

    @property
    def dehydrated(self):
        return bool(self.flags & DEHYDRATED_FLAG)

    @property
    def parent_links(self):
        return bool(self.flags & PARENT_LINKS_FLAG)


@dataclass
class Leaves:
    """One row per leaf: geometry, flags (bit 0 opaque, bit 7 both triangles in one child), primitive,
    paired primitive (-1 none), vertex rotation byte."""
    geometry: np.ndarray
    flags: np.ndarray
    primitive: np.ndarray
    pair: np.ndarray
    rotation: np.ndarray


@dataclass
class Nodes:
    """Box nodes in stream order (the builder's order: children before parents)."""
    offset: np.ndarray          # (n,) from the structure start
    kind: np.ndarray            # (n,) F16_BOX or F32_BOX
    children: np.ndarray        # (n, 4) node pointers, NO_CHILD for none
    stored: np.ndarray          # (n, 4, 6) stored plane values as floats, NaN where not stored

    def __len__(self):
        return len(self.offset)

    def pointer(self, i):
        return int(self.offset[i]) >> 6 << 3 | int(self.kind[i])


@dataclass
class Structure:
    header: Header
    leaves: Leaves
    nodes: Nodes
    ranges: list                # [(first, end, kind)] node byte ranges


def need(data, at, size, what):
    if at < 0 or size < 0 or at + size > len(data):
        raise ValueError('%s at %#x (%d bytes) runs past %#x bytes' % (what, at, size, len(data)))


def u32_array(data, at, count, what):
    need(data, at, 4 * count, what)
    return np.frombuffer(data, '<u4', count, at).astype(np.int64)


def u24_array(data, at, count):
    raw = np.frombuffer(data, np.uint8, 3 * count, at).reshape(-1, 3).astype(np.int64)
    return raw[:, 0] | raw[:, 1] << 8 | raw[:, 2] << 16


def structure_offset(graphics):
    """Where the dehydrated structure starts in the graphics part (the title's sub_142490A20)."""
    end, start = struct.unpack_from('<QQ', graphics, PREFIX_END_AT)
    return PREFIX_FALLBACK if end < start else end - start


def read_header(data, at):
    need(data, at, HEADER.size, 'header')
    w = HEADER.unpack_from(data, at)
    low = struct.unpack_from('<3f', data, at + 0x10)
    high = struct.unpack_from('<3f', data, at + 0x1C)
    return Header(w[0], (w[1] + 1) * HEADER_BLOCK, w[2], w[3], low, high, w[10], w[11], w[12], w[13], w[14], w[15])


def read_leaves(data, at, header):
    """Leaves in groups of 2048 at 0x20000 steps; a group of n: geometry (3n), flags (n), primitive (3n),
    paired primitive (3n), rotation (n)."""
    if header.leaf_count > MOST_LEAVES:
        raise ValueError('leaf count %d is no header' % header.leaf_count)
    parts = {name: [] for name in ('geometry', 'flags', 'primitive', 'pair', 'rotation')}
    for group, first in enumerate(range(0, header.leaf_count, LEAF_GROUP)):
        n = min(LEAF_GROUP, header.leaf_count - first)
        base = at + header.leaves_at + group * LEAF_GROUP_STRIDE
        need(data, base, 11 * n, 'leaf group %d' % group)
        parts['geometry'].append(u24_array(data, base, n))
        parts['flags'].append(np.frombuffer(data, np.uint8, n, base + 3 * n).astype(np.int64))
        parts['primitive'].append(u24_array(data, base + 4 * n, n))
        pair = u24_array(data, base + 7 * n, n)
        parts['pair'].append(np.where(pair == NO_INDEX, -1, pair))
        parts['rotation'].append(np.frombuffer(data, np.uint8, n, base + 10 * n).astype(np.int64))
    empty = np.zeros(0, np.int64)
    return Leaves(**{k: np.concatenate(v) if v else empty for k, v in parts.items()})


def leaf_indices(header, offset):
    """The leaf whose triangle node is at each offset, -1 where none is."""
    relative = offset - header.leaves_at
    group, inside = np.divmod(relative, LEAF_GROUP_STRIDE)
    slot = inside // LEAF_BYTES
    index = group * LEAF_GROUP + slot
    good = (relative >= 0) & (inside % LEAF_BYTES == 0) & (slot < LEAF_GROUP) & (index < header.leaf_count)
    return np.where(good, index, -1)


def node_ranges(data, at, header):
    """[(first, end, kind)]: from the {f32 end, f16 end} pairs ending the header block (a count in its last
    word), f32 boxes then f16 boxes, contiguous from header.nodes_at."""
    count_at = at + header.header_bytes - 4
    count = int(u32_array(data, count_at, 1, 'node range count')[0])
    table = u32_array(data, count_at - 8 * count, 2 * count, 'node range table').reshape(-1, 2)
    out, cursor, previous = [], header.nodes_at, 0
    for f32_end, f16_end in table.tolist():
        if f32_end < previous or f16_end < f32_end:
            raise ValueError('node ranges out of order: %#x %#x after %#x' % (f32_end, f16_end, previous))
        for kind, size in ((F32_BOX, (f32_end - previous) >> 7 << 7), (F16_BOX, (f16_end - f32_end) >> 6 << 6)):
            if size:
                out.append((cursor, cursor + size, kind))
            cursor += size
        previous = f16_end
    return out


def child_kinds(children):
    """Kind of each child pointer, -1 for none."""
    return np.where(children == NO_CHILD, -1, children & 7)


def readable(kinds):
    """Children the builder computes a box for: triangles (kinds 0, 1) and boxes."""
    return (kinds == 0) | (kinds == 1) | (kinds == F16_BOX) | (kinds == F32_BOX)


def read_chunk(data, at, base, count, kind):
    """`count` (<= 64) nodes of one chunk: a u32 per node (stored-plane mask in bits 0-23, child count in
    24-31), then every node's child pointers, then the stored planes in node, then mask-bit order."""
    words = u32_array(data, at + base, count, 'node words')
    child_counts = np.minimum(words >> 24, CHILDREN)
    pointers = u32_array(data, at + base + 4 * count, int((words >> 24).sum()), 'child pointers')
    starts = np.concatenate([[0], np.cumsum(words >> 24)[:-1]])
    slot = np.arange(CHILDREN)
    has = slot[None, :] < child_counts[:, None]
    children = np.full((count, CHILDREN), NO_CHILD, np.int64)
    children[has] = pointers[(starts[:, None] + slot[None, :])[has]]
    # One value per set mask bit, in bit order, whatever the child (the game's Box16/Box32Rehydration).
    bits = (words[:, None] >> np.arange(CHILDREN * PLANES)[None, :]) & 1
    takes = bits.reshape(count, CHILDREN, PLANES) == 1
    value_at = at + base + 4 * count + 4 * len(pointers)
    size, dtype = (2, '<f2') if kind == F16_BOX else (4, '<f4')
    need(data, value_at, size * int(takes.sum()), 'stored planes')
    stored = np.full((count, CHILDREN, PLANES), np.nan)
    stored[takes] = np.frombuffer(data, dtype, int(takes.sum()), value_at).astype(np.float64)
    offsets = base + np.arange(count) * NODE_BYTES[kind]
    return offsets, children, stored


def read_nodes(data, at, ranges):
    parts = []
    for first, end, kind in ranges:
        size = NODE_BYTES[kind]
        total = (end - first) // size
        for chunk in range(0, total, CHUNK_NODES):
            offsets, children, stored = read_chunk(data, at, first + chunk * size,
                                                   min(CHUNK_NODES, total - chunk), kind)
            parts.append((offsets, np.full(len(offsets), kind), children, stored))
    if not parts:
        return Nodes(np.zeros(0, np.int64), np.zeros(0, np.int64), np.zeros((0, CHILDREN), np.int64),
                     np.zeros((0, CHILDREN, PLANES)))
    return Nodes(*(np.concatenate([p[i] for p in parts]) for i in range(4)))


def read_structure(data, at=0):
    """The dehydrated structure at data[at:]: header, leaves and every box node."""
    header = read_header(data, at)
    if not header.dehydrated:
        raise ValueError('structure is not dehydrated (flags %#x)' % header.flags)
    ranges = node_ranges(data, at, header)
    return Structure(header, read_leaves(data, at, header), read_nodes(data, at, ranges), ranges)


# --- root, dictionary --------------------------------------------------------------------------------
@dataclass
class Root:
    hash: int
    selections: list            # u64 per entry
    transform: np.ndarray       # 3x4
    structure: Structure

    @property
    def lod(self):
        return (self.selections[0] >> LOD_SHIFT) & LOD_MASK if self.selections else None


def read_root(data, system_size):
    res = rpf9_model.Resource(data, system_size)
    count = res.u32(ROOT_COUNT_AT)
    selections_at = res.deref(ROOT_SELECTIONS_AT)
    if selections_at is None or not 0 < count <= MOST_SELECTIONS:
        raise ValueError('root without selections (count %d)' % count)
    need(data, selections_at, 8 * count, 'selections')
    selections = list(struct.unpack_from('<%dQ' % count, data, selections_at))
    transform_at = res.deref(ROOT_TRANSFORM_AT)
    if transform_at is None:
        raise ValueError('root without a transform')
    need(data, transform_at, 48, 'transform')
    transform = np.array(struct.unpack_from('<12f', data, transform_at)).reshape(3, 4)
    graphics_at = res.deref(ROOT_STRUCTURE_AT)
    if graphics_at is None:
        raise ValueError('root without a structure')
    need(data, graphics_at, 0x30, 'structure prefix')
    at = graphics_at + structure_offset(data[graphics_at:graphics_at + 0x30])
    return Root(struct.unpack_from('<Q', data, ROOT_HASH_AT)[0], selections, transform, read_structure(data, at))


def read_dictionary(data, system_size):
    """[(drawable name hash, v15 member name hash)] of a v16 dictionary."""
    res = rpf9_model.Resource(data, system_size)
    hashes_at = res.deref(DICTIONARY_HASHES_AT)
    out = []
    for i, item in enumerate(res.array(DICTIONARY_ITEMS_AT)):
        name = None if item is None else struct.unpack_from('<Q', data, item + ITEM_NAME_AT)[0]
        out.append((res.u32(hashes_at + 4 * i) if hashes_at is not None else None, name))
    return out


# --- the paired drawable -----------------------------------------------------------------------------
HASH_MUL, HASH_ADD, MASK64 = 0x9DDFEA08EB382D69, 0x651E95C4D06FBFB1, (1 << 64) - 1
MODEL_FLAGS_AT, MODEL_TRACED = 0x34, 0x20
MODEL_GEOMETRIES_AT, MODEL_SHADER_INDICES_AT, MODEL_GEOMETRY_COUNT_AT = 0x08, 0x20, 0x36
DRAWABLE_SHADERS_AT, SHADER_GROUP_SHADERS_AT, SHADER_FLAGS_AT = 0x10, 0x10, 0x3C
TRACED_SHADER_FLAGS = (0x2008, 0x2001)            # a geometry is traced when its shader has all of either
GEOMETRY_HASH_AT, GEOMETRY_HASH_SHIFT = 0x30, 9


def mix(accumulated, value):
    """The title's hash combine (sub_1408655B0 / sub_1453FA300); the first value is taken as is."""
    if accumulated == 0:
        return value
    a = (HASH_MUL * (value ^ ((accumulated + HASH_ADD) & MASK64))) & MASK64
    b = (HASH_MUL * (a ^ value ^ (a >> 47))) & MASK64
    return (HASH_MUL * (b ^ (b >> 47))) & MASK64


def traced_geometries(res, drawable, lod):
    """(hash + 6, [geometry offset]) of a drawable LOD as the title hashes it: models flagged traced, then
    their geometries whose shader flags hold all of 0x2008 or all of 0x2001."""
    models = res.deref(drawable + rpf9_model.LOD_LISTS[lod])
    if models is None:
        return HASH_BIAS, []
    shaders = res.deref(res.deref(drawable + DRAWABLE_SHADERS_AT) + SHADER_GROUP_SHADERS_AT)
    total, geometries = 0, []
    for model in res.array(models):
        if model is None or not res.data[model + MODEL_FLAGS_AT] & MODEL_TRACED:
            continue
        model_hash = 0
        geometry_list, indices = res.deref(model + MODEL_GEOMETRIES_AT), res.deref(model + MODEL_SHADER_INDICES_AT)
        for g in range(res.u16(model + MODEL_GEOMETRY_COUNT_AT)):
            shader = res.deref(shaders + 8 * res.u16(indices + 2 * g))
            flags = res.u32(shader + SHADER_FLAGS_AT)
            if not any(flags & want == want for want in TRACED_SHADER_FLAGS):
                continue
            geometry = res.deref(geometry_list + 8 * g)
            geometry_hash = struct.unpack_from('<Q', res.data, geometry + GEOMETRY_HASH_AT)[0] >> GEOMETRY_HASH_SHIFT
            model_hash = mix(model_hash, geometry_hash)
            geometries.append(geometry)
        total = mix(total, model_hash)
    return (total + HASH_BIAS) & MASK64, geometries


# --- the geometry order --------------------------------------------------------------------------------
CRC32C_POLY = 0x82F63B78               # reflected; the builder's CRC starts at 0 with no final xor
INDEX_R16, INDEX_R32 = 57, 42          # DXGI formats as the title describes indices (packed ones as R16)
OPAQUE_FLAG = 1
MOST_RUNS = 6                          # increasing runs the order may be cut into (the title emits per class)
MOST_STEPS = 200000                    # search steps per structure before giving up


def crc_table():
    out = []
    for i in range(256):
        value = i
        for _ in range(8):
            value = (value >> 1) ^ CRC32C_POLY if value & 1 else value >> 1
        out.append(value)
    return out


CRC_TABLE = crc_table()


def crc_words(state, words):
    for word in words:
        for shift in (0, 8, 16, 24):
            state = CRC_TABLE[(state ^ (word >> shift)) & 0xFF] ^ (state >> 8)
    return state


def geometry_crc(descs):
    """The builder's check of a rehydrate's geometry descriptions (ValidateRehydrateAccelerationStructure-
    BuildDesc): the count, then each description's flags, index format, index count and vertex count."""
    state = crc_words(0, [len(descs)])
    for desc in descs:
        state = crc_words(state, desc)
    return state


@dataclass(frozen=True)
class GeometryInfo:
    triangles: int
    vertices: int
    index_format: int


def geometry_info(res, geometry, mesh):
    vertex_format = res.deref(res.deref(geometry + 0x08) + 0x40)
    vertices = res.u32(vertex_format + rpf9_model.VERTEX_COUNT_AT) >> rpf9_model.VERTEX_COUNT_SHIFT
    index_buffer = res.deref(geometry + 0x10)
    wide = res.deref(geometry + 0x40) is None and index_buffer is not None and \
        res.u16(index_buffer + 0xC) & rpf9_model.INDEX_SIZE_MASK == 4
    return GeometryInfo(len(mesh.triangles), vertices, INDEX_R32 if wide else INDEX_R16)


def leaf_usage(structure, count):
    """Per BVH geometry: (distinct triangles named, highest triangle named or -1, opaque flag options)."""
    leaves, out = structure.leaves, []
    order = np.argsort(leaves.geometry, kind='stable')
    bounds = np.searchsorted(leaves.geometry[order], np.arange(count + 1))
    for g in range(count):
        own = order[bounds[g]:bounds[g + 1]]
        if not len(own):
            out.append((0, -1, (OPAQUE_FLAG, 0)))
            continue
        pairs = leaves.pair[own]
        named = np.unique(np.concatenate([leaves.primitive[own], pairs[pairs >= 0]]))
        opaque = OPAQUE_FLAG if (leaves.flags[own] & OPAQUE_FLAG).all() else 0
        out.append((len(named), int(named[-1]), (opaque,)))
    return out


def candidates(usage, infos):
    """Drawable geometries each BVH geometry may be: every triangle named first, else room for the highest."""
    out = []
    for named, highest, _ in usage:
        exact = [d for d, info in enumerate(infos) if info.triangles == named]
        out.append(exact or [d for d, info in enumerate(infos) if info.triangles > highest])
    return out


def solve_order(usage, infos, target, budget):
    """Depth-first search for an assignment of BVH geometries to drawable ones whose CRC is the target: a few
    increasing runs, a geometry used twice only in a row (fragments describe only some of the hashed
    geometries). The CRC is carried per depth, so each step costs one description. Returns (order or None,
    steps left)."""
    options = candidates(usage, infos)
    count, total = len(usage), len(infos)
    used = [0] * total
    chosen, states, runs = [], [crc_words(0, [count])], [0]
    stack = [iter([(d, f) for d in options[0] for f in usage[0][2]])] if count else []
    while stack and budget > 0:
        budget -= 1
        step = next(stack[-1], None)
        if step is None:
            stack.pop()
            if chosen:
                used[chosen.pop()] -= 1
                states.pop()
                runs.pop()
            continue
        d, flag = step
        again = bool(chosen) and chosen[-1] == d
        if used[d] and not (again and used[d] == 1):
            continue
        new_runs = runs[-1] + (1 if chosen and d < chosen[-1] else 0)
        if new_runs >= MOST_RUNS:
            continue
        info = infos[d]
        state = crc_words(states[-1], (flag, info.index_format, 3 * info.triangles, info.vertices))
        if len(chosen) + 1 == count:
            if state == target:
                return chosen + [d], budget
            continue
        chosen.append(d)
        used[d] += 1
        states.append(state)
        runs.append(new_runs)
        position = len(chosen)
        stack.append(iter([(e, f) for e in options[position] for f in usage[position][2]]))
    return None, budget


def geometry_order(structure, infos):
    """[drawable geometry position] per BVH geometry, proven by the header's CRC; None when none is found
    within the search budget."""
    named = int(structure.leaves.geometry.max()) + 1 if len(structure.leaves.geometry) else 0
    budget = MOST_STEPS
    for count in range(max(named, 1), 2 * len(infos) + 1):
        order, budget = solve_order(leaf_usage(structure, count), infos, structure.header.geometry_crc, budget)
        if order is not None or budget <= 0:
            return order
    return None


# --- the structure's frame ---------------------------------------------------------------------------
FRAME_IDENTITY = 0x7F7F7F               # header +0x3C when the frame is the geometry's own
FRAME_ORIENTATION_SHIFT, FRAME_ORIENTATION_MASK = 24, 0x3F
FRAME_CENTERED, FRAME_SCALED = 1 << 30, 1 << 31
FLOAT_EXPONENT_BIAS = 127


@dataclass(frozen=True)
class Frame:
    """The frame a structure is built in (header +0x3C; XboxBvhBuilder sub_180015490 applies it to every
    geometry's transform): x' = scale * (x - center). center is the header bounds' middle on axes the
    bounds do not span 0 (bit 30); scale is 2^(byte - 127) per axis from bytes 0-2 (bit 31). Bits 24-29
    pick one of 64 quarter-turn orientations; only orientation 0 (none) is read here."""
    center: np.ndarray
    scale: np.ndarray

    @classmethod
    def of(cls, header):
        word = header.word_15
        zero, one = np.zeros(3), np.ones(3)
        if word == FRAME_IDENTITY:
            return cls(zero, one)
        orientation = (word >> FRAME_ORIENTATION_SHIFT) & FRAME_ORIENTATION_MASK
        if orientation:
            raise ValueError('frame orientation %d is not read (header +0x3C %#x)' % (orientation, word))
        low, high = np.array(header.low, np.float32), np.array(header.high, np.float32)
        center = zero
        if word & FRAME_CENTERED:
            center = np.where((high < 0) | (low > 0), (high + low) * np.float32(0.5), 0).astype(np.float64)
        scale = one
        if word & FRAME_SCALED:
            scale = 2.0 ** (np.array([word & 0xFF, word >> 8 & 0xFF, word >> 16 & 0xFF]) - FLOAT_EXPONENT_BIAS)
        return cls(center, scale)

    def into(self, points):
        return (points - self.center) * self.scale

    def out_of(self, points):
        return points / self.scale + self.center


# --- rehydration -------------------------------------------------------------------------------------
def geometry_leaf_vertices(leaves, own, mesh):
    """(len(own), 4, 3): vertices of the leaves `own` (all naming one geometry) from `mesh`, placed as the
    builder places them: a single triangle in slots 0-2; a pair's three in the slots its rotation byte
    picks and the second triangle's other vertex in slot 3."""
    out = np.full((len(own), 4, 3), np.nan)
    first = mesh.triangles[leaves.primitive[own]]
    single = leaves.pair[own] < 0
    out[single, :3] = mesh.positions[first[single]]
    paired = np.nonzero(~single)[0]
    if not len(paired):
        return out
    rotation = leaves.rotation[own[paired]]
    low, high = rotation & 3, (rotation >> 2) & 3
    slots = np.zeros((len(paired), 3), np.int64)
    rows = np.arange(len(paired))
    for source, field in enumerate((low, high, 3 - low - high)):
        slots[rows, VERTEX_SLOT[field]] = first[paired][:, source]
    second = mesh.triangles[leaves.pair[own[paired]]]
    fourth = rotation >> 4
    pick = np.where(fourth & 3 == 2, 0, np.where(fourth & 0xC == 8, 1, 2))
    out[paired] = mesh.positions[np.column_stack([slots, second[rows, pick]])]
    return out


def place(points, transform):
    return points if transform is None else points @ transform[:, :3].T + transform[:, 3]


def leaf_vertices(structure, meshes, transform=None):
    """(leaves, 4, 3): each leaf node's vertices (slot 3 NaN for a single triangle); meshes[g] the Mesh of
    BVH geometry g; transform a 3x4 or None."""
    leaves = structure.leaves
    out = np.full((len(leaves.geometry), 4, 3), np.nan)
    for g in np.unique(leaves.geometry):
        own = np.nonzero(leaves.geometry == g)[0]
        out[own] = geometry_leaf_vertices(leaves, own, meshes[g])
    return place(out, transform)


def leaf_triangles(structure, meshes, transform=None):
    """(positions (k, 3), triangles (t, 3)): every leaf's triangle and paired triangle, from its geometry."""
    leaves, corners = structure.leaves, []
    for g in np.unique(leaves.geometry):
        own = leaves.geometry == g
        mesh = meshes[g]
        pairs = leaves.pair[own]
        corners.append(mesh.positions[mesh.triangles[leaves.primitive[own]]].reshape(-1, 3))
        corners.append(mesh.positions[mesh.triangles[pairs[pairs >= 0]]].reshape(-1, 3))
    positions = np.concatenate(corners) if corners else np.zeros((0, 3))
    if transform is not None:
        positions = positions @ transform[:, :3].T + transform[:, 3]
    return positions, np.arange(len(positions)).reshape(-1, 3)


def leaf_boxes(structure, vertices):
    """(low, high) per leaf and child kind: kind 0 slots 0-2 (0-3 with BOTH_TRIANGLES), kind 1 slots 1-3."""
    both = (structure.leaves.flags & BOTH_TRIANGLES) != 0
    first = np.where(both[:, None, None], vertices, vertices[:, [0, 1, 2, 2]])
    second = vertices[:, [1, 2, 3, 3]]
    with warnings.catch_warnings():
        warnings.simplefilter('ignore', RuntimeWarning)           # single triangles have no slot 3
        low = np.stack([np.nanmin(first, 1), np.nanmin(second, 1)], 1)
        high = np.stack([np.nanmax(first, 1), np.nanmax(second, 1)], 1)
    return low, high


HALF_SMALLEST = 2.0 ** -14                 # the Box16 pass's clamp around zero
HALF_DROP_BITS = 8191                     # float mantissa bits a half does not keep


def round_half(values, down):
    """Values to half floats rounded outward as the game's Box16Rehydration pass does, back as floats:
    the float's 13 low mantissa bits rounded away from (outward) or toward zero, the result kept at least
    2^-14 from zero outward or set to 0 inward, then converted to half."""
    v = np.asarray(values, np.float32)
    bits = v.view(np.uint32).astype(np.int64)
    outward = v < 0 if down else v > 0
    bits = ((bits + np.where(outward, HALF_DROP_BITS, 0)) & ~HALF_DROP_BITS & 0xFFFFFFFF).astype(np.uint32)
    r = bits.view(np.float32).astype(np.float64)
    if down:
        r = np.where(outward, np.minimum(r, -HALF_SMALLEST), np.where(r < HALF_SMALLEST, 0.0, r))
    else:
        r = np.where(outward, np.maximum(r, HALF_SMALLEST), np.where(r > -HALF_SMALLEST, 0.0, r))
    with np.errstate(over='ignore', invalid='ignore'):
        r = np.where(np.isnan(v), np.nan, r).astype(np.float16).astype(np.float64)
    return r


@dataclass
class Boxes:
    """Rehydrated boxes in the structure's frame (see Frame): low, high (n, 4, 3) per node and child, NaN
    where the child has none."""
    low: np.ndarray
    high: np.ndarray
    tight_low: np.ndarray       # the children's own planes the implicit planes come from
    tight_high: np.ndarray
    exact_low: np.ndarray       # the bounds of the child's triangles, unrounded
    exact_high: np.ndarray


def child_links(structure):
    """(kinds (n, 4), box child node index or -1, leaf index or -1)."""
    nodes = structure.nodes
    kinds = child_kinds(nodes.children)
    offsets = (np.where(kinds >= 0, nodes.children, 0) >> 3) << 6
    order = np.argsort(nodes.offset)
    at = np.clip(np.searchsorted(nodes.offset[order], offsets), 0, max(len(order) - 1, 0))
    node_index = order[at] if len(order) else np.zeros_like(offsets)
    is_box = (kinds == F16_BOX) | (kinds == F32_BOX)
    box = np.where(is_box & (nodes.offset[node_index] == offsets), node_index, -1)
    if np.any(is_box & (box < 0)):
        raise ValueError('a box child points at no box node')
    leaf = np.where((kinds == 0) | (kinds == 1), leaf_indices(structure.header, offsets), -1)
    if np.any(((kinds == 0) | (kinds == 1)) & (leaf < 0)):
        raise ValueError('a triangle child points at no leaf')
    return kinds, box, leaf


def heights(box, count):
    """Height of every node above its deepest box child (0 for nodes without box children)."""
    height = np.zeros(count, np.int64)
    for _ in range(count + 1):
        below = np.where(box >= 0, height[np.maximum(box, 0)] + 1, 0).max(1) if count else height
        if np.array_equal(below, height):
            return height
        height = below
    raise ValueError('box nodes form a cycle')


def rehydrate(structure, vertices):
    """Every box as the game's rehydrate passes write it (Box32Rehydration, Box16Rehydration), lowest nodes
    first, from leaf vertices in the structure's frame: stored planes as stored, the others from the
    child's tight box (a box child's children joined, a triangle child's vertices; f16 nodes round minima
    down and maxima up). Box children are read back from the output, so a child must come before its
    parent in the streams."""
    nodes = structure.nodes
    n = len(nodes)
    kinds, box, leaf = child_links(structure)
    if np.any((box >= 0) & (box >= np.arange(n)[:, None])):
        raise ValueError('a box child comes after its parent in the streams')
    leaf_low, leaf_high = leaf_boxes(structure, vertices)
    shape = (n, CHILDREN, 3)
    low, high = np.full(shape, np.nan), np.full(shape, np.nan)
    tight_low, tight_high = np.full(shape, np.nan), np.full(shape, np.nan)
    is_leaf = leaf >= 0
    tight_low[is_leaf] = leaf_low[leaf[is_leaf], kinds[is_leaf]]
    tight_high[is_leaf] = leaf_high[leaf[is_leaf], kinds[is_leaf]]
    exact_low, exact_high = tight_low.copy(), tight_high.copy()
    f16 = nodes.kind == F16_BOX
    height = heights(box, n)
    for level in range(int(height.max()) + 1 if n else 0):
        rows = np.nonzero(height == level)[0]
        own_box = box[rows]
        has_box = own_box >= 0
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', RuntimeWarning)       # children without boxes are all NaN
            child_low = np.nanmin(low[np.maximum(own_box, 0)], 2)
            child_high = np.nanmax(high[np.maximum(own_box, 0)], 2)
            el, eh = exact_low[rows], exact_high[rows]
            el[has_box] = np.nanmin(exact_low[own_box[has_box]], 1)
            eh[has_box] = np.nanmax(exact_high[own_box[has_box]], 1)
            exact_low[rows], exact_high[rows] = el, eh
        tl, th = tight_low[rows], tight_high[rows]
        tl[has_box], th[has_box] = child_low[has_box], child_high[has_box]
        tight_low[rows], tight_high[rows] = tl, th
        planes = np.concatenate([tl, th], 2)
        rounded = planes.copy()
        half = f16[rows]
        rounded[half, :, :3] = round_half(planes[half, :, :3], True)
        rounded[half, :, 3:] = round_half(planes[half, :, 3:], False)
        stored = nodes.stored[rows]
        planes = np.where(np.isnan(stored), rounded, stored)
        planes[~readable(kinds[rows])] = np.nan
        low[rows], high[rows] = planes[:, :, :3], planes[:, :, 3:]
    return Boxes(low, high, tight_low, tight_high, exact_low, exact_high)


def allowed_boxes(structure):
    """(low, high) (leaves, 2, 3) in the structure's frame: per leaf and child kind, the box all stored
    planes above it allow (stored planes bound their child's triangles exactly; computed planes say
    nothing independent)."""
    nodes = structure.nodes
    n = len(nodes)
    kinds, box, leaf = child_links(structure)
    stored_low = np.where(np.isnan(nodes.stored[:, :, :3]), -np.inf, nodes.stored[:, :, :3])
    stored_high = np.where(np.isnan(nodes.stored[:, :, 3:]), np.inf, nodes.stored[:, :, 3:])
    node_low, node_high = np.full((n, 3), -np.inf), np.full((n, 3), np.inf)
    count = len(structure.leaves.geometry)
    leaf_low, leaf_high = np.full((count, 2, 3), -np.inf), np.full((count, 2, 3), np.inf)
    height = heights(box, n)
    for level in range(int(height.max()) if n else -1, -1, -1):
        rows = np.nonzero(height == level)[0]
        low = np.maximum(node_low[rows][:, None, :], stored_low[rows])
        high = np.minimum(node_high[rows][:, None, :], stored_high[rows])
        child_box, child_leaf, child_kind = box[rows], leaf[rows], kinds[rows]
        has_box = child_box >= 0
        np.maximum.at(node_low, child_box[has_box], low[has_box])
        np.minimum.at(node_high, child_box[has_box], high[has_box])
        has_leaf = child_leaf >= 0
        np.maximum.at(leaf_low, (child_leaf[has_leaf], child_kind[has_leaf]), low[has_leaf])
        np.minimum.at(leaf_high, (child_leaf[has_leaf], child_kind[has_leaf]), high[has_leaf])
    return leaf_low, leaf_high


def outside(vertices, flags, allowed_low, allowed_high):
    """Largest distance of the leaves' child-kind vertices outside their allowed boxes (0 inside)."""
    both = (flags & BOTH_TRIANGLES) != 0
    worst = np.zeros(len(vertices))
    for kind, slots in ((0, [0, 1, 2]), (1, [1, 2, 3])):
        corners = vertices[:, slots]
        if kind == 0:
            corners = np.where(both[:, None, None], vertices[:, [0, 1, 2, 3]], vertices[:, [0, 1, 2, 2]])
        with np.errstate(invalid='ignore'):
            gap = np.maximum(allowed_low[:, kind, None] - corners, corners - allowed_high[:, kind, None])
        worst = np.maximum(worst, np.nan_to_num(np.nanmax(gap.reshape(len(vertices), -1), 1), nan=0.0))
    return worst


ALLOWED_SLACK = 1e-3                   # metres a vertex may sit outside a stored plane (float32 vs decoded)


def parent_slots(structure):
    """(node, slot) pointing at each leaf's kind-0 child (-1 when none)."""
    kinds, _, leaf = child_links(structure)
    count = len(structure.leaves.geometry)
    node, slot = np.full(count, -1), np.full(count, -1)
    rows, slots = np.nonzero(leaf >= 0)
    node[leaf[rows, slots]], slot[leaf[rows, slots]] = rows, slots
    return node, slot


def sibling_bounds(structure, boxes, own):
    """(low, high) per leaf in `own`: its parent node's other children joined (exact bounds, frame)."""
    node, slot = parent_slots(structure)
    low, high = boxes.exact_low[node[own]].copy(), boxes.exact_high[node[own]].copy()
    low[np.arange(len(own)), slot[own]], high[np.arange(len(own)), slot[own]] = np.inf, -np.inf
    return np.nanmin(np.where(np.isnan(low), np.inf, low), 1), np.nanmax(np.where(np.isnan(high), -np.inf, high), 1)


def joined_area(low, high, corners):
    """Summed surface area of each sibling box joined with its leaf's corners."""
    with np.errstate(invalid='ignore'):
        low = np.minimum(low, np.nanmin(corners, 1))
        high = np.maximum(high, np.nanmax(corners, 1))
    d = high - low
    return float(np.nansum(d[:, 0] * d[:, 1] + d[:, 1] * d[:, 2] + d[:, 0] * d[:, 2]))


def refine_order(structure, order, infos, meshes, transform, frame):
    """The CRC cannot tell apart geometries whose descriptions are equal (flags, index format and counts).
    Each BVH geometry takes, among equal-description geometries, one its leaves fit under the stored
    planes (stored planes are exact bounds); when several fit, the one that keeps its leaves' parent boxes
    smallest (the builder made the tree tight around the true positions). Returns (order, chosen by
    tightness: [(BVH geometry, [fitting drawable geometries])])."""
    leaves = structure.leaves
    allowed_low, allowed_high = allowed_boxes(structure)
    slack = ALLOWED_SLACK * frame.scale.max()
    order, by_tightness, current_boxes = list(order), [], None
    for g, current in enumerate(order):
        equal = [d for d, info in enumerate(infos) if info == infos[current]]
        own = np.nonzero(leaves.geometry == g)[0]
        if len(equal) < 2 or not len(own):
            continue
        corners = {d: frame.into(place(geometry_leaf_vertices(leaves, own, meshes[d]), transform)) for d in equal}
        fitting = [d for d in equal if outside(corners[d], leaves.flags[own], allowed_low[own],
                                               allowed_high[own]).max(initial=0) <= slack]
        if len(fitting) == 1:
            order[g] = fitting[0]
            continue
        if not fitting:
            continue
        if current_boxes is None:
            current_boxes = rehydrate(structure, frame.into(leaf_vertices(structure, [meshes[d] for d in order],
                                                                           transform)))
        low, high = sibling_bounds(structure, current_boxes, own)
        order[g] = min(fitting, key=lambda d: joined_area(low, high, corners[d]))
        by_tightness.append((g, fitting))
    return order, by_tightness


@dataclass
class Paired:
    """A structure rehydrated against its drawable."""
    root: Root
    hash_matches: bool
    order: list = None          # drawable traced-geometry position per BVH geometry
    meshes: list = None         # the Mesh of each BVH geometry
    ambiguous: list = None      # [(BVH geometry, [fitting candidates])] chosen by tree tightness, not proven
    vertices: np.ndarray = None # leaf vertices in the structure's frame
    boxes: Boxes = None         # in the structure's frame
    frame: Frame = None


def pair(bvh_data, bvh_system_size, model_data, model_system_size, model_version, drawable_index=0):
    """Rehydrates a v15 / v17 structure against drawable `drawable_index` of a model resource: the geometry
    order proven by the header CRC, then every leaf and box. hash_matches tells whether the title would take
    it: some structures fit their drawable's geometry exactly (CRC, bounds) while its geometry hashes have
    changed, and the title refuses those."""
    root = read_root(bvh_data, bvh_system_size)
    res = rpf9_model.Resource(model_data, model_system_size)
    drawable = rpf9_model.resource_drawables(res, model_version)[drawable_index][1]
    traced_hash, geometries = traced_geometries(res, drawable, root.lod)
    hash_matches = traced_hash == root.hash
    meshes = [rpf9_model.geometry_mesh(res, g) for g in geometries]
    order = geometry_order(root.structure, [geometry_info(res, g, m) for g, m in zip(geometries, meshes)])
    if order is None:
        return Paired(root, hash_matches)
    infos = [geometry_info(res, g, m) for g, m in zip(geometries, meshes)]
    frame = Frame.of(root.structure.header)
    order, ambiguous = refine_order(root.structure, order, infos, meshes, root.transform, frame)
    ordered = [meshes[d] for d in order]
    vertices = frame.into(leaf_vertices(root.structure, ordered, root.transform))
    return Paired(root, hash_matches, order, ordered, ambiguous, vertices, rehydrate(root.structure, vertices), frame)


# --- views -------------------------------------------------------------------------------------------
BOX_CORNERS = np.array([[x, y, z] for x in (0, 1) for y in (0, 1) for z in (0, 1)])
BOX_TRIANGLES = np.array([[0, 1, 3], [0, 3, 2], [4, 6, 7], [4, 7, 5], [0, 4, 5], [0, 5, 1],
                          [2, 3, 7], [2, 7, 6], [0, 2, 6], [0, 6, 4], [1, 5, 7], [1, 7, 3]])


def top_boxes(structure, boxes, depth, frame):
    """[(low, high)] in object space of the child boxes of the root and of box nodes down to `depth` levels
    below it."""
    nodes = structure.nodes
    index = {int(o): i for i, o in enumerate(nodes.offset)}
    out, level = [], [structure.header.root]
    for _ in range(depth):
        below = []
        for pointer in level:
            row = index.get(pointer >> 3 << 6) if pointer != NO_CHILD and pointer & 7 in (F16_BOX, F32_BOX) else None
            if row is None:
                continue
            for c in range(CHILDREN):
                low, high = boxes.low[row, c], boxes.high[row, c]
                if np.all(np.isfinite(low)) and np.all(np.isfinite(high)):
                    out.append((frame.out_of(low), frame.out_of(high)))
                below.append(int(nodes.children[row, c]))
        level = below
    return out


def box_mesh(box_list):
    """(positions, triangles) of solid boxes."""
    if not box_list:
        return np.zeros((0, 3)), np.zeros((0, 3), np.int64)
    positions = np.concatenate([low + BOX_CORNERS * (high - low) for low, high in box_list])
    triangles = np.concatenate([BOX_TRIANGLES + 8 * i for i in range(len(box_list))])
    return positions, triangles


TABLE_ROWS = 256                # leaves and nodes listed in a summary


def frame_summary(header):
    try:
        frame = Frame.of(header)
    except ValueError as error:
        return str(error)
    return {'center': frame.center.tolist(), 'scale': frame.scale.tolist()}


def describe_structure(structure):
    h, leaves, nodes = structure.header, structure.leaves, structure.nodes
    return {
        'flags': '%#x' % h.flags, 'dehydrated': h.dehydrated, 'parent links': h.parent_links,
        'header bytes': h.header_bytes, 'geometry crc32c': '%#010x' % h.geometry_crc, 'leaves': h.leaf_count,
        'bounds low': list(h.low), 'bounds high': list(h.high), 'root pointer': '%#x' % h.root,
        'nodes at': '%#x' % h.nodes_at, 'leaves at': '%#x' % h.leaves_at,
        'word 0x2c': '%#x' % h.word_11, 'word 0x38': '%#x' % h.word_14, 'frame (word 0x3c)': '%#x' % h.word_15,
        'frame': frame_summary(h),
        'node ranges': [{'from': '%#x' % a, 'to': '%#x' % b, 'kind': 'f32 box' if k == F32_BOX else 'f16 box'}
                        for a, b, k in structure.ranges],
        'box nodes': len(nodes), 'geometries named': sorted(set(leaves.geometry.tolist())),
        'opaque leaves': int((leaves.flags & OPAQUE_FLAG).sum()), 'paired leaves': int((leaves.pair >= 0).sum()),
        'leaf table (first %d)' % TABLE_ROWS: [
            {'geometry': int(leaves.geometry[i]), 'flags': '%#x' % leaves.flags[i],
             'primitive': int(leaves.primitive[i]), 'pair': int(leaves.pair[i]),
             'rotation': '%#x' % leaves.rotation[i]} for i in range(min(len(leaves.geometry), TABLE_ROWS))],
        'nodes (first %d)' % TABLE_ROWS: [
            {'at': '%#x' % nodes.offset[i], 'kind': 'f16' if nodes.kind[i] == F16_BOX else 'f32',
             'children': ['-' if p == NO_CHILD else '%#x' % p for p in nodes.children[i]],
             'stored planes': int((~np.isnan(nodes.stored[i])).sum())} for i in range(min(len(nodes), TABLE_ROWS))],
    }


def summary(data, version, system_size):
    """Plain description of a BVH resource for viewers."""
    if version == 16:
        return {'kind': 'BvhDwd (dictionary of v15 references)',
                'items': [{'drawable hash': '%08x' % d if d is not None else None,
                           'bvh member hash': '%016x' % n if n is not None else None}
                          for d, n in read_dictionary(data, system_size)]}
    root = read_root(data, system_size)
    return {'kind': 'BvhDrawable' if version == 15 else 'BvhFragment',
            'drawable lod': root.lod, 'selections': ['%#018x' % s for s in root.selections],
            'traced geometry hash': '%#018x' % root.hash, 'transform': root.transform.tolist(),
            'structure': describe_structure(root.structure)}
