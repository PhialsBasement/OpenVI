"""Drawables (RPF9 resource version 2): models, geometries, vertex streams and triangles.

Structure (matches GTA V's drawable where checked; each field verified on game data):
  drawable +0x20 bounding sphere {centre xyz, radius}, +0x30 box min, +0x40 box max,
           +0x50.. +0x68 pointers to LOD model lists (high, medium, low, very low), each
           {ptr, u16 count, u16 cap}
  model    +0x08 geometry list {ptr, u16 count, u16 cap}, +0x18 bounds, +0x20 shader mapping
  geometry +0x08 vertex buffer, +0x10 index buffer (or null), +0x40 packed index object (or null)
  buffer   +0x08 u32 element count, +0x0c u16 element size (low 12 bits), +0x0e u16 kind (8 index,
           9 vertex), +0x18 data pointer, +0x40 vertex format (vertex buffers)
  vertex format (0x140 bytes): u32 stream offset per slot (52 slots, 0x80 = none), +0xd0 u8 element size
           per slot, +0x104 u8 DXGI format per slot, +0x138 u32 vertex count << 10
Packed positions (slot 0, format 0x10): the vertex data starts with a 0x80-byte header (+0x60 origin,
+0x70 scale: 3 floats each, for fields A, B, C; +0x6c the axis that gets the 16-bit field), then 8 bytes
per vertex: A = bytes 1-3 (24 bit), B = byte 0 | bytes 4-5 << 8 (24 bit), C = bytes 6-7 (16 bit), each
origin + q * scale. A, B, C are axes (z, y, x) with x swapped for the 16-bit axis.
Normals (format 0x29): octahedral, 10 bits each in bits 0-9 and 10-19 (bits 20-31 kept raw).
Texture coordinates (format 0x26, R16G16_SINT): 8192 = 1.0 (unused sets hold (0, 8192)).
Packed indices (meshlets): u32 0x80000000 | flags (bits 16-30) | u16 meshlets, u32 triangles, u32 vertices; per meshlet 16 bytes
(word 1 = first vertex | first triangle << 16); triangles as u32 of three 7-bit meshlet-local indices;
then the u16 vertex list mapping meshlet-local slots to vertices.
"""
import struct
from dataclasses import dataclass, field

import numpy as np

SYSTEM_BASE, GRAPHICS_BASE = 0x50000000, 0x60000000
LOD_LISTS = (0x50, 0x58, 0x60, 0x68)
FORMAT_SLOTS = 52
NO_STREAM = 0x80
SIZES_AT, FORMATS_AT = 0xD0, 0x104
VERTEX_COUNT_AT, VERTEX_COUNT_SHIFT = 0x138, 10
POSITION_SLOT, NORMAL_SLOT, TEXCOORD0_SLOT = 0, 4, 28
POSITION_HEADER = 0x80
MESHLET_FLAG = 0x80000000
MESHLET_COUNT_MASK = 0xFFFF   # bits 16+ are flags (18, 29, 30 seen; meaning unknown)
MESHLET_BYTES = 16
LOCAL_INDEX_BITS, LOCAL_INDEX_MASK = 7, 0x7F
INDEX_SIZE_MASK = 0xFFF
TEXCOORD_ONE = 8192
OCT_HALF = 511.5
# Slot meanings inferred from formats and contents (see research/packs/README.md)
SLOT_NAMES = {0: 'position', 4: 'normal', 9: 'tangent', 11: 'binormal', 16: 'blend_weights',
              20: 'blend_indices', 24: 'colour0', 25: 'colour1', 26: 'colour2',
              28: 'texcoord0', 29: 'texcoord1', 30: 'texcoord2', 31: 'texcoord3'}


@dataclass
class Mesh:
    positions: np.ndarray                      # (n, 3) float
    triangles: np.ndarray                      # (t, 3) vertex indices
    streams: dict = field(default_factory=dict)  # slot name -> (n, k) array

    @property
    def normals(self):
        return self.streams.get('normal')


class Resource:
    """Pointer-addressed view of a decoded resource (system part, then graphics part)."""

    def __init__(self, data, system_size):
        self.data, self.system_size = data, system_size

    def at(self, address):
        if SYSTEM_BASE <= address < GRAPHICS_BASE:
            offset = address - SYSTEM_BASE
        elif GRAPHICS_BASE <= address < GRAPHICS_BASE + len(self.data):
            offset = self.system_size + address - GRAPHICS_BASE
        else:
            raise ValueError('address %#x outside the resource' % address)
        if offset >= len(self.data):
            raise ValueError('address %#x past the end' % address)
        return offset

    def u16(self, offset):
        return struct.unpack_from('<H', self.data, offset)[0]

    def u32(self, offset):
        return struct.unpack_from('<I', self.data, offset)[0]

    def ptr(self, offset):
        return struct.unpack_from('<Q', self.data, offset)[0]

    def deref(self, offset):
        """File offset a pointer at offset points to, or None for null."""
        address = self.ptr(offset)
        return self.at(address) if address else None

    def array(self, offset):
        """File offsets of the objects of a {ptr, u16 count} pointer array."""
        base, count = self.deref(offset), self.u16(offset + 8)
        if base is None:
            return []
        return [self.deref(base + 8 * i) for i in range(count)]

    def buffer(self, offset):
        """Bytes of a buffer object."""
        count, size = self.u32(offset + 8), self.u16(offset + 0xC) & INDEX_SIZE_MASK
        start = self.deref(offset + 0x18)
        if start is None or start + count * size > len(self.data):
            raise ValueError('buffer at %#x runs past the resource' % offset)
        return self.data[start:start + count * size]


def lod_models(res, drawable=0):
    """[(lod index, model offset)] of a drawable."""
    out = []
    for lod, at in enumerate(LOD_LISTS):
        models = res.deref(drawable + at)
        if models is None:
            continue
        out += [(lod, model) for model in res.array(models) if model is not None]
    return out


def field_axes(narrow_axis):
    """Axes (0 x, 1 y, 2 z) of packed fields A, B, C: (z, y, x) with x swapped for the 16-bit axis."""
    axes = [2, 1, 0]
    axes[axes.index(narrow_axis)], axes[2] = axes[2], narrow_axis
    return axes


def packed_positions(vertex_data, raw):
    origin = np.array(struct.unpack_from('<3f', vertex_data, 0x60))
    narrow_axis = struct.unpack_from('<I', vertex_data, 0x6C)[0]
    scale = np.array(struct.unpack_from('<3f', vertex_data, 0x70))
    if narrow_axis > 2:
        raise ValueError('position mode %d' % narrow_axis)
    packed = np.frombuffer(raw, dtype='<u8')
    a = (packed >> np.uint64(8)) & np.uint64(0xFFFFFF)
    b = (packed & np.uint64(0xFF)) | (((packed >> np.uint64(32)) & np.uint64(0xFFFF)) << np.uint64(8))
    c = packed >> np.uint64(48)
    fields = origin + np.stack([a, b, c], axis=1).astype(np.float64) * scale
    out = np.empty_like(fields)
    out[:, field_axes(narrow_axis)] = fields
    return out


def unorm10_vector(raw):
    """R10G10B10A2 as a [-1, 1] vector (0x200 = 0) plus the 2-bit w."""
    u = np.frombuffer(raw, dtype='<u4')
    xyz = np.stack([((u >> s) & 0x3FF) / OCT_HALF - 1 for s in (0, 10, 20)], axis=1)
    return np.column_stack([xyz, u >> 30])


def octahedral(raw):
    """Unit vectors from bits 0-9 and 10-19 (octahedral map); bits 20-31 appended raw."""
    u = np.frombuffer(raw, dtype='<u4')
    a, b = (u & 0x3FF) / OCT_HALF - 1, ((u >> 10) & 0x3FF) / OCT_HALF - 1
    z = 1 - np.abs(a) - np.abs(b)
    x = np.where(z < 0, (1 - np.abs(b)) * np.sign(a), a)
    y = np.where(z < 0, (1 - np.abs(a)) * np.sign(b), b)
    v = np.stack([x, y, z], axis=1)
    v /= np.linalg.norm(v, axis=1, keepdims=True) + 1e-12
    return np.column_stack([v, u >> 20])


DECODERS = {  # DXGI format -> bytes of one stream -> (n, k) array
    # 0x02 / 0x0A (slot 33, character items): not float data (NaNs as floats); kept as raw words
    0x02: lambda raw: np.frombuffer(raw, dtype='<u4').reshape(-1, 4).astype(np.int64),
    0x06: lambda raw: np.frombuffer(raw, dtype='<f4').reshape(-1, 3).astype(np.float64),
    0x0A: lambda raw: np.frombuffer(raw, dtype='<u2').reshape(-1, 4).astype(np.int64),
    0x10: lambda raw: np.frombuffer(raw, dtype='<f4').reshape(-1, 2).astype(np.float64),
    0x18: unorm10_vector,
    0x29: octahedral,
    0x1C: lambda raw: np.frombuffer(raw, dtype=np.uint8).reshape(-1, 4) / 255.0,
    0x1E: lambda raw: np.frombuffer(raw, dtype=np.uint8).reshape(-1, 4).astype(np.int64),
    0x03: lambda raw: np.frombuffer(raw, dtype='<u4').reshape(-1, 4).astype(np.int64),
    0x26: lambda raw: np.frombuffer(raw, dtype='<i2').reshape(-1, 2) / TEXCOORD_ONE,
    0x3E: lambda raw: np.frombuffer(raw, dtype=np.uint8).reshape(-1, 1).astype(np.int64),
    0x39: lambda raw: np.frombuffer(raw, dtype='<u2').reshape(-1, 1).astype(np.int64),
    0x0C: lambda raw: np.frombuffer(raw, dtype='<u2').reshape(-1, 4).astype(np.int64),
}


def vertex_streams(res, vertex_buffer):
    """(positions, {slot name: array}) of a vertex buffer."""
    fmt = res.deref(vertex_buffer + 0x40)
    if fmt is None:
        raise ValueError('vertex buffer without a format')
    count = res.u32(fmt + VERTEX_COUNT_AT) >> VERTEX_COUNT_SHIFT
    vertex_data = res.buffer(vertex_buffer)
    positions, streams = None, {}
    for slot in range(FORMAT_SLOTS):
        offset, size = res.u32(fmt + 4 * slot), res.data[fmt + SIZES_AT + slot]
        dxgi = res.data[fmt + FORMATS_AT + slot]
        if size == 0:
            continue
        if offset + size * count > len(vertex_data):
            raise ValueError('slot %d runs past the vertex buffer' % slot)
        raw = vertex_data[offset:offset + size * count]
        if slot == POSITION_SLOT and dxgi == 0x10:
            positions = packed_positions(vertex_data, raw)
            continue
        if dxgi not in DECODERS:
            raise ValueError('slot %d: unknown vertex format %#x' % (slot, dxgi))
        values = DECODERS[dxgi](raw)
        if slot == POSITION_SLOT:
            positions = values
            continue
        streams[SLOT_NAMES.get(slot, 'slot%d' % slot)] = values
    if positions is None:
        raise ValueError('vertex buffer without positions')
    return positions, streams


def meshlet_triangles(index_data):
    """(t, 3) vertex indices from a packed (meshlet) index buffer."""
    head, total_tris, total_verts = struct.unpack_from('<3I', index_data, 0)
    if not head & MESHLET_FLAG:
        raise ValueError('packed index buffer without the meshlet flag: %#x' % head)
    meshlets = head & MESHLET_COUNT_MASK
    starts = [struct.unpack_from('<HH', index_data, 12 + MESHLET_BYTES * m + 4) for m in range(meshlets)]
    tri_at = 12 + MESHLET_BYTES * meshlets
    vert_at = tri_at + 4 * total_tris
    if vert_at + 2 * total_verts > len(index_data):
        raise ValueError('meshlets run past the index buffer')
    packed = np.frombuffer(index_data[tri_at:vert_at], dtype='<u4')
    local = np.stack([(packed >> (LOCAL_INDEX_BITS * k)) & LOCAL_INDEX_MASK for k in range(3)], axis=1)
    vertex_list = np.frombuffer(index_data[vert_at:vert_at + 2 * total_verts], dtype='<u2')
    first_vertex = np.zeros(total_tris, dtype=np.int64)
    bounds = [t for _, t in starts] + [total_tris]
    for m, (v0, _) in enumerate(starts):
        first_vertex[bounds[m]:bounds[m + 1]] = v0
    slots = local + first_vertex[:, None]
    if len(slots) and slots.max() >= total_verts:
        raise ValueError('meshlet slot %d >= %d listed vertices' % (slots.max(), total_verts))
    return vertex_list[slots].astype(np.int64)


def plain_triangles(res, index_buffer):
    size = res.u16(index_buffer + 0xC) & INDEX_SIZE_MASK
    dtype = {2: '<u2', 4: '<u4'}.get(size)
    if dtype is None:
        raise ValueError('index size %d' % size)
    indices = np.frombuffer(res.buffer(index_buffer), dtype=dtype).astype(np.int64)
    return indices[:len(indices) // 3 * 3].reshape(-1, 3)


def geometry_mesh(res, geometry):
    vertex_buffer = res.deref(geometry + 0x08)
    if vertex_buffer is None:
        raise ValueError('geometry without a vertex buffer')
    positions, streams = vertex_streams(res, vertex_buffer)
    packed_index = res.deref(geometry + 0x40)
    index_buffer = res.deref(geometry + 0x10)
    if packed_index is not None:
        triangles = meshlet_triangles(res.buffer(res.deref(packed_index)))
    elif index_buffer is not None:
        triangles = plain_triangles(res, index_buffer)
    else:
        raise ValueError('geometry without indices')
    if len(triangles) and triangles.max() >= len(positions):
        raise ValueError('index %d >= vertex count %d' % (triangles.max(), len(positions)))
    return Mesh(positions, triangles, streams)


def drawable_meshes(res, drawable=0):
    """[(lod, model offset, geometry index, Mesh)] of a drawable."""
    out = []
    for lod, model in lod_models(res, drawable):
        for g, geometry in enumerate(res.array(model + 0x08)):
            out.append((lod, model, g, geometry_mesh(res, geometry)))
    return out


SKELETON_AT = 0x18                      # in a drawable; null for unskinned props
BONE_COUNT_AT = 0x6C
INVERSE_BIND_AT, LOCAL_AT, PARENTS_AT, NAMES_AT = 0x30, 0x38, 0x40, 0x48
NO_PARENT = 0xFFFF
TRIE_HEADER, TRIE_RECORD = 4, 6


@dataclass
class Bone:
    name: str
    parent: int | None
    local: np.ndarray          # 4x4, relative to the parent, row vectors (translation in row 3)
    inverse_bind: np.ndarray   # 4x4, object space to bone space


def trie_names(res, blob):
    """{bone index: name} from a skeleton's name trie.

    Header {u16 names, u16 trie bytes}; records {u16 next sibling, u16 first child (relative, 0 = none),
    s16 value (relative; > 0 points at the u16 bone index stored after the trie), label}. A name is the
    concatenation of labels from the top down."""
    count, size = struct.unpack_from('<HH', res.data, blob)
    names = {}
    pending = [(TRIE_HEADER, '')]
    while pending:
        pos, prefix = pending.pop()
        while pos:
            if pos + TRIE_RECORD > size:
                raise ValueError('trie record at %d runs past %d' % (pos, size))
            sibling, child, value = struct.unpack_from('<HHh', res.data, blob + pos)
            name = prefix + res.data[blob + pos + TRIE_RECORD:blob + size].split(b'\0')[0].decode('latin-1')
            if value > 0:
                names[struct.unpack_from('<H', res.data, blob + pos + value)[0]] = name
            if child:
                pending.append((pos + child, name))
            pos = pos + sibling if sibling else 0
    if len(names) != count:
        raise ValueError('trie holds %d names, header says %d' % (len(names), count))
    return names


def matrices(res, offset, count):
    """count 4x4 matrices; column 3 of rows 0-2 is not matrix data and is cleared."""
    m = np.frombuffer(res.data, dtype='<f4', count=16 * count, offset=res.deref(offset)).reshape(count, 4, 4)
    m = m.astype(np.float64)
    m[:, :3, 3] = 0
    m[:, 3, 3] = 1
    return m


def skeleton(res, drawable=0):
    """[Bone] of a drawable, empty if it has no skeleton."""
    at = res.deref(drawable + SKELETON_AT)
    if at is None:
        return []
    count = res.u16(at + BONE_COUNT_AT)
    names = trie_names(res, res.deref(at + NAMES_AT)) if res.ptr(at + NAMES_AT) else {}
    parents = struct.unpack_from('<%dH' % count, res.data, res.deref(at + PARENTS_AT))
    local, inverse = matrices(res, at + LOCAL_AT, count), matrices(res, at + INVERSE_BIND_AT, count)
    return [Bone(names.get(i, 'bone%d' % i), None if parents[i] == NO_PARENT else parents[i], local[i], inverse[i])
            for i in range(count)]


def bind_pose(bones):
    """Object-space transform of each bone: its local transform composed down from the root."""
    world = []
    for bone in bones:
        world.append(bone.local if bone.parent is None else bone.local @ world[bone.parent])
    return world


DRAWABLE, DRAWABLE_HOLDER, DRAWABLE_DICTIONARY = 2, 3, 4   # resource versions
HOLDER_DRAWABLE_AT = 0x18
DICTIONARY_HASHES_AT, DICTIONARY_ITEMS_AT = 0x20, 0x30


def resource_drawables(res, version):
    """[(name hash or None, drawable offset)] of a model resource (versions 2, 3, 4)."""
    if version == DRAWABLE:
        return [(None, 0)]
    if version == DRAWABLE_HOLDER:
        drawable = res.deref(HOLDER_DRAWABLE_AT)
        return [] if drawable is None else [(None, drawable)]
    if version == DRAWABLE_DICTIONARY:
        hashes = res.deref(DICTIONARY_HASHES_AT)
        items = res.array(DICTIONARY_ITEMS_AT)
        return [(res.u32(hashes + 4 * i) if hashes is not None else None, d)
                for i, d in enumerate(items) if d is not None]
    raise ValueError('resource version %d is not a model' % version)


VERTEX_SET_BUFFERS_AT = 0x10   # resource version 18: {ptr, u16 count} of vertex buffer objects


def vertex_buffer_set(res):
    """[(positions, streams)] of a version-18 resource: vertex buffers only (no indices), each with its own
    vertex format; what they attach to is not known."""
    return [vertex_streams(res, buffer) for buffer in res.array(VERTEX_SET_BUFFERS_AT) if buffer is not None]


def obj_text(meshes):
    """Wavefront OBJ of [(name, Mesh)] with normals and texcoord0 where present."""
    lines, base = [], 1
    for name, mesh in meshes:
        lines.append('o %s' % name)
        lines += ['v %.6f %.6f %.6f' % tuple(p) for p in mesh.positions]
        normal, uv = mesh.streams.get('normal'), mesh.streams.get('texcoord0')
        if normal is not None:
            lines += ['vn %.4f %.4f %.4f' % tuple(n[:3]) for n in normal]
        if uv is not None:
            lines += ['vt %.6f %.6f' % (u, 1 - v) for u, v in uv]
        for tri in mesh.triangles + base:
            corner = ['%d/%s/%s' % (i, i if uv is not None else '', i if normal is not None else '') for i in tri]
            lines.append('f ' + ' '.join(c.rstrip('/') for c in corner))
        base += len(mesh.positions)
    return '\n'.join(lines) + '\n'
