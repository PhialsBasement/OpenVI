"""Navmeshes (RPF9 resource version 79): vertices, polygons and polygon adjacency.

Layout (as GTA V's navmesh where checked; each field verified on game data):
  root +0x60 f32 size xyz, +0x70 vertex list, +0x80 index list, +0x88 edge list, +0x98 polygon list,
       +0xa0 sector tree, whose root starts with the mesh's AABB min (vec4) and max (vec4)
  list {vtable u64, u32 item count, parts pointer, offsets pointer, u32 part count};
       part {items pointer, u32 count, u32}
  vertex: u16 xyz, position = AABB min + q / 65535 * size
  index:  u16 vertex index
  edge (12 bytes, one per index): +0 u32 (0xffffffff on open edges; meaning otherwise not decoded),
       +4 u16 neighbouring polygon (0xffff = none), +8 u32 flags (raw)
  polygon (44 bytes): +4 u32 first index << 4 | index count; the polygon's edge k runs from its index k to
       index k+1 and is described by the edge record at the same position. Other fields kept raw.
  Meshes with more than 65535 polygons store neighbour indices mod 65536 with no high bits anywhere; the
  neighbour is the candidate (q + 65536 k) that shares the edge, which was unique on every such edge.
"""
import struct
from dataclasses import dataclass

import numpy as np

from rpf9_model import Resource

SIZE_AT = 0x60
VERTICES_AT, INDICES_AT, EDGES_AT, POLYGONS_AT, SECTORS_AT = 0x70, 0x80, 0x88, 0x98, 0xA0
LIST_COUNT_AT, LIST_PARTS_AT, LIST_PART_COUNT_AT = 0x08, 0x10, 0x20
PART_BYTES = 16
VERTEX_BYTES, INDEX_BYTES, EDGE_BYTES, POLYGON_BYTES = 6, 2, 12, 44
POLYGON_RANGE_AT = 4
RANGE_COUNT_BITS, RANGE_COUNT_MASK = 4, 0xF
EDGE_NEIGHBOUR_AT = 4
NO_NEIGHBOUR = 0xFFFF
QUANTUM = 65535.0
NEIGHBOUR_WRAP = 0x10000


@dataclass
class Navmesh:
    vertices: np.ndarray       # (n, 3) positions
    indices: np.ndarray        # (i,) vertex index per polygon corner
    polygons: np.ndarray       # (p, 2) first index, index count
    neighbours: np.ndarray     # (i,) polygon across the edge starting at each index, NO_NEIGHBOUR if none
    edges_raw: np.ndarray      # (i, 12) uint8 edge records
    polygons_raw: np.ndarray   # (p, 44) uint8 polygon records
    aabb_min: np.ndarray
    aabb_max: np.ndarray


def read_list(res, offset, item_bytes):
    """Concatenated items of a paged list, and the list's declared item count."""
    at = res.deref(offset)
    count = res.u32(at + LIST_COUNT_AT)
    parts_at, part_count = res.deref(at + LIST_PARTS_AT), res.u32(at + LIST_PART_COUNT_AT)
    chunks = []
    for i in range(part_count):
        items, n = res.deref(parts_at + PART_BYTES * i), res.u32(parts_at + PART_BYTES * i + 8)
        if items + n * item_bytes > len(res.data):
            raise ValueError('list part runs past the resource')
        chunks.append(res.data[items:items + n * item_bytes])
    data = b''.join(chunks)
    if len(data) != count * item_bytes:
        raise ValueError('list parts hold %d items, list says %d' % (len(data) // item_bytes, count))
    return data, count


def read_navmesh(data, system_size):
    res = Resource(data, system_size)
    sectors = res.deref(SECTORS_AT)
    aabb_min = np.array(struct.unpack_from('<3f', data, sectors))
    aabb_max = np.array(struct.unpack_from('<3f', data, sectors + 16))
    size = np.array(struct.unpack_from('<3f', data, SIZE_AT))
    raw, count = read_list(res, VERTICES_AT, VERTEX_BYTES)
    vertices = aabb_min + np.frombuffer(raw, dtype='<u2').reshape(count, 3) / QUANTUM * size
    raw, index_count = read_list(res, INDICES_AT, INDEX_BYTES)
    indices = np.frombuffer(raw, dtype='<u2').astype(np.int64)
    raw, edge_count = read_list(res, EDGES_AT, EDGE_BYTES)
    if edge_count != index_count:
        raise ValueError('%d edges for %d indices' % (edge_count, index_count))
    edges = np.frombuffer(raw, dtype=np.uint8).reshape(edge_count, EDGE_BYTES)
    neighbours = edges[:, EDGE_NEIGHBOUR_AT:EDGE_NEIGHBOUR_AT + 2].copy().view('<u2').ravel().astype(np.int64)
    raw, polygon_count = read_list(res, POLYGONS_AT, POLYGON_BYTES)
    records = np.frombuffer(raw, dtype=np.uint8).reshape(polygon_count, POLYGON_BYTES)
    ranges = records[:, POLYGON_RANGE_AT:POLYGON_RANGE_AT + 4].copy().view('<u4').ravel().astype(np.int64)
    polygons = np.column_stack([ranges >> RANGE_COUNT_BITS, ranges & RANGE_COUNT_MASK])
    if len(indices) and indices.max() >= count:
        raise ValueError('index %d >= %d vertices' % (indices.max(), count))
    if len(polygons) and (polygons[:, 0] + polygons[:, 1]).max() > index_count:
        raise ValueError('polygon indices run past the index list')
    if len(polygons) > NO_NEIGHBOUR:
        neighbours = unwrap_neighbours(indices, polygons, neighbours)
    return Navmesh(vertices, indices, polygons, neighbours, edges, records, aabb_min, aabb_max)


def unwrap_neighbours(indices, polygons, neighbours):
    """Full polygon indices for a mesh whose neighbour fields hold them mod 65536."""
    corners = [set(indices[first:first + count].tolist()) for first, count in polygons]
    out = neighbours.copy()
    for first, count in polygons:
        for k in range(count):
            q = int(neighbours[first + k])
            if q == NO_NEIGHBOUR:
                continue
            edge = {int(indices[first + k]), int(indices[first + (k + 1) % count])}
            matches = [c for c in range(q, len(polygons), NEIGHBOUR_WRAP) if edge <= corners[c]]
            if len(matches) == 1:
                out[first + k] = matches[0]
    return out


POLYGON_BOX_AT = 0x0C   # i16 min x, max x, min y, max y, min z, max z in whole metres (sub_141196F50)


def polygon_boxes(mesh):
    """(p, 2, 3) integer-metre box of each polygon: [:, 0] min xyz, [:, 1] max xyz."""
    raw = mesh.polygons_raw[:, POLYGON_BOX_AT:POLYGON_BOX_AT + 12].copy().view('<i2').reshape(-1, 3, 2)
    return raw.transpose(0, 2, 1).astype(np.int64)


def polygon_vertices(mesh, p):
    first, count = mesh.polygons[p]
    return mesh.indices[first:first + count]


def triangles(mesh):
    """Fan triangulation of every polygon, (t, 3) vertex indices."""
    out = []
    for first, count in mesh.polygons:
        corner = mesh.indices[first:first + count]
        out += [(corner[0], corner[k], corner[k + 1]) for k in range(1, count - 1)]
    return np.array(out, dtype=np.int64).reshape(-1, 3)
