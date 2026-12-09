"""Physics bounds (RPF9 resource version 6): composite and geometry bounds.

Bound header (as GTA V's phBound, checked on game data): +0x10 u8 type, +0x14 f32 bounding-sphere radius,
+0x20 box max xyz + margin, +0x30 box min xyz, +0x40 centre, +0x50 bounding-sphere centre.
  type 6 composite: +0x70 child bound pointers, +0x78 child transforms (4x4, row vectors, translation
         in row 3), +0x98 u16 child count
  type 5 geometry: +0x88 primitives (16 bytes each), +0x90 vertex scale xyz, +0xa0 vertex offset xyz,
         +0xb0 vertices (int16 xyz: offset + q * scale), +0xd0 u32 vertex count, +0xd4 u32 primitive count
Primitive: byte 3 & 7 is its kind. Triangle (0): u16 vertex indices at +4 (low 15 bits), u16 neighbouring
primitive (index into all primitives) per edge at +10 (0xffff = open edge). Box (3): four u16 corner vertex
indices at +4. Sphere (1), capsule (2), cylinder (4): u16 vertex a at +0, f32 radius at +4, u16 vertex b at +8
(capsule and cylinder: the segment a-b; sphere: centre a). A triangle's bytes 0-2 are kept raw.
"""
import struct
from dataclasses import dataclass, field

import numpy as np

from rpf9_model import Resource

TYPE_AT = 0x10
BOX_MAX_AT, BOX_MIN_AT = 0x20, 0x30
GEOMETRY, COMPOSITE = 5, 6
CHILDREN_AT, TRANSFORMS_AT, CHILD_COUNT_AT = 0x70, 0x78, 0x98
PRIMITIVES_AT, SCALE_AT, OFFSET_AT, VERTICES_AT = 0x88, 0x90, 0xA0, 0xB0
VERTEX_COUNT_AT, PRIMITIVE_COUNT_AT = 0xD0, 0xD4
PRIMITIVE_BYTES = 16
TRIANGLE, SPHERE, CAPSULE, BOX, CYLINDER = 0, 1, 2, 3, 4
KIND_MASK = 7
INDEX_MASK = 0x7FFF
OPEN_EDGE = 0xFFFF
MAX_DEPTH = 8


@dataclass
class Bound:
    kind: int
    box_min: np.ndarray
    box_max: np.ndarray
    children: list = field(default_factory=list)       # [(Bound, 4x4 transform)]
    vertices: np.ndarray | None = None                   # (n, 3)
    triangles: np.ndarray | None = None                  # (t, 3) vertex indices
    neighbours: np.ndarray | None = None                 # (t, 3) primitive index per edge, OPEN_EDGE if none
    triangle_ids: np.ndarray | None = None               # (t,) primitive index of each triangle
    boxes: np.ndarray | None = None                      # (b, 4) corner vertex indices
    spheres: np.ndarray | None = None                    # (s, 2): centre vertex, radius
    capsules: np.ndarray | None = None                   # (c, 3): end vertex a, end vertex b, radius
    cylinders: np.ndarray | None = None                  # (c, 3): end vertex a, end vertex b, radius
    other: list = field(default_factory=list)            # [(kind, 16 raw bytes)] not decoded yet


def read_bound(res, at, depth=0):
    if depth > MAX_DEPTH:
        raise ValueError('bounds nested deeper than %d' % MAX_DEPTH)
    kind = res.data[at + TYPE_AT]
    bound = Bound(kind, np.array(struct.unpack_from('<3f', res.data, at + BOX_MIN_AT)),
                  np.array(struct.unpack_from('<3f', res.data, at + BOX_MAX_AT)))
    if kind == COMPOSITE:
        read_composite(res, at, bound, depth)
    elif kind == GEOMETRY:
        read_geometry(res, at, bound)
    return bound


def read_composite(res, at, bound, depth):
    count = res.u16(at + CHILD_COUNT_AT)
    children, transforms = res.deref(at + CHILDREN_AT), res.deref(at + TRANSFORMS_AT)
    for i in range(count):
        child = res.deref(children + 8 * i)
        if child is None:
            continue
        transform = np.frombuffer(res.data, dtype='<f4', count=16, offset=transforms + 64 * i).reshape(4, 4)
        transform = transform.astype(np.float64)
        transform[:, 3] = (0, 0, 0, 1)
        bound.children.append((read_bound(res, child, depth + 1), transform))


def read_geometry(res, at, bound):
    count, primitive_count = struct.unpack_from('<2I', res.data, at + VERTEX_COUNT_AT)
    scale = np.array(struct.unpack_from('<3f', res.data, at + SCALE_AT))
    offset = np.array(struct.unpack_from('<3f', res.data, at + OFFSET_AT))
    vertex_at, primitive_at = res.deref(at + VERTICES_AT), res.deref(at + PRIMITIVES_AT)
    if vertex_at + 6 * count > len(res.data) or primitive_at + PRIMITIVE_BYTES * primitive_count > len(res.data):
        raise ValueError('geometry bound at %#x runs past the resource' % at)
    quantized = np.frombuffer(res.data, dtype='<i2', count=3 * count, offset=vertex_at).reshape(count, 3)
    bound.vertices = offset + quantized * scale
    records = np.frombuffer(res.data, dtype=np.uint8, count=PRIMITIVE_BYTES * primitive_count,
                            offset=primitive_at).reshape(primitive_count, PRIMITIVE_BYTES)
    words = records.view('<u2').reshape(primitive_count, 8).astype(np.int64)
    kinds = records[:, 3] & KIND_MASK
    triangle, box = kinds == TRIANGLE, kinds == BOX
    bound.triangles = words[triangle, 2:5] & INDEX_MASK
    bound.neighbours = words[triangle, 5:8]
    bound.triangle_ids = np.nonzero(triangle)[0]
    bound.boxes = words[box, 2:6] & INDEX_MASK
    radius = records.view('<f4').reshape(primitive_count, 4)[:, 1].astype(np.float64)
    end_a, end_b = words[:, 0] & INDEX_MASK, words[:, 4] & INDEX_MASK
    sphere, capsule, cylinder = kinds == SPHERE, kinds == CAPSULE, kinds == CYLINDER
    bound.spheres = np.column_stack([end_a[sphere], radius[sphere]])
    bound.capsules = np.column_stack([end_a[capsule], end_b[capsule], radius[capsule]])
    bound.cylinders = np.column_stack([end_a[cylinder], end_b[cylinder], radius[cylinder]])
    known = (TRIANGLE, BOX, SPHERE, CAPSULE, CYLINDER)
    bound.other = [(int(k), bytes(r)) for k, r in zip(kinds, records) if k not in known]
    used = np.concatenate([bound.triangles.ravel(), bound.boxes.ravel(), end_a[sphere | capsule | cylinder],
                           end_b[capsule | cylinder]])
    if len(used) and used.max() >= count:
        raise ValueError('primitive vertex %d >= %d vertices' % (used.max(), count))


HOLDER_PHYSICS_AT, PHYSICS_BOUND_AT = 0x10, 0x20   # drawable holder (v3) -> physics -> composite bound
# Box faces over corners indexed by the signs of the three edges (bit 0: edge a, bit 1: b, bit 2: c)
BOX_FACES = np.array([[0, 2, 1], [1, 2, 3], [4, 5, 6], [5, 7, 6], [0, 1, 4], [1, 5, 4],
                      [2, 6, 3], [3, 6, 7], [0, 4, 2], [2, 4, 6], [1, 3, 5], [3, 7, 5]])
CORNER_SIGNS = np.array([[(i >> k) & 1 for k in range(3)] for i in range(8)]) - 0.5


def read_resource(data, system_size):
    """Root bound of a bounds resource (version 6)."""
    return read_bound(Resource(data, system_size), 0)


ARCHETYPE_NAME_AT, ARCHETYPE_TYPE_FLAGS_AT, ARCHETYPE_INCLUDE_FLAGS_AT = 0x18, 0x28, 0x2C
ARCHETYPE_MASS_INERTIA_AT, ARCHETYPE_INVERSE_AT = 0x40, 0x50   # (Ix, Iy, Iz, mass) and their reciprocals
ARCHETYPE_CLASS_AT, ARCHETYPE_LIMITS_AT, ARCHETYPE_DAMPING_AT = 0x10, 0x60, 0x70
DAMPED_CLASS = 2               # class 0 base (0x40 bytes), 1 physical (0x70), 2 damped (0xD0; sub_14044E500)
DAMPING_VECTORS = 6


@dataclass
class PhysicsArchetype:
    name: str
    type_flags: int
    include_flags: int
    mass: float
    inertia: np.ndarray        # angular inertia about x, y, z
    limits: tuple              # +0x60..+0x6C f32 (physical class accessors, vtable off_1466227B0): +0x60 set by
                               # sub_1401AEDD0; +0x64 a speed-like limit (default 150, compared squared in
                               # sub_1401E49D0); +0x68 a vector clamp (default 2*pi, sub_14527F200 / sub_1402E14C0);
                               # +0x6C reset to 1. Physical names (max speed etc.) are not verified.
    damping: np.ndarray        # (6, 3) +0x70..+0xC0, damped class only (zeroed by sub_14095F760); no reader
                               # found, so their meaning is not verified


def holder_physics(res):
    """Physics archetype of a drawable holder (version 3), or None if it has no physics.

    Mass and inertia at +0x40 are stored with their reciprocals at +0x50 (checked on game data)."""
    at = res.deref(HOLDER_PHYSICS_AT)
    if at is None:
        return None
    name_at = res.deref(at + ARCHETYPE_NAME_AT)
    name = res.data[name_at:name_at + 256].split(b'\0')[0].decode('latin-1') if name_at is not None else ''
    values = struct.unpack_from('<4f', res.data, at + ARCHETYPE_MASS_INERTIA_AT)
    damping = None
    if res.u32(at + ARCHETYPE_CLASS_AT) == DAMPED_CLASS:
        damping = np.frombuffer(res.data, dtype='<f4', count=4 * DAMPING_VECTORS,
                                offset=at + ARCHETYPE_DAMPING_AT).reshape(DAMPING_VECTORS, 4)[:, :3]
    return PhysicsArchetype(name, res.u32(at + ARCHETYPE_TYPE_FLAGS_AT), res.u32(at + ARCHETYPE_INCLUDE_FLAGS_AT),
                            values[3], np.array(values[:3]),
                            struct.unpack_from('<4f', res.data, at + ARCHETYPE_LIMITS_AT),
                            None if damping is None else damping.astype(np.float64))


def holder_bound(res):
    """Collision bound of a drawable holder (version 3, e.g. a vehicle), or None if it has no physics."""
    physics = res.deref(HOLDER_PHYSICS_AT)
    at = res.deref(physics + PHYSICS_BOUND_AT) if physics is not None else None
    return read_bound(res, at) if at is not None else None


def box_edges(corners):
    """The three edge vectors of a box given as 4 alternating corners c0..c3."""
    c0, c1, c2, c3 = corners
    return np.array([c1 + c3 - c0 - c2, c2 + c3 - c0 - c1, c1 + c2 - c0 - c3]) / 2


def box_corners(corners):
    """The 8 corners of a box given as 4 alternating corners, ordered by CORNER_SIGNS."""
    return corners.mean(axis=0) + CORNER_SIGNS @ box_edges(corners)


def geometry_mesh(bound):
    """(vertices, triangles) of a geometry bound: its triangles plus 12 per box (other shapes not meshed)."""
    vertices, triangles = [bound.vertices], [bound.triangles]
    base = len(bound.vertices)
    for box in bound.boxes:
        corners = bound.vertices[box]
        vertices.append(box_corners(corners))
        outward = np.linalg.det(box_edges(corners)) >= 0   # left-handed edges turn the faces inward
        triangles.append((BOX_FACES if outward else BOX_FACES[:, ::-1]) + base)
        base += 8
    return np.concatenate(vertices), np.concatenate(triangles).astype(np.int64)


def collision_mesh(root):
    """(vertices, triangles) of a whole bound tree in the root's space."""
    vertices, triangles, base = [], [], 0
    for bound, transform in walk(root):
        v, t = geometry_mesh(bound)
        vertices.append((np.c_[v, np.ones(len(v))] @ transform)[:, :3])
        triangles.append(t + base)
        base += len(v)
    if not vertices:
        return np.zeros((0, 3)), np.zeros((0, 3), dtype=np.int64)
    return np.concatenate(vertices), np.concatenate(triangles)


def walk(bound, transform=None):
    """Yield (geometry bound, transform to the root) for every geometry bound in the tree."""
    transform = np.eye(4) if transform is None else transform
    if bound.vertices is not None:
        yield bound, transform
    for child, local in bound.children:
        yield from walk(child, local @ transform)
