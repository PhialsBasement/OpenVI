"""Checks rpf9_bounds against a known box and a bounds resource in Xbox 1.0.2.1.

The first check needs nothing; the game check needs the game files and keys.
Run: RPF9_CRYPT_CFG=... RPF9_KEYBANK=... python3 test_rpf9_bounds.py
"""
import collections
import struct
import sys

import numpy as np

from rpf9_bounds import (ARCHETYPE_INVERSE_AT, BOX_FACES, HOLDER_PHYSICS_AT, OPEN_EDGE, box_corners,
                         collision_mesh, holder_physics, read_bound, walk)
from rpf9_model import Resource

# A post's box from a game bound: 4 alternating corners of a 0.074 x 0.097 x 2.828 m box.
POST_CORNERS = np.array([[-1.742, -4.705, 0.0], [-1.816, -4.705, 2.828], [-1.742, -4.802, 2.828],
                         [-1.816, -4.802, 0.0]])
POST_VOLUME = 0.074 * 0.097 * 2.828
# shared_minigame000.rpf, sea cargo collision: mesh counts confirmed by Blender's OBJ importer.
SEA_CARGO_PATH = 'shared_minigame000/levels/americas/map/environment/sea_01/sea_cargo_merged/#0640e64ad3b88384'
SEA_CARGO_TRIANGLES, SEA_CARGO_USED_VERTICES = 8340, 5560
BOX_SLACK = 0.01   # metres
# data.rpf ammo prop (a version-3 holder): archetype name read by hand; 2,838 game archetypes all store
# mass and inertia with exact reciprocals.
AMMO_PATH, AMMO_NAME = 'data/models/weapons/#0d4fdc69d997cede', 'w_ammo_357mag_01_d04_mid'
RECIPROCAL_TOLERANCE = 1e-4


def check_box_from_four_corners(_):
    corners = box_corners(POST_CORNERS)
    stored_found = all(np.abs(corners - c).sum(1).min() < 1e-9 for c in POST_CORNERS)
    directed = collections.Counter((int(a), int(b)) for t in BOX_FACES for a, b in zip(t, np.roll(t, -1)))
    closed = max(directed.values()) == 1 and all(directed[(b, a)] == 1 for a, b in directed)
    volume = sum(np.dot(corners[t[0]], np.cross(corners[t[1]], corners[t[2]])) for t in BOX_FACES) / 6
    return stored_found and closed and abs(volume - POST_VOLUME) < 1e-6


def sea_cargo(browser):
    node = browser.resolve(SEA_CARGO_PATH)
    return read_bound(Resource(node.archive.read(node.entry), node.entry.system_size), 0)


def check_game_vertices_inside_boxes_and_edges_shared(browser):
    for bound, _ in walk(sea_cargo(browser)):
        if ((bound.vertices < bound.box_min - BOX_SLACK) | (bound.vertices > bound.box_max + BOX_SLACK)).any():
            return False
        row_of = {int(p): i for i, p in enumerate(bound.triangle_ids)}
        for e in range(3):
            for tri, neighbour in zip(bound.triangles, bound.neighbours[:, e]):
                if neighbour == OPEN_EDGE:
                    continue
                other = bound.triangles[row_of[int(neighbour)]]
                if not {tri[e], tri[(e + 1) % 3]} <= set(other):
                    return False
    return True


def check_game_collision_mesh_counts(browser):
    vertices, triangles = collision_mesh(sea_cargo(browser))
    return len(triangles) == SEA_CARGO_TRIANGLES and len(np.unique(triangles)) == SEA_CARGO_USED_VERTICES


def check_game_physics_archetype(browser):
    # The ammo prop's archetype: its own name, and mass/inertia times the stored reciprocals = 1.
    node = browser.resolve(AMMO_PATH)
    res = Resource(node.archive.read(node.entry), node.entry.system_size)
    physics = holder_physics(res)
    reciprocals = struct.unpack_from('<4f', res.data, res.deref(HOLDER_PHYSICS_AT) + ARCHETYPE_INVERSE_AT)
    values = (*physics.inertia, physics.mass)
    return physics.name == AMMO_NAME and all(abs(v * r - 1) < RECIPROCAL_TOLERANCE for v, r in zip(values, reciprocals))


OFFLINE = [check_box_from_four_corners]
GAME = [check_game_vertices_inside_boxes_and_edges_shared, check_game_collision_mesh_counts,
        check_game_physics_archetype]


def main():
    from rpf9_fs import Browser
    browser = Browser()
    failed = 0
    for check in OFFLINE + GAME:
        ok = bool(check(browser))
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {check.__name__}")
    total = len(OFFLINE) + len(GAME)
    print(f'{total - failed}/{total} passed')
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
