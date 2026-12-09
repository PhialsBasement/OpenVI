"""Checks rpf9_model against known answers built from the format rules and drawables in Xbox 1.0.2.1.

The first checks need nothing; the game checks need the game files and keys.
Run: RPF9_CRYPT_CFG=... RPF9_KEYBANK=... python3 test_rpf9_model.py
"""
import struct
import sys

import numpy as np

from rpf9_model import HOLDER_DRAWABLE_AT, Resource, bind_pose, drawable_meshes, field_axes, meshlet_triangles, \
    packed_positions, resource_drawables, skeleton, trie_names

X_AXIS, Y_AXIS, Z_AXIS = 0, 1, 2
FIELD_24_MAX, FIELD_16_MAX = 0xFFFFFF, 0xFFFF
# data.rpf: a unit box (v2), a weapon part (v3) and a two-item dictionary (v4); counts read by hand and,
# for the v4 OBJ export, by Blender's OBJ importer.
BOX_PATH = 'data/data/effects/ptfx/drawablesamplers/amb_lights'
BOX_VERTICES, BOX_TRIANGLES = 24, 12
WEAPON_PATH = 'data/models/weapons/#0d4fdc69d997cede'
WEAPON_TRIANGLES = 609
DICTIONARY_PATH = 'data/data/effects/ptfx/drawables/amb_lights'
DICTIONARY_DRAWABLES, DICTIONARY_TRIANGLES = 2, 544 + 344
MIN_NORMAL_AGREEMENT = 0.99
WEAPON_BONES = [('Wpn_LOC_Ammo_d04', None), ('Wpn_LOC_Projectile_d04', 0)]
BIND_TOLERANCE = 1e-4   # float32 matrices; 2,836 game skeletons were within 7.4e-6


def check_field_axes_follow_the_16_bit_axis(_):
    # Fields A, B, C are (z, y, x) with x swapped for the axis that gets the 16-bit field.
    return (field_axes(X_AXIS) == [2, 1, 0] and field_axes(Y_AXIS) == [2, 0, 1]
            and field_axes(Z_AXIS) == [0, 1, 2])


def check_packed_position_known_answer(_):
    # Mode 2 (A=x, B=y, C=z): A max, B 0, C max at origin (1, 2, 3), unit-range scales -> (2, 2, 4).
    header = bytearray(0x80)
    struct.pack_into('<3fI3f', header, 0x60, 1, 2, 3, Z_AXIS, 1 / FIELD_24_MAX, 1 / FIELD_24_MAX, 1 / FIELD_16_MAX)
    a, b, c = FIELD_24_MAX, 0, FIELD_16_MAX
    word = ((b & 0xFF) | (a << 8) | ((b >> 8) << 32) | (c << 48))
    position = packed_positions(bytes(header), struct.pack('<Q', word))[0]
    return np.allclose(position, (2, 2, 4))


def check_meshlet_triangles_known_answer(_):
    # One meshlet, 2 triangles over vertices 10..13: local (0,1,2) and (2,3,0) as 7-bit fields.
    head = struct.pack('<3I', 0x80000001, 2, 4) + struct.pack('<4I', 0, 0, 0, 0)
    tris = struct.pack('<2I', 0 | 1 << 7 | 2 << 14, 2 | 3 << 7 | 0 << 14)
    triangles = meshlet_triangles(head + tris + struct.pack('<4H', 10, 11, 12, 13))
    return triangles.tolist() == [[10, 11, 12], [12, 13, 10]]


def game_meshes(browser, path):
    node = browser.resolve(path)
    res = Resource(node.archive.read(node.entry), node.entry.system_size)
    drawables = resource_drawables(res, node.entry.resource_version)
    return drawables, [m for _, d in drawables for m in drawable_meshes(res, d)]


def normal_agreement(mesh):
    p, t = mesh.positions, mesh.triangles
    face = np.cross(p[t[:, 1]] - p[t[:, 0]], p[t[:, 2]] - p[t[:, 0]])
    face /= np.linalg.norm(face, axis=1, keepdims=True)
    vertex = mesh.normals[:, :3][t].mean(axis=1)
    vertex /= np.linalg.norm(vertex, axis=1, keepdims=True)
    return float(np.median((face * vertex).sum(axis=1)))


def check_game_box_decodes_with_matching_normals(browser):
    _, meshes = game_meshes(browser, BOX_PATH)
    mesh = meshes[0][3]
    return (len(mesh.positions), len(mesh.triangles)) == (BOX_VERTICES, BOX_TRIANGLES) \
        and normal_agreement(mesh) > MIN_NORMAL_AGREEMENT


def check_game_holder_drawable_decodes(browser):
    _, meshes = game_meshes(browser, WEAPON_PATH)
    return sum(len(m.triangles) for *_, m in meshes) == WEAPON_TRIANGLES \
        and all(normal_agreement(m) > MIN_NORMAL_AGREEMENT for *_, m in meshes)


def check_game_dictionary_decodes_every_drawable(browser):
    drawables, meshes = game_meshes(browser, DICTIONARY_PATH)
    return len(drawables) == DICTIONARY_DRAWABLES \
        and sum(len(m.triangles) for lod, *_, m in meshes if lod == 0) == DICTIONARY_TRIANGLES


def check_trie_names_known_answer(_):
    # Trie "a" -> children "b" and "c"; names "ab" = bone 1, "ac" = bone 0.
    # Records {u16 next sibling, u16 first child, s16 value offset, label\0}, 8 bytes each here:
    # "a" at 4, "b" at 12, "c" at 20; the trie is 28 bytes, then the u16 bone indices 1 ("ab"), 0 ("ac").
    root = struct.pack('<HHh', 0, 12 - 4, 0) + b'a\0'
    child_b = struct.pack('<HHh', 20 - 12, 0, 28 - 12) + b'b\0'
    child_c = struct.pack('<HHh', 0, 0, 30 - 20) + b'c\0'
    blob = struct.pack('<HH', 2, 28) + root + child_b + child_c + struct.pack('<2H', 1, 0)
    return trie_names(Resource(blob, len(blob)), 0) == {1: 'ab', 0: 'ac'}


def check_game_skeleton_bind_pose_matches_inverse(browser):
    # The weapon's two bones (names from the trie); composed bind pose times inverse bind = identity.
    node = browser.resolve(WEAPON_PATH)
    res = Resource(node.archive.read(node.entry), node.entry.system_size)
    bones = skeleton(res, res.deref(HOLDER_DRAWABLE_AT))
    worst = max(np.abs(w @ b.inverse_bind - np.eye(4)).max() for w, b in zip(bind_pose(bones), bones))
    return [(b.name, b.parent) for b in bones] == WEAPON_BONES and worst < BIND_TOLERANCE


OFFLINE = [check_field_axes_follow_the_16_bit_axis, check_packed_position_known_answer,
           check_meshlet_triangles_known_answer, check_trie_names_known_answer]
GAME = [check_game_box_decodes_with_matching_normals, check_game_holder_drawable_decodes,
        check_game_dictionary_decodes_every_drawable, check_game_skeleton_bind_pose_matches_inverse]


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
