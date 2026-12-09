"""Checks rpf9_navmesh on the seacab water taxi's deck navmesh in Xbox 1.0.2.1 (needs the game files and keys).

Run: RPF9_CRYPT_CFG=... RPF9_KEYBANK=... python3 test_rpf9_navmesh.py
"""
import sys

import numpy as np

from rpf9_navmesh import NO_NEIGHBOUR, polygon_boxes, read_navmesh, triangles

SEACAB_PATH = 'navmeshes/levels/americas/navmeshes/navmeshes_vehicles/seacab'
# Counts from the lists' headers; extent = the boat's sector AABB (max - min), read by hand.
SEACAB_VERTICES, SEACAB_INDICES, SEACAB_POLYGONS = 117, 227, 57
SEACAB_EXTENT = np.array([3.063, 9.187, 2.400])
SEACAB_SHARED_EDGES = 110   # edges naming a neighbour; the other 117 are open
EXTENT_TOLERANCE = 0.002    # metres
# The one navmesh with more than 65535 polygons (71,803): its neighbour fields wrap at 65536.
LARGE_TABLE, LARGE_OFFSET, LARGE_POLYGONS = 0x125307000, 0x1616ff000, 71803


def seacab(browser):
    node = browser.resolve(SEACAB_PATH)
    return read_navmesh(node.archive.read(node.entry), node.entry.system_size)


def check_counts_and_extent(browser):
    mesh = seacab(browser)
    extent = mesh.vertices.max(0) - mesh.vertices.min(0)
    return ((len(mesh.vertices), len(mesh.indices), len(mesh.polygons)) ==
            (SEACAB_VERTICES, SEACAB_INDICES, SEACAB_POLYGONS)
            and np.abs(extent - SEACAB_EXTENT).max() < EXTENT_TOLERANCE)


def check_polygons_tile_the_index_list(browser):
    first, count = seacab(browser).polygons.T
    return first[0] == 0 and np.all(first[1:] == first[:-1] + count[:-1]) and first[-1] + count[-1] == SEACAB_INDICES


def check_neighbours_share_their_edge(browser):
    mesh = seacab(browser)
    shared = 0
    for f, c in mesh.polygons:
        for k in range(c):
            q = mesh.neighbours[f + k]
            if q == NO_NEIGHBOUR:
                continue
            first, n = mesh.polygons[q]
            other = set(mesh.indices[first:first + n].tolist())
            if not {mesh.indices[f + k], mesh.indices[f + (k + 1) % c]} <= other:
                return False
            shared += 1
    return shared == SEACAB_SHARED_EDGES and len(triangles(mesh)) == SEACAB_INDICES - 2 * SEACAB_POLYGONS


def check_wrapped_neighbours_of_the_large_mesh_share_their_edge(browser):
    archive = browser.archive('navmeshes')
    entry = next(e for e in archive.table(LARGE_TABLE) if e.offset == LARGE_OFFSET)
    mesh = read_navmesh(archive.read(entry), entry.system_size)
    corners = [set(mesh.indices[f:f + c].tolist()) for f, c in mesh.polygons]
    for f, c in mesh.polygons:
        for k in range(c):
            q = mesh.neighbours[f + k]
            if q != NO_NEIGHBOUR and not {mesh.indices[f + k], mesh.indices[f + (k + 1) % c]} <= corners[q]:
                return False
    return len(mesh.polygons) == LARGE_POLYGONS


BOX_TOLERANCE_M = 0.02   # dequantised vertices sit a hair off whole metres


def check_polygon_boxes_contain_their_polygons(browser):
    """Each polygon's integer-metre box contains its vertices and is tight to within one metre."""
    mesh = seacab(browser)
    boxes = polygon_boxes(mesh)
    for (first, count), box in zip(mesh.polygons, boxes):
        corners = mesh.vertices[mesh.indices[first:first + count]]
        low, high = corners.min(0), corners.max(0)
        if (box[0] > low + BOX_TOLERANCE_M).any() or (box[0] <= low - 1 - BOX_TOLERANCE_M).any():
            return False
        if (box[1] < high - BOX_TOLERANCE_M).any() or (box[1] >= high + 1 + BOX_TOLERANCE_M).any():
            return False
    return True


CHECKS = [check_polygon_boxes_contain_their_polygons, check_counts_and_extent, check_polygons_tile_the_index_list, check_neighbours_share_their_edge,
          check_wrapped_neighbours_of_the_large_mesh_share_their_edge]


def main():
    from rpf9_fs import Browser
    browser = Browser()
    failed = 0
    for check in CHECKS:
        ok = bool(check(browser))
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {check.__name__}")
    print(f'{len(CHECKS) - failed}/{len(CHECKS)} passed')
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
