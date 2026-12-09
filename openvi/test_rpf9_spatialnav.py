"""Checks rpf9_spatialnav on one SpatialNav tile of Xbox 1.0.2.1 (needs the game files and keys).

Run: RPF9_CRYPT_CFG=... RPF9_KEYBANK=... python3 test_rpf9_spatialnav.py
"""
import sys

import numpy as np

import rpf9_spatialnav as S

TILE_TABLE, TILE_OFFSET = 0x175569000, 0x176712000
# Read by hand from the tile's root: node count, origin, cube size; deepest level from the keys.
TILE_NODES, TILE_ORIGIN, TILE_SIZE, TILE_DEPTH = 2434, (-9088.0, -7680.0, -512.0), (1024.0, 1024.0, 1024.0), 8
ROOT_KEY = 1


def tile(browser):
    archive = browser.archive('navmeshes')
    entry = next(e for e in archive.table(TILE_TABLE) if e.offset == TILE_OFFSET)
    return S.read_tile(archive.read(entry), entry.system_size)


def check_header(browser):
    t = tile(browser)
    return (len(t.nodes) == TILE_NODES and tuple(t.origin) == TILE_ORIGIN and tuple(t.size) == TILE_SIZE
            and max(S.depth(k) for k in t.nodes) == TILE_DEPTH)


def check_the_games_probe_finds_every_key_where_it_is_stored(browser):
    """Probing as sub_143A720A0 does: from group (hash >> 7) & (groups - 1), stop at a group with an empty slot."""
    t = tile(browser)
    groups = t.groups
    full = {g: sum(1 for p in t.placed.values() if p[0] == g) for g in range(groups)}
    for key, (group, _) in t.placed.items():
        h = S.key_hash(key)
        g = (h >> 7) & (groups - 1)
        while g != group:
            if full[g] < S.SLOTS:
                return False
            g = (g + 1) & (groups - 1)
    return True


def check_tree_is_complete_and_leaves_have_no_children(browser):
    t = tile(browser)
    for key, payload in t.nodes.items():
        if key != ROOT_KEY and key >> 3 not in t.nodes:
            return False
        if payload & S.LEAF and any((key << 3 | c) in t.nodes for c in range(8)):
            return False
    return ROOT_KEY in t.nodes


def check_children_lie_inside_their_parent(browser):
    t = tile(browser)
    for key in t.nodes:
        if key == ROOT_KEY:
            continue
        low, high = S.cell_bounds(t, key)
        parent_low, parent_high = S.cell_bounds(t, key >> 3)
        if (low < parent_low).any() or (high > parent_high).any() or not np.allclose(high - low, (parent_high - parent_low) / 2):
            return False
    return True


CHECKS = [check_header, check_the_games_probe_finds_every_key_where_it_is_stored,
          check_tree_is_complete_and_leaves_have_no_children, check_children_lie_inside_their_parent]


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
