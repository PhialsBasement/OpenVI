"""Checks rpf9_bvh against Xbox 1.0.2.1 (needs the game files and keys).

Run: RPF9_CRYPT_CFG=... RPF9_KEYBANK=... python3 test_rpf9_bvh.py
"""
import random
import struct
import sys

import numpy as np

import rpf9_bvh as bvh
import rpf9_model
from explorer_search import SearchIndex

# A v15 structure of a 2-triangle quad and the drawable of the same name.
QUAD_BVH = 'core_bvh4/#088b6b4ee8795302/int_abd_1_rt_1_lp'
QUAD_DRAWABLE = 'levels/levels/americas/interiors/instanced/int_abd_interiors/int_abd_1_rt_1_lp'
QUAD_HALF_WIDTH = 0.10009766           # the drawable's vertices span +-this in x and y, z = 0
QUAD_CRC = 0x9961D8E7                  # header +8 as stored
# Header +0x3C 0x807f9292: x and y scaled by 2^(0x92 - 127) = 2^19, z unscaled (the quad is flat).
QUAD_FRAME_SCALE = [2.0 ** 19, 2.0 ** 19, 1.0]
HALF_STEP_AT_FRAME = 32.0              # half-float spacing in 32768..65504, where 0.1 x 2^19 lies
# The builder's CRC of the quad's one description: opaque, R16 indices, 6 indices, 4 vertices.
QUAD_DESC = (bvh.OPAQUE_FLAG, bvh.INDEX_R16, 6, 4)
SAMPLED_PER_VERSION = 150              # random v15 and v17 structures checked against their drawables
SAMPLED_DICTIONARIES = 40              # random v16 dictionaries whose items are checked
POSITION_TOLERANCE = 1e-3              # metres; drawable positions are decoded in float64, the builder's in float32
SEED = 7
TIGHTNESS_SAMPLE = 1500             # v15 structures searched for plane-decided geometry choices
MOST_UNTAKEN_SHARE = 0.2              # census: ~12% of v15 terrain tiles fit no model or are refused


def read(browser, path):
    node = browser.resolve(path)
    return node.archive.read(node.entry), node.entry


def check_quad_header_reads_leaves_bounds_and_root(browser):
    data, entry = read(browser, QUAD_BVH)
    root = bvh.read_root(data, entry.system_size)
    h = root.structure.header
    return (h.dehydrated and h.leaf_count == 2 and h.geometry_crc == QUAD_CRC and root.lod == 0
            and np.allclose(h.low, (-QUAD_HALF_WIDTH, -QUAD_HALF_WIDTH, 0))
            and np.allclose(h.high, (QUAD_HALF_WIDTH, QUAD_HALF_WIDTH, 0))
            and root.structure.leaves.primitive.tolist() == [0, 1] and len(root.structure.nodes) == 1
            and root.structure.nodes.pointer(0) == h.root)


def check_builder_crc_of_the_quad_description_is_the_stored_one(_):
    return bvh.geometry_crc([QUAD_DESC]) == QUAD_CRC


def check_quad_pairs_with_its_drawable_and_rehydrates(browser):
    bvh_data, bvh_entry = read(browser, QUAD_BVH)
    model_data, model_entry = read(browser, QUAD_DRAWABLE)
    paired = bvh.pair(bvh_data, bvh_entry.system_size, model_data, model_entry.system_size, 2)
    nodes, h, frame = paired.root.structure.nodes, paired.root.structure.header, paired.frame
    # Both children are triangles with no stored planes: their boxes are the triangles' own in the
    # structure's frame (x and y scaled by 2^19), rounded out to half floats; back in object space they
    # hold the header bounds by at most one half step of the frame.
    lows = frame.out_of(paired.boxes.low[0, :2].min(0))
    highs = frame.out_of(paired.boxes.high[0, :2].max(0))
    step = HALF_STEP_AT_FRAME / frame.scale
    rounded_out = (np.all(lows <= h.low) and np.all(highs >= h.high)
                   and np.all(h.low - lows <= step) and np.all(highs - h.high <= step))
    return (paired.hash_matches and paired.order == [0] and np.isnan(nodes.stored).all()
            and frame.scale.tolist() == QUAD_FRAME_SCALE and rounded_out)


def model_index(browser):
    index = {}
    for archive in browser.paths:
        if archive.endswith('_bvh4'):
            continue
        for _, entry in SearchIndex.archive_rows(browser, archive):
            if entry.resource_version in (2, 3, 4):
                index.setdefault((entry.name_hash, entry.resource_version), []).append((archive, entry))
    return index


def bvh_rows(browser, version):
    return [(archive, entry) for archive in browser.paths if archive.endswith('_bvh4')
            for _, entry in SearchIndex.archive_rows(browser, archive) if entry.resource_version == version]


def planes_hold_their_children(paired):
    """Every plane, stored or computed, holds the exact bounds of its child's triangles (object space)."""
    frame, boxes = paired.frame, paired.boxes
    with np.errstate(invalid='ignore'):
        cut = np.concatenate([frame.out_of(boxes.low) - frame.out_of(boxes.exact_low),
                              frame.out_of(boxes.exact_high) - frame.out_of(boxes.high)], 2)
    return not np.any(cut > POSITION_TOLERANCE)


def header_bounds_match_leaves(paired):
    corners = paired.frame.out_of(paired.vertices.reshape(-1, 3))
    corners = corners[~np.isnan(corners[:, 0])]
    h = paired.root.structure.header
    return (np.abs(corners.min(0) - h.low).max() < POSITION_TOLERANCE
            and np.abs(corners.max(0) - h.high).max() < POSITION_TOLERANCE)


def best_pair(browser, bvh_archive, bvh_entry, candidates, drawable):
    """The pair with the model the title takes (traced hash), else one whose geometry the CRC proves."""
    fallback = None
    for model_archive, model_entry in candidates:
        paired = bvh.pair(browser.archive(bvh_archive).read(bvh_entry), bvh_entry.system_size,
                          browser.archive(model_archive).read(model_entry), model_entry.system_size,
                          model_entry.resource_version, drawable)
        if paired.order is not None and paired.hash_matches:
            return paired
        fallback = fallback or (paired if paired.order is not None else None)
    return fallback


def sampled_pairs_all_hold(browser, pairs):
    """Every pair: a same-name model whose geometry order the header CRC proves, header bounds equal to the
    leaves' and every computed plane holding its child. Counted, not failed: structures no same-name model
    fits (neither hash nor CRC; built from geometry this build does not ship) and pairs the title refuses
    (CRC and bounds fit, geometry hashes changed). Most pairs must be taken by the title."""
    refused = unfitted = 0
    for (bvh_archive, bvh_entry), candidates, drawable in pairs:
        paired = best_pair(browser, bvh_archive, bvh_entry, candidates, drawable)
        if paired is None:
            unfitted += 1
            continue
        if not (header_bounds_match_leaves(paired) and planes_hold_their_children(paired)):
            print('   failed:', bvh_archive, hex(bvh_entry.offset))
            return False
        refused += not paired.hash_matches
    print(f'   {len(pairs)} pairs: {unfitted} fit no model, {refused} refused by the title (geometry hashes changed)')
    return len(pairs) > 0 and unfitted + refused < len(pairs) * MOST_UNTAKEN_SHARE


def check_sampled_drawable_and_fragment_structures_rehydrate(browser):
    models, rng, pairs = model_index(browser), random.Random(SEED), []
    for version, model_version in ((15, 2), (17, 3)):
        for row in rng.sample(bvh_rows(browser, version), SAMPLED_PER_VERSION):
            model = models.get((row[1].name_hash, model_version))
            if model:
                pairs.append((row, model, 0))
    return sampled_pairs_all_hold(browser, pairs)


def check_sampled_dictionary_items_rehydrate(browser):
    models, rng, pairs = model_index(browser), random.Random(SEED), []
    members = {struct.unpack('<Q', e.name_hash)[0]: (a, e) for a, e in bvh_rows(browser, 15)}
    for archive, entry in rng.sample(bvh_rows(browser, 16), SAMPLED_DICTIONARIES):
        dictionary = models.get((entry.name_hash, 4))
        if dictionary is None:
            continue
        items = bvh.read_dictionary(browser.archive(archive).read(entry), entry.system_size)
        pairs += [(members[name], dictionary, i) for i, (_, name) in enumerate(items) if name in members]
    return sampled_pairs_all_hold(browser, pairs)


def tightness_choice(paired, meshes, own, equal):
    structure, frame = paired.root.structure, paired.frame
    corners = {d: frame.into(bvh.place(bvh.geometry_leaf_vertices(structure.leaves, own, meshes[d]),
                                        paired.root.transform)) for d in equal}
    low, high = bvh.sibling_bounds(structure, paired.boxes, own)
    return corners, min(equal, key=lambda d: bvh.joined_area(low, high, corners[d]))


def check_tightness_picks_what_stored_planes_prove(browser):
    """Where stored planes leave one of several equal-description geometries, the tightness rule used for
    the undecided ones picks that same geometry."""
    models, rng, agree, disagree = model_index(browser), random.Random(SEED), 0, 0
    for row in rng.sample(bvh_rows(browser, 15), TIGHTNESS_SAMPLE):
        candidates = models.get((row[1].name_hash, 2), [])
        paired = best_pair(browser, row[0], row[1], candidates, 0) if len(candidates) == 1 else None
        if paired is None:
            continue
        model_archive, model_entry = candidates[0]
        res = rpf9_model.Resource(browser.archive(model_archive).read(model_entry), model_entry.system_size)
        _, geometries = bvh.traced_geometries(res, 0, paired.root.lod)
        meshes = [rpf9_model.geometry_mesh(res, g) for g in geometries]
        infos = [bvh.geometry_info(res, g, m) for g, m in zip(geometries, meshes)]
        structure = paired.root.structure
        low, high = bvh.allowed_boxes(structure)
        slack = bvh.ALLOWED_SLACK * paired.frame.scale.max()
        for g, current in enumerate(paired.order):
            equal = [d for d, info in enumerate(infos) if info == infos[current]]
            own = np.nonzero(structure.leaves.geometry == g)[0]
            if len(equal) < 2 or not len(own):
                continue
            corners, choice = tightness_choice(paired, meshes, own, equal)
            fitting = [d for d in equal if bvh.outside(corners[d], structure.leaves.flags[own], low[own],
                                                       high[own]).max(initial=0) <= slack]
            if len(fitting) == 1:
                agree += choice == fitting[0]
                disagree += choice != fitting[0]
    print(f'   tightness agrees with stored planes {agree}/{agree + disagree}')
    return agree > 0 and disagree == 0


CHECKS = [check_quad_header_reads_leaves_bounds_and_root, check_builder_crc_of_the_quad_description_is_the_stored_one,
          check_quad_pairs_with_its_drawable_and_rehydrates, check_sampled_drawable_and_fragment_structures_rehydrate,
          check_sampled_dictionary_items_rehydrate, check_tightness_picks_what_stored_planes_prove]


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
