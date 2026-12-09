"""Checks rpf9_motion on one motion dictionary of Xbox 1.0.2.1 (needs the game files and keys).

Run: RPF9_CRYPT_CFG=... RPF9_KEYBANK=... python3 test_rpf9_motion.py
"""
import struct
import sys

import rpf9_motion

TABLE, OFFSET = 0x101FDF000, 0x1024DC000   # anim: gameplay@ai_combat@gang_m@shortarm@confront@standing@holstering
# Motion name: (type, animation references), read from the dictionary by hand.
MOTIONS = {'pack:/default_belt_back_rh_1h.motion': ('motion.1', 1),
           'pack:/default_belt_back_rh_2h.motion': ('motion.2', 2),
           'pack:/default_belt_front_rh_1h.motion': ('motion.2', 2),
           'pack:/default_belt_front_rh_2h.motion': ('motion.2', 2)}
OBJECTS = 32   # motions and every member object the placement code builds under them (28, plus each
               # motion's +0x20 property set)

# A second dictionary with an R2.2 member: gameplay@ai_combat@gang_m@shortarm@base@standing@hold@stance_lw@run@pa@rh_1h
RUN_OFFSET = 0x1024BC610
RUN_CLIP_SECONDS = 1.6     # pa_run_accelerate's only clip, read from its +0x70 entry by hand
RUN_PHASE_CYCLES = 1.0     # its R2.2 curve maps the whole clip onto one phase cycle
TOLERANCE = 1e-6

# A dictionary with parameter bindings: gameplay@ai_combat@cop_m@shortarm@exhausted@standing@run_stop@pa
STOP_OFFSET = 0x10229D000
WRAP_FLAG = 0x20            # binding flag: differences wrap into [low, high] (sub_1450C0980 -> sub_1450C0A20)
STOP_WRAPPED_BINDINGS = 1   # pa_run_stop binds two parameters; the second (flags 0x32) wraps, read by hand

# A dictionary with one R3.4 (2D baked grid): gameplay@ai_combat@cop_m@shortarm@base@crouch@ready_reload@stance_lw
GRID_OFFSET = 0x1021B3000
GRID_COLUMNS, GRID_ROWS = 4, 4   # x index range [-1, 3), y [5, 9), read from its header by hand
WEIGHT_TOLERANCE = 3 / 127       # three 7-bit weights per corner, each rounded


def dictionary(browser, offset=OFFSET):
    archive = browser.archive('anim')
    entry = next(e for e in archive.table(TABLE) if e.offset == offset)
    return rpf9_motion.read_motions(archive.read(entry), entry.system_size)


def close(a, b):
    return abs(a - b) < TOLERANCE


def check_motions_types_and_references(browser):
    found, _ = dictionary(browser)
    return {m.fields['name']: (m.kind, len(m.fields['animations'])) for _, m in found['motions']} == MOTIONS


def check_every_object_is_reached(browser):
    _, objects = dictionary(browser)
    return objects == OBJECTS


def check_references_name_a_listed_animation_dictionary(browser):
    found, _ = dictionary(browser)
    listed = {reference[1] for reference in found['animation_dictionaries']}
    return all(dictionary_hash in listed for _, m in found['motions'] for _, dictionary_hash in m.fields['animations'])


def check_clip_time_curves_run_from_zero_to_their_durations(browser):
    """Each +0x70 entry's keys rise from (0, 0) to (duration, warped duration)."""
    found, _ = dictionary(browser)
    for _, motion in found['motions']:
        for clip in motion.fields['clips']:
            keys = clip['keys']
            if keys[0] != (0.0, 0.0) or not (close(keys[-1][0], clip['duration'])
                                             and close(keys[-1][1], clip['warped_duration'])):
                return False
    return True


def check_type_2_sources_tile_the_clip_list(browser):
    """Every clip of a type-2 motion belongs to exactly one source's [+0x20, +0x20 + +0x24) range."""
    found, _ = dictionary(browser)
    for _, motion in found['motions']:
        if motion.kind != 'motion.2':
            continue
        covered = [i for source in motion.fields['sources'] for i in source['clips']]
        if sorted(covered) != list(range(len(motion.fields['clips']))):
            return False
    return True


def check_phase_curve_maps_the_clip_onto_its_cycle(browser):
    """pa_run_accelerate's R2.2 curve runs from time 0 to the clip's end and from phase 0 to one cycle."""
    found, _ = dictionary(browser, RUN_OFFSET)
    (_, motion), = found['motions']
    (clip,) = motion.fields['clips']
    (curve,) = motion.fields['r2'].fields['curves']
    expected = [(0.0, 0.0), (RUN_CLIP_SECONDS, RUN_PHASE_CYCLES)]
    return (close(clip['duration'], RUN_CLIP_SECONDS) and close(curve['duration'], clip['duration'])
            and curve['cycle'] == RUN_PHASE_CYCLES
            and all(close(a, b) for got, want in zip(curve['keys'], expected) for a, b in zip(got, want))
            and len(curve['keys']) == len(expected))


def stop_motion(browser):
    found, _ = dictionary(browser, STOP_OFFSET)
    (_, motion), = found['motions']
    return motion.fields


def check_binding_ranges_span_every_clip_curve(browser):
    """+0xC0 / +0xD0 per binding are the lowest low and highest high of that binding's curves over all clips."""
    fields = stop_motion(browser)
    for b in range(len(fields['bindings'])):
        curves = [per_clip[b] for per_clip in fields['parameter_curves']]
        if not (close(fields['binding_min'][b], min(c['low'] for c in curves))
                and close(fields['binding_max'][b], max(c['high'] for c in curves))):
            return False
    return len(fields['parameter_curves']) == len(fields['clips'])


def check_wrapped_bindings_have_their_range_as_period(browser):
    """Curves of a binding with the wrap flag carry |period| == high - low."""
    fields = stop_motion(browser)
    wrapped = [b for b, flags in enumerate(fields['binding_flags']) if flags & WRAP_FLAG]
    curves = [per_clip[b] for per_clip in fields['parameter_curves'] for b in wrapped]
    return (len(wrapped) == STOP_WRAPPED_BINDINGS
            and all(close(abs(c['period']), c['high'] - c['low']) for c in curves))


def check_interval_properties_lie_within_the_clip_phase(browser):
    """+0x120 property items of the holstering motions carry start <= end phases inside [0, 1]."""
    found, _ = dictionary(browser)
    items = []
    for _, motion in found['motions']:
        sets = ([motion.fields['intervals']] if motion.kind == 'motion.1'
                else [source['intervals'] for source in motion.fields['sources']])
        items += [item for properties in sets if properties for item in properties.fields['items']]
    return bool(items) and all(0.0 <= item['start'] <= item['end'] <= 1.0 for item in items)


def members_of(found, kind):
    pending, out = [found], []
    while pending:
        item = pending.pop()
        if isinstance(item, rpf9_motion.Node):
            out += [item] if item.kind == kind else []
            pending.append(item.fields)
        elif isinstance(item, dict):
            pending += item.values()
        elif isinstance(item, (list, tuple)):
            pending += item
    return out


def check_grid_has_one_cell_per_point_with_unit_corner_weights(browser):
    """The R3.4 grid has columns x rows cells, clamps its inputs to range * step, and every corner's
    child weights sum to 1."""
    found, _ = dictionary(browser, GRID_OFFSET)
    (member,) = members_of(found, 'R3.4')
    grid, cells = member.fields['grid'], member.fields['cells']
    clamps_match = all(close(low, start * step) and close(high, end * step)
                       for (low, high), (start, end), step in zip(grid['clamp'][:2], grid['ranges'][:2],
                                                                   grid['steps'][:2]))
    sums = [sum(weight for _, weight in corner) for cell in cells for corner in cell]
    return (len(cells) == grid['cells'] == GRID_COLUMNS * GRID_ROWS and clamps_match
            and all(abs(total - 1) <= WEIGHT_TOLERANCE for total in sums))


def check_r4_4_children_stay_within_the_sources(browser):
    """pa_run_stop's R4.4: each variant's children first[v] .. + len(keys[v]) are sources of the motion,
    and each key list is sorted for the binary search."""
    found, _ = dictionary(browser, STOP_OFFSET)
    (_, motion), = found['motions']
    (member,) = members_of(found, 'R4.4')
    sources = len(motion.fields['sources'])
    return all(first + len(keys) <= sources and list(keys) == sorted(keys)
               for first, keys in zip(member.fields['first'], member.fields['keys']))


def check_kd_trees_hold_every_point_once_on_its_split_side(browser):
    """In each R4.2 search of the holstering motions, the kd leaves cover every point id exactly once and
    every point lies on the side of each split above it (the +4 subtree holds values <= split)."""
    found, _ = dictionary(browser)
    searches = [search for member in members_of(found, 'R4.2') for search in member.fields['searches']]
    for search in searches:
        nodes, rows = search['nodes'], search['rows_per_point']
        points = [struct.unpack('<4f', row) for row in search['points']]
        seen = []
        pending = [(0, [])]
        while pending:
            index, splits = pending.pop()
            node = nodes[index]
            if 'split' in node:
                pending.append((index + node['below'], splits + [(node['dimension'], node['split'], True)]))
                pending.append((index + node['above'], splits + [(node['dimension'], node['split'], False)]))
                continue
            for j in range(node['count']):
                seen.append(node['first_id'] + j)
                row = node['first_row'] + j * rows
                for dimension, split, below in splits:
                    value = points[row + (dimension >> 2)][dimension & 3]
                    if (below and value > split) or (not below and value < split):
                        return False
        if sorted(seen) != list(range(len(search['ids']))):
            return False
    return bool(searches)


CHECKS = [check_motions_types_and_references, check_every_object_is_reached,
          check_references_name_a_listed_animation_dictionary,
          check_clip_time_curves_run_from_zero_to_their_durations, check_type_2_sources_tile_the_clip_list,
          check_phase_curve_maps_the_clip_onto_its_cycle, check_binding_ranges_span_every_clip_curve,
          check_wrapped_bindings_have_their_range_as_period, check_interval_properties_lie_within_the_clip_phase,
          check_grid_has_one_cell_per_point_with_unit_corner_weights, check_r4_4_children_stay_within_the_sources,
          check_kd_trees_hold_every_point_once_on_its_split_side]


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
