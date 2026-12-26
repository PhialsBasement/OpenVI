"""Checks rpf9_animscene_write.py: a stock scene survives the way through its objects, and a scene of ours reads back as it was asked for.

Run: python3 test_rpf9_animscene_write.py TEMPLATE.zas [OTHER_STOCK.zas ...]
"""
import json
import struct
import sys

import rpf9_animscene as animscene
from rpf9_animscene_write import AT_START, ENGINE_ACTION, FADE, PLAY_LIKE_STOCK, SceneWriter, Schema
from rpf9_anim_write import CHUNK
from rpf9_namehash import name_hash
from rpf9_rename import joaat

LENGTH, CUT_AT = 86.4, 4.2             # seconds
ORIGIN = (0.0, 15200.0, -0.7)          # metres
CLIPS, MODEL = 'vicecity@law_1a', 'g_m_m_italian_mafia_00'
MANY = 60                              # roles: more than two groups of a map hold


def role_key(name):
    return '0x%x' % joaat(name)


def build(template, extra_roles=0):
    scene = SceneWriter(template)
    scene.set_origin(ORIGIN)
    scene.add_actor('tommy', CLIPS, LENGTH)
    scene.add_actor('kenneth', CLIPS, LENGTH, model=MODEL)
    for number in range(extra_roles):
        scene.add_actor('extra_%d' % number, CLIPS, LENGTH, model=MODEL)
    scene.add_shot('shot_1', CLIPS, 0.0, CUT_AT)
    scene.add_shot('shot_2', CLIPS, CUT_AT, LENGTH)
    scene.add_subtitle(0.5, 3.0, 'VCLAW1A', 'VCLAW1A_1_A_LONG_LABEL', 'kenneth')
    if FADE in scene.event_pattern:                # not every stock scene has one to copy
        scene.add_fade(LENGTH - 2, LENGTH, to_colour=1.5)
    return scene.finish(LENGTH)


def as_text(data):
    """A scene to compare: as text, because some numbers in stock scenes are NaN, which is not equal to itself"""
    return json.dumps(animscene.read(data, NAMES)[None].data)


def check_stock_scenes_survive_the_way_through_objects(paths):
    different, refused = [], []
    for path in paths:
        with open(path, 'rb') as source:
            data = source.read()
        try:
            schema = Schema(data)
            again = schema.file(schema.root())
        except ValueError as reason:
            refused.append('%s: %s' % (path[-20:], reason))
            continue
        if as_text(data) != as_text(again):
            different.append(path)
    print('      %d stock scenes, %d different, %d refused %s' % (len(paths), len(different), len(refused), refused[:2]))
    return not different and len(refused) < len(paths)


def check_our_scene_reads_back_as_asked(template):
    scene = animscene.read(build(template), NAMES)[None]
    events = scene.events()
    roles = {name: scene.entities[role_key(name)] for name in ('tommy', 'kenneth', 'shot_1', 'shot_2')}
    cuts = [(e.start, e.end, e.entity, e.children[0].start, round(e.children[0].end, 4), e.children[0].data['clip']['clipName']) for e in events if e.kind == 'fwAnimSceneCameraCutEventData']
    wanted_cuts = [(0.0, CUT_AT, role_key('shot_1'), 0.0, CUT_AT, role_key('shot_1')), (CUT_AT, LENGTH, role_key('shot_2'), 0.0, round(LENGTH - CUT_AT, 4), role_key('shot_2'))]
    subtitle = next(e for e in events if e.kind == 'fwAnimSceneSubtitleEventData').data
    plays = [e for e in events if e.kind == 'fwAnimScenePlayAnimEventData']
    model = hex(struct.unpack('<Q', name_hash(MODEL))[0])
    facts = {'origin': [round(v, 4) for v in scene.origin[12:15]] == list(ORIGIN), 'length': abs(scene.length() - LENGTH) < 1e-3, 'cuts': cuts == wanted_cuts,
             'the script brings tommy': roles['tommy']['createEntity'] == 0, 'the scene makes kenneth': (roles['kenneth']['createEntity'], roles['kenneth']['modelHash64']) == (1, model),
             'actors play the clips of their names': [(e.entity, e.data['clip']['clipName'], e.data['clip']['clipDictionaryName']) for e in plays] ==
             [(role_key(n), role_key(n), role_key(CLIPS)) for n in ('tommy', 'kenneth')], 'subtitle': (subtitle['textTable'], subtitle['textLabel']) == ('VCLAW1A', 'VCLAW1A_1_A_LONG_LABEL')}
    print('      wrong:', [fact for fact, right in facts.items() if not right] or 'nothing')
    return all(facts.values()) and len(PLAY_LIKE_STOCK) == 5


def check_every_name_that_is_used_exists(template):
    """Roles that events name, sections that lists name and the play list that the first state names"""
    data = animscene.read(build(template), NAMES)[None]
    entities = {e.entity for e in data.events()} - {'0x0'}
    listed = {s for part in data.sections.values() for s in part.get('sectionSet', [])} | {s for part in data.play_lists.values() for s in part['sections']}
    states = {s['name'] for s in data.data['stateMachine']['states']}
    return entities <= set(data.entities) and listed <= set(data.sections) and states <= set(data.play_lists)


def check_many_roles_are_found(template):
    """The map of roles grows, and each role is where the game looks for it"""
    data = build(template, MANY)
    return {role_key('extra_%d' % n) for n in range(MANY)} <= set(animscene.read(data, NAMES)[None].entities) and roles_are_findable(data)


def roles_are_findable(data):
    """As sub_14315CA30 looks: group key >> 7, then the ones after it until one has a free place"""
    schema = Schema(data)
    root = schema.root()
    holder, offset, _, _ = schema.field(root, root.block_type, joaat('entities', False))
    groups = struct.unpack_from('<I', holder.data, offset)[0]
    slots = list(schema.slots(holder.links[offset + 8].block_type, groups))
    table = holder.links[offset + 8].data

    def found(key):
        for step in range(groups):
            group = slots[((key >> 7) + step) % groups * 16:][:16]
            if any(table[s.control] == key & 0x7F and struct.unpack_from('<I', table, s.at)[0] == key for s in group):
                return True
            if any(table[s.control] & 0x80 for s in group):
                return False
        return False
    return all(found(key) for key in schema.map_entries(root, [joaat('entities', False)]))


def check_the_file_is_one_piece_with_the_stock_structs(template):
    data = build(template)
    return len(data) % CHUNK == 0 and animscene.layouts(data, NAMES) == animscene.layouts(template, NAMES)


def check_wrong_scenes_are_refused(template):
    def two_of_a_name(scene):
        scene.add_actor('tommy', CLIPS, 1.0), scene.add_actor('Tommy', CLIPS, 1.0)

    def backwards(scene):
        scene.add_shot('shot', CLIPS, 2.0, 1.0)

    def too_late(scene):
        scene.add_actor('tommy', CLIPS, 5.0), scene.finish(4.0)
    refused = 0
    for mistake in (two_of_a_name, backwards, too_late):
        try:
            mistake(SceneWriter(template))
        except ValueError:
            refused += 1
    return refused == 3


def check_a_helicopters_engine_runs_from_the_start(template):
    """As in the stock scenes with flying helicopters; the template needs such an event"""
    scene = SceneWriter(template)
    scene.add_actor('helicopter', CLIPS, LENGTH, model='maverick', kind='vehicle')
    scene.add_running_engine('helicopter', 0.0, LENGTH)
    event = next(e for e in animscene.read(scene.finish(LENGTH), NAMES)[None].events() if e.kind == '0xb95efa8b')
    stock_engine_on = {'_type': '0x90e02e97', '0x4568ebbd': 1, '0x54d85f05': 1, '0xf9a465af': 0, 'overrideDuration': -1.0}
    return (event.entity, event.start, event.data['0x2dc134c8'], event.data['0x8758e6e9']) == (role_key('helicopter'), 0.0, [stock_engine_on], [])


def check_a_list_in_a_block_of_structs_is_refused(template):
    """It crashed the game: the vtables went over the list"""
    scene = SceneWriter(template)
    scene.add_actor('helicopter', CLIPS, LENGTH, model='maverick', kind='vehicle')
    scene.add_running_engine('helicopter', 0.0, LENGTH)
    event = scene.actor_events[-1]
    scene.schema.put_list(event, [AT_START], ENGINE_ACTION, scene.schema.list_items(event, [AT_START]))
    try:
        scene.finish(LENGTH)
    except ValueError as refusal:
        return 'no struct' in str(refusal)
    return False


NAMES = animscene.load_names()

if __name__ == '__main__':
    with open(sys.argv[1], 'rb') as source_file:
        stock_scene = source_file.read()
    results = [(check_stock_scenes_survive_the_way_through_objects.__name__, check_stock_scenes_survive_the_way_through_objects(sys.argv[1:]))]
    for check in (check_our_scene_reads_back_as_asked, check_every_name_that_is_used_exists, check_many_roles_are_found,
                  check_the_file_is_one_piece_with_the_stock_structs, check_wrong_scenes_are_refused, check_a_helicopters_engine_runs_from_the_start,
                  check_a_list_in_a_block_of_structs_is_refused):
        results.append((check.__name__, bool(check(stock_scene))))
    for check_name, passed in results:
        print('PASS' if passed else 'FAIL', check_name)
    sys.exit(not all(passed for _, passed in results))
