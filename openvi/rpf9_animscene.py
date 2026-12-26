"""Reads anim scenes: .zas (one scene, store AnimSceneStore, version 87) and .zascd (a set of them, AnimSceneDictionaryStore, 108).

Both are parsed resources, so a file brings the layout of its own structs; psolib reads any of them. This module gives the
fields their names and a scene its parts. What a scene is made of:

    sceneOrigin        4x4 matrix, rows x, y, z and place: every place in the scene and its clips is from there
    entities           {role: ped, object, vehicle, camera, light, sound, variable}; a role is joaat of its name in lower case
    sections           {hash: events with times in seconds, or a list of other sections that run together, or a section of another scene}
    playLists          {hash: the sections that follow one another}
    stateMachine       which play list starts, and what leads to the next

Meanings. PROVEN, in the code or by comparing numbers: sceneOrigin, entities, sections, the kinds of entities (sub_144BFFB60 and
others ask a scene for role and kind), clipDictionaryName and clipName (joaat; stock clips of these names hold the movement),
startTime and endTime, startPos and endPos (equal the clip's own first and last place), the CameraCut events.
INFERRED from the name and the values only: everything else, among it createEntity, outfit, the flags, fades and subtitles.
Names are in data/animscene_names.tsv; a field without a name keeps its hash.

usage: rpf9_animscene.py FILE...
"""
import json
import os
import struct
import sys
from dataclasses import dataclass, field

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, 'psolib'))
from pres_decode import ParsedResource  # noqa: E402

NAMES = os.path.join(HERE, '..', 'data', 'animscene_names.tsv')
SCENE, DICTIONARY = 0x1EBDDB5B, 0x233FA41B       # fwAnimSceneData, CAnimSceneDictionaryData
DICTIONARY_LIST = 'AnimScenes'                   # its map {joaat of a scene's name: the scene}
SECTION_SETS = 'fwAnimSceneSectionSetData'       # our name for 0xC8D51B9E: sections that run together
OWN_NAMES = {0xC8D51B9E: SECTION_SETS, 0x379A4935: 'sectionSet', 0x88095688: 'childEvents', 0x806424B8: 'fwAnimSceneEnumData',
             0x8C8DEC41: 'fwAnimSceneSetEnumEventData', 0xD744802F: 'textTable', 0x14FF380C: 'textLabel', 0x97BFDFDA: 'speaker',
             0x098CE013: 'timeToColour', 0x938693B5: 'timeFromColour', 0x8A944233: 'modelHash64', 0xAB28F89C: 'isOptional'}


def load_names(path=NAMES):
    """{'0x...': name} for psolib"""
    names = {hex(key): name for key, name in OWN_NAMES.items()}
    with open(path) as source:
        for line in source:
            if line.startswith('#'):
                continue
            key, name = line.rstrip('\n').split('\t')
            names.setdefault(hex(int(key, 16)), name)
    return names


@dataclass
class Event:
    section: str
    start: float                # seconds from the start of the section; for a child, from the start of the event it is in
    end: float
    kind: str
    entity: str
    data: dict
    children: list = field(default_factory=list)


@dataclass
class Scene:
    origin: list                # 16 floats
    entities: dict
    sections: dict
    play_lists: dict
    data: dict                  # all of it, as decoded

    def events(self):
        return [event for name, section in self.sections.items() for event in events_of(name, section.get('events'))]

    def length(self):
        """Seconds of the longest section"""
        return max((event.end for event in self.events()), default=0.0)


def events_of(section, event_list):
    if not event_list:
        return []
    found = []
    for data in event_list['events']:
        if data is None:
            continue
        entity = (data.get('Entity') or data.get('entity') or {}).get('entityId')
        found.append(Event(section, data.get('startTime', 0.0), data.get('endTime', 0.0), data['_type'], entity, data,
                           events_of(section, data.get('childEvents'))))
    return found


def make_scene(data):
    return Scene(data['sceneOrigin']['matrix'], data.get('entities') or {}, data.get('sections') or {}, data.get('playLists') or {}, data)


def read(data, names=None):
    """{joaat of the scene's name, as text: Scene}; the one scene of a .zas has the key None"""
    resource = ParsedResource(data, load_names() if names is None else names, len(data))
    kind, root = resource.root_block()['type'], resource.root()
    if kind == SCENE:
        return {None: make_scene(root)}
    if kind == DICTIONARY:
        return {key: make_scene(scene) for key, scene in root[DICTIONARY_LIST].items()}
    raise ValueError('a file with root %#x is no anim scene' % kind)


def layouts(data, names=None):
    """The layout of every struct in a file: {name: (bytes, [(offset, field, type code, struct or enum)])}"""
    names = load_names() if names is None else names
    resource = ParsedResource(data, names, len(data))
    found = {}
    for key, definition in resource.structs.items():
        members = [struct.unpack('<IIHHI', m) for m in definition['members']]
        found[resource.name(key)] = (definition['size'], [(m[1], resource.name(m[0]), m[2], resource.name(m[4]) if m[4] > 0xFFFF else None) for m in members])
    return found


def main(paths):
    names = load_names()
    for path in paths:
        with open(path, 'rb') as source:
            scenes = read(source.read(), names)
        for key, scene in scenes.items():
            print('%s %s: %d roles, %d sections, %.2f s, origin %s' % (path, key or '', len(scene.entities), len(scene.sections), scene.length(), scene.origin[12:15]))
            print(json.dumps({role: entity['_type'] for role, entity in scene.entities.items()}, indent=1))


if __name__ == '__main__':
    main(sys.argv[1:])
