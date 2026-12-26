"""Writes an anim scene (.zas) of our own from a stock one: its structs stay, its roles, sections and events are ours.

    scene = SceneWriter(stock_bytes)              # story000.rpf/664c591c880ee1ee.rpf/9c75dccc13336e2a.zas has every struct needed, but for fades
    scene.set_origin((0.0, 15200.0, -0.7))
    scene.add_actor('tommy', clips='vicecity@law_1a', end=86.4)                    # the script binds a ped to it
    scene.add_actor('ken', clips='vicecity@law_1a', end=86.4, model='g_m_m_italian_mafia_00')  # the scene makes this one
    scene.add_shot('shot_1', clips='vicecity@law_1a', start=0.0, end=4.2)
    scene.add_subtitle(0.5, 3.0, 'VCLAW1A', 'VCLAW1A_1', 'ken')
    scene.add_fade(80.0, 86.4, to_colour=1.5)
    scene.add_sound('vicecity_law_1a_sound', 0.0, 86.4)                            # a sound of rpf9_sounds.py
    data = scene.finish(length=86.4)

A role plays the clip with its own name, a shot likewise (rpf9_anim_write.py makes the clips). The file is found by joaat(its name).
How it works: the stock file's objects are read by the file's own schema into Parts. New objects are copies of stock ones with fields
changed. They are laid out block by block behind the stock bytes, and the table of blocks is pointed at them.
"""
import copy
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, 'psolib'))
from pres_decode import BLOCK_DEF, BLOCKS_PTR, ParsedResource, VIRTUAL_BASE  # noqa: E402
from pso_decode import (ARRAY_MARKER, GROUP_WIDTH, INLINE_STRING_BIT, REF_BLOCK_BITS, REF_FLAG, T_ARRAY, T_ARRAY16, T_BLOCK_ARRAY, T_BUCKET_MAP,  # noqa: E402
                        T_BUCKET_SET, T_BUFFER, T_CSTRING, T_FIXED_ARRAY, T_FLAGGED_ARRAY, T_FLAGGED_POINTER, T_MAP, T_POINTER, T_SET, T_SORTED_MAP,
                        T_STRING, T_STRUCT, base_type, member_spec)
from rpf9_anim_write import CHUNK  # noqa: E402
from rpf9_namehash import name_hash  # noqa: E402
from rpf9_rename import joaat  # noqa: E402

BLOCK_MASK = (1 << REF_BLOCK_BITS) - 1
USED_PAGES_AT, PAGE_MAP_AT, PIECES_AT = 0x4E, 8, 8
MOST_IN_BLOCK = 1 << 20                          # bytes
CHARACTERS = 0x10                                # type of the block that long texts are in
FEWEST_GROUPS, FULL = 2, 7 / 8                   # of a hash map: stock ones have at least 2 groups and are never fuller
EMPTY_SLOT = 0x80

# Structs, by joaat of their names
SCENE, PED, CAMERA, SHOT_VALUE, SECTION, SECTION_SET = (joaat('fwAnimSceneData', False), joaat('fwAnimScenePedData', False), joaat('fwAnimSceneCameraData', False),
                                                        0x806424B8, joaat('fwAnimSceneSectionData', False), 0xC8D51B9E)
OBJECT, SUBTITLE_ROLE = joaat('fwAnimSceneObjectData', False), joaat('fwAnimSceneSubtitleEntityData', False)
PLAY_ANIMATION, CAMERA_CUT, SET_SHOT, SUBTITLE, FADE = (joaat('fwAnimScenePlayAnimEventData', False), joaat('fwAnimSceneCameraCutEventData', False), 0x8C8DEC41,
                                                        joaat('fwAnimSceneSubtitleEventData', False), joaat('fwAnimSceneFadeEventData', False))
VEHICLE, SOUND, PLAY_SOUND = (joaat(n, False) for n in ('fwAnimSceneVehicleData', 'fwAnimSceneAudioData', 'fwAnimSceneAudioStreamEventData'))
MODEL_KINDS = {'ped': PED, 'object': OBJECT, 'vehicle': VEHICLE}
# Fields
ORIGIN, MATRIX, ENTITIES, SECTIONS, PLAY_LISTS = (joaat(n, False) for n in ('sceneOrigin', 'matrix', 'entities', 'sections', 'playLists'))
EVENTS, ENTITY, ENTITY_ID, START, END = (joaat(n, False) for n in ('events', 'entity', 'entityId', 'startTime', 'endTime'))
CLIP, CLIP_DICTIONARY, CLIP_NAME, CREATE_ENTITY, OUTFIT = (joaat(n, False) for n in ('clip', 'clipDictionaryName', 'clipName', 'createEntity', 'outfit'))
CONDITIONS, VALUE, LOCATIONS = (joaat(n, False) for n in ('conditions', 'value', 'locationData'))
MODEL, CHILD_EVENTS, SECTION_LIST, SPEAKERS = 0x8A944233, 0x88095688, 0x379A4935, 0x02623BB2
SHOT_BOUNDS, CAMERA_SPOTS, OFFSETS = 0x7CE74FBC, 0xF6CAEFA4, 0xD5B9D26E
TEXT_TABLE, TEXT_LABEL, SPEAKER, TO_COLOUR, FROM_COLOUR, COLOUR = 0xD744802F, 0x14FF380C, 0x97BFDFDA, 0x098CE013, 0x938693B5, joaat('fadeColour', False)
START_PLACE, END_PLACE, START_TURN, END_TURN = (joaat(n, False) for n in ('startPos', 'endPos', 'startRot', 'endRot'))
# How a role plays its clip: (field, value), the values that most of 1,200 stock cutscenes have for people, things and cars.
# Meant by the first and third: nothing is known beyond their names. The last is in seconds.
PLAY_LIKE_STOCK = ((joaat('flags', False), 'I', 2308), (0x476D9DE0, 'I', 1), (joaat('ikFlags', False), 'I', 31), (0x3EB4F7B6, 'I', 1), (joaat('preloadTime', False), 'f', 10.0))
# What a thing that the scene makes itself has in most of 1,400 to 2,600 stock scenes. Known by their names only.
PHYSICAL_FLAGS = joaat('physicalFlags', False)
MADE_LIKE_STOCK = {PED: ((PHYSICAL_FLAGS, 9), (joaat('pedFlags', False), 338166292), (0xF2D9587D, 0), (0xF0D0E8B9, 0)),
                   OBJECT: ((PHYSICAL_FLAGS, 11), (joaat('objectFlags', False), 0)), VEHICLE: ((PHYSICAL_FLAGS, 11), (joaat('vehicleFlags', False), 0))}
MOVED_BY, LOOK, LOOK_TYPE, PRESET = 0x03EFD81F, 0x3B375F9E, 0x02C7975A, 0xF879D446     # the first two are pointers that most of them lack
SOUND_SET, SOUND_OFFSET, PLAIN_SOUND = joaat('SoundSetName', False), joaat('OffsetTime', False), 0xDDB12FE3      # the last is 1 in 2,037 of 2,097
OFFSET = joaat('offsetTime', False)
# What a vehicle does as an event begins and as it ends; the actions have the arguments of SET_VEHICLE_ENGINE_ON: on, instantly, and a third
VEHICLE_EVENT, AT_START, AT_END, ENGINE_ACTION, ENGINE_ARGUMENTS = 0xB95EFA8B, 0x2DC134C8, 0x8758E6E9, 0x90E02E97, (0x4568EBBD, 0x54D85F05, 0xF9A465AF)
OVERRIDE_DURATION, USUAL_DURATION = joaat('overrideDuration', False), -1.0       # as stock engine actions have it
CAMERA_LIKE_STOCK = ((joaat('cameraSettings', False), 'I', 7), (0xB58AA50B, 'B', 1))
NO_PLACE = 1e10                                  # what stock files have in an entity's places if nobody measured them
# Names in the stock template; the engine compares them only with one another
SHOT_ROLE, SUBTITLES_ROLE, SOUND_ROLE = 0xB90FA2A9, 0xEE1761F9, 0x7106BA11
ACTORS_SECTION, CAMERA_SECTION, SOUND_SECTION, ALL_SECTIONS = 0x2454AC58, 0xA4990E31, 0xBCC6B8F9, 0x686E40FF
OTHER_PLAY_LISTS = (0x99916C79, 0x401CECDF)      # every stock scene has these two and one more, which its state machine starts
BLACK = -0x1000000                               # alpha 255, red 0, green 0, blue 0


class Part:
    """Bytes that a reference points to: one struct, the items of a list, the groups of a map or a text."""

    def __init__(self, block_type, data, links=None):
        self.block_type, self.data, self.links = block_type, bytearray(data), links or {}      # links: {offset of a reference: Part}


class Schema:
    """The stock file: its structs, and its objects as Parts"""

    def __init__(self, data):
        self.data = bytes(data)
        self.resource = ParsedResource(self.data, {}, len(self.data))
        self.members = {key: [struct.unpack('<IIHHI', m) for m in s['members']] for key, s in self.resource.structs.items()}
        self.numbers = {}
        for number, block in enumerate(self.resource.blocks, 1):
            if self.numbers.setdefault(block['type'], number) != number:
                raise ValueError('the stock file has two blocks of type %#x' % block['type'])

    def size(self, struct_type):
        return self.resource.structs[struct_type]['size']

    def member(self, struct_type, name):
        return next(m for m in self.members[struct_type] if m[0] == name)

    def part(self, reference, byte_count):
        block = self.resource.blocks[(reference & BLOCK_MASK) - 1]
        at = reference >> REF_BLOCK_BITS
        if at + byte_count > block['size']:
            raise ValueError('a reference runs past its block')
        return Part(block['type'], self.data[block['pos'] + at:block['pos'] + at + byte_count])

    def root(self):
        block = self.resource.root_block()
        part = Part(block['type'], self.data[block['pos']:block['pos'] + block['size']])
        self.follow_struct(part, 0, block['type'])
        return part

    def follow_struct(self, part, at, struct_type):
        for member in self.members[struct_type]:
            if member[0] != ARRAY_MARKER:
                self.follow(part, at + member[1], member, struct_type)

    def follow(self, part, at, member, struct_type):
        """Takes in what a field points to"""
        kind = base_type(member[2])
        if kind == T_STRUCT:
            self.follow_struct(part, at, member[4])
            return
        if kind == T_FIXED_ARRAY:
            self.follow_items(part, at, member[4], member_spec(member, self.members[struct_type]))
            return
        reader = {T_POINTER: self.follow_pointer, T_FLAGGED_POINTER: self.follow_pointer, T_ARRAY: self.follow_list, T_FLAGGED_ARRAY: self.follow_list,
                  T_ARRAY16: self.follow_list, T_STRING: self.follow_text, T_MAP: self.follow_map}.get(kind)
        if reader:
            reader(part, at, member, struct_type)
        elif kind in OTHER_REFERENCES and struct.unpack_from('<Q', part.data, at + OTHER_REFERENCES[kind])[0]:
            raise ValueError('field %#x is of kind %#x and in use: this writer cannot copy it' % (member[0], kind))

    @staticmethod
    def take_reference(part, at):
        """The reference at a place; of it only its flag stays there, which file() keeps"""
        reference = struct.unpack_from('<Q', part.data, at)[0]
        struct.pack_into('<Q', part.data, at, reference & REF_FLAG)
        return reference & ~REF_FLAG

    def follow_pointer(self, part, at, member, struct_type):
        reference = self.take_reference(part, at)
        if not reference:
            return
        target = self.resource.blocks[(reference & BLOCK_MASK) - 1]['type']
        part.links[at] = self.part(reference, self.size(target))
        self.follow_struct(part.links[at], 0, target)

    def follow_list(self, part, at, member, struct_type):
        count, reference_at = list_count(part.data, at, member[2])
        if not count:
            return
        spec = member_spec(member, self.members[struct_type])
        reference = self.take_reference(part, reference_at)
        part.links[reference_at] = self.part(reference, count * self.resource.element_size(spec))
        set_list_count(part.data, at, member[2], count)
        self.follow_items(part.links[reference_at], 0, count, spec)

    def follow_items(self, part, at, count, spec):
        if spec is None or base_type(spec.member[2]) not in LINK_KINDS:
            return
        size = self.resource.element_size(spec)
        for i in range(count):
            kind = base_type(spec.member[2])
            if kind == T_STRUCT:
                self.follow_struct(part, at + i * size, spec.member[4])
            elif kind in (T_POINTER, T_FLAGGED_POINTER):
                self.follow_pointer(part, at + i * size, spec.member, None)
            elif kind == T_STRING:
                self.follow_text(part, at + i * size, spec.member, None)
            else:
                raise ValueError('a list of lists, which this writer cannot copy')

    def follow_text(self, part, at, member, struct_type):
        length = struct.unpack_from('<H', part.data, at + 8)[0]
        if not part.data[at + 15] & INLINE_STRING_BIT and length:
            part.links[at] = self.part(self.take_reference(part, at), length + 1)

    def follow_map(self, part, at, member, struct_type):
        groups, count = struct.unpack_from('<II', part.data, at)
        if not count:
            part.data[at:at + 16] = bytes(16)
            return
        reference = self.take_reference(part, at + 8)
        group_type = self.resource.blocks[(reference & BLOCK_MASK) - 1]['type']
        part.links[at + 8] = table = self.part(reference, groups * self.size(group_type))
        for slot in self.slots(group_type, groups):
            if table.data[slot.control] & EMPTY_SLOT:
                table.data[slot.at:slot.at + slot.size] = bytes(slot.size)        # stock files have leftovers there
            else:
                self.follow_struct(table, slot.at, slot.entry_type)

    def slots(self, group_type, groups):
        control, first, _, entry_type, size = self.resource.slot_layout(group_type)
        for group in range(groups):
            base = group * self.size(group_type)
            for i in range(GROUP_WIDTH):
                yield Slot(base + control + i, base + first + i * size, size, entry_type)

    # --- changing fields -------------------------------------------------------------------------------------------
    def field(self, part, struct_type, *path, at=0):
        """(part, offset, member, struct) of a field; a path goes on through structs and pointers"""
        member = self.member(struct_type, path[0])
        at += member[1]
        if len(path) == 1:
            return part, at, member, struct_type
        if base_type(member[2]) == T_STRUCT:
            return self.field(part, member[4], *path[1:], at=at)
        target = part.links[at]
        return self.field(target, target.block_type, *path[1:])

    def put(self, part, path, form, *values, at=0, struct_type=None):
        target, offset, _, _ = self.field(part, struct_type or part.block_type, *path, at=at)
        struct.pack_into('<' + form, target.data, offset, *values)

    def put_link(self, part, path, target):
        holder, offset, _, _ = self.field(part, part.block_type, *path)
        holder.links.pop(offset, None)
        holder.data[offset:offset + 8] = bytes(8)
        if target is not None:
            holder.links[offset] = target

    def put_text(self, part, path, text):
        raw = text.encode('utf-8')
        holder, offset, _, _ = self.field(part, part.block_type, *path)
        holder.links.pop(offset, None)
        if len(raw) < 16:
            holder.data[offset:offset + 16] = raw.ljust(15, b'\0') + bytes([INLINE_STRING_BIT | len(raw)])
            return
        if CHARACTERS not in self.numbers:
            raise ValueError('the stock file has no long texts, so %r must be shorter than 16 bytes' % text)
        holder.data[offset:offset + 16] = struct.pack('<QHHI', 0, len(raw), len(raw) + 1, 1)
        holder.links[offset] = Part(CHARACTERS, raw + b'\0')

    def put_list(self, part, path, block_type, items):
        """items: Parts to point to, or whole numbers of 32 bits"""
        holder, offset, member, _ = self.field(part, part.block_type, *path)
        reference_at = offset if base_type(member[2]) == T_ARRAY16 else offset + 8
        holder.links.pop(reference_at, None)
        holder.data[offset:offset + 16] = bytes(16)
        if not items:
            return
        if isinstance(items[0], Part):
            content = Part(block_type, bytes(8 * len(items)), {8 * i: item for i, item in enumerate(items)})
        else:
            content = Part(block_type, struct.pack('<%dI' % len(items), *items))
        holder.links[reference_at] = content
        set_list_count(holder.data, offset, member[2], len(items))

    def put_map(self, part, path, group_type, entries):
        """entries: {key: Part}: what the key points to, or if the map holds the values themselves, the value"""
        holder, offset, _, _ = self.field(part, part.block_type, *path)
        holder.links.pop(offset + 8, None)
        holder.data[offset:offset + 16] = bytes(16)
        if not entries:
            return
        groups = FEWEST_GROUPS
        while len(entries) > groups * GROUP_WIDTH * FULL:
            groups *= 2
        table = Part(group_type, bytes(groups * self.size(group_type)))
        slots = list(self.slots(group_type, groups))
        for slot in slots:
            table.data[slot.control] = EMPTY_SLOT
        _, value_member = [m for m in self.members[slots[0].entry_type] if m[0] != ARRAY_MARKER]
        for key, value in entries.items():
            home = (key >> 7) % groups * GROUP_WIDTH
            slot = next(s for s in slots[home:] + slots[:home] if table.data[s.control] == EMPTY_SLOT)
            table.data[slot.control] = key & 0x7F
            struct.pack_into('<I', table.data, slot.at, key)
            at = slot.at + value_member[1]
            if base_type(value_member[2]) == T_POINTER:
                table.links[at] = value
            else:
                table.data[at:at + len(value.data)] = value.data
                table.links.update({at + place: target for place, target in value.links.items()})
        holder.links[offset + 8] = table
        struct.pack_into('<II', holder.data, offset, groups, len(entries))

    def map_entries(self, part, path):
        """{key: Part} of a map"""
        holder, offset, _, _ = self.field(part, part.block_type, *path)
        table = holder.links.get(offset + 8)
        if table is None:
            return {}
        found = {}
        for slot in self.slots(table.block_type, struct.unpack_from('<I', holder.data, offset)[0]):
            if table.data[slot.control] & EMPTY_SLOT:
                continue
            _, value = [m for m in self.members[slot.entry_type] if m[0] != ARRAY_MARKER]
            at = slot.at + value[1]
            if base_type(value[2]) == T_POINTER:
                target = table.links[at]
            else:
                size = self.size(value[4])
                target = Part(value[4], table.data[at:at + size], {k - at: v for k, v in table.links.items() if at <= k < at + size})
            found[struct.unpack_from('<I', table.data, slot.at)[0]] = target
        return found

    def map_type(self, part, path):
        holder, offset, _, _ = self.field(part, part.block_type, *path)
        return holder.links[offset + 8].block_type

    def list_items(self, part, path):
        holder, offset, member, _ = self.field(part, part.block_type, *path)
        count, reference_at = list_count(holder.data, offset, member[2])
        return [holder.links[reference_at].links.get(8 * i) for i in range(count)] if count else []

    # --- the file --------------------------------------------------------------------------------------------------
    def file(self, root):
        """The stock file with the objects that root leads to behind it"""
        blocks, places, waiting = {}, {}, [root]
        while waiting:
            part = waiting.pop(0)
            if id(part) in places:
                continue
            self.refuse_other_things(part)
            block = blocks.setdefault(part.block_type, bytearray())
            places[id(part)] = self.numbers[part.block_type] | len(block) << REF_BLOCK_BITS
            part.place = len(block)
            block += part.data
            waiting += part.links.values()
        waiting, seen = [root], set()
        while waiting:
            part = waiting.pop()
            if id(part) in seen:
                continue
            seen.add(id(part))
            for at, target in part.links.items():
                flag = struct.unpack_from('<Q', part.data, at)[0]
                struct.pack_into('<Q', blocks[part.block_type], part.place + at, places[id(target)] | flag)
            waiting += part.links.values()
        if places[id(root)] >> REF_BLOCK_BITS:
            raise ValueError('the root is not the first in its block')
        return self.with_blocks(blocks)

    def refuse_other_things(self, part):
        """The game writes a vtable into each object of a struct's block as it loads the file, so nothing else can be in there"""
        if part.block_type in self.resource.structs and len(part.data) % self.size(part.block_type):
            raise ValueError('%d bytes that are no struct %#x in its block' % (len(part.data), part.block_type))

    def with_blocks(self, blocks):
        out = bytearray(self.data)
        out += bytes(-len(out) % 16)
        table = struct.unpack_from('<Q', out, BLOCKS_PTR)[0] - VIRTUAL_BASE
        for block_type, content in blocks.items():
            if len(content) > MOST_IN_BLOCK:
                raise ValueError('a block of %d bytes is too large' % len(content))
            struct.pack_into('<IQ', out, table + (self.numbers[block_type] - 1) * BLOCK_DEF + 4, len(content), VIRTUAL_BASE + len(out))
            out += content + bytes(-len(content) % 16)
        if len(out) > CHUNK:
            out += bytes(-len(out) % CHUNK)                            # so that it is one piece, for which every file has room
        struct.pack_into('<H', out, USED_PAGES_AT, 0)                  # 0: the game keeps all of it
        page_map = struct.unpack_from('<Q', out, PAGE_MAP_AT)[0] - VIRTUAL_BASE
        struct.pack_into('<I', out, page_map + PIECES_AT, 1)
        return bytes(out)


class Slot:
    def __init__(self, control, at, size, entry_type):
        self.control, self.at, self.size, self.entry_type = control, at, size, entry_type


LINK_KINDS = (T_STRUCT, T_POINTER, T_FLAGGED_POINTER, T_STRING, T_ARRAY, T_FLAGGED_ARRAY, T_ARRAY16, T_FIXED_ARRAY, T_MAP)
# Kinds that lead elsewhere too, but are empty in the stock scenes used: {kind: where its reference is}. All others hold their value.
OTHER_REFERENCES = {T_SORTED_MAP: 8, T_BUCKET_MAP: 8, T_BUCKET_SET: 8, T_SET: 8, T_CSTRING: 0, T_BUFFER: 0, T_BLOCK_ARRAY: 0}


def list_count(data, at, kind):
    """(items, where the reference is)"""
    if base_type(kind) == T_ARRAY16:
        return struct.unpack_from('<H', data, at + 8)[0], at
    return struct.unpack_from('<I', data, at)[0], at + 8


def set_list_count(data, at, kind, count):
    if base_type(kind) == T_ARRAY16:
        struct.pack_into('<HH', data, at + 8, count, count)
    else:
        struct.pack_into('<II', data, at, count, count)


class SceneWriter:
    def __init__(self, stock):
        self.schema = Schema(stock)
        if self.schema.resource.root_block()['type'] != SCENE:
            raise ValueError('the stock file is no anim scene')
        self.root = self.schema.root()
        self.find_patterns()
        self.entities = {SHOT_ROLE: self.entity_pattern[SHOT_VALUE]}
        self.actor_events, self.camera_events, self.sound_events, self.shots = [], [], [], []
        self.seen = {ACTORS_SECTION: {}, CAMERA_SECTION: {}}

    def find_patterns(self):
        """One object of each kind in the stock scene, to copy"""
        s = self.schema
        self.sections = s.map_entries(self.root, [SECTIONS])
        self.entity_pattern = {part.block_type: part for part in s.map_entries(self.root, [ENTITIES]).values()}
        self.event_pattern = {}
        for section in self.sections.values():
            if section.block_type == SECTION:
                self.event_pattern.update({event.block_type: event for event in s.list_items(section, [EVENTS, EVENTS])})
        self.location_pattern = next(iter(s.map_entries(self.sections[ACTORS_SECTION], [LOCATIONS]).values()))
        missing = [k for k in (PED, CAMERA, SHOT_VALUE) if k not in self.entity_pattern] + [k for k in (PLAY_ANIMATION, CAMERA_CUT, SET_SHOT) if k not in self.event_pattern]
        if missing:
            raise ValueError('the stock scene lacks ' + ', '.join(map(hex, missing)))

    def copy_of(self, patterns, kind):
        if kind not in patterns:
            raise ValueError('the stock scene has none of %#x to copy' % kind)
        return copy.deepcopy(patterns[kind])

    def set_origin(self, place, x_axis=(1, 0, 0), y_axis=(0, 1, 0), z_axis=(0, 0, 1)):
        """Where the scene's 0, 0, 0 is in the world; a script can move it"""
        self.schema.put(self.root, [ORIGIN, MATRIX], '16f', *x_axis, 0, *y_axis, 0, *z_axis, 0, *place, 0)

    def new_role(self, name):
        role = joaat(name)
        if role in self.entities:
            raise ValueError('two roles are named ' + name)
        return role

    def new_event(self, kind, role, start, end):
        if not 0 <= start < end:
            raise ValueError('an event from %s to %s s' % (start, end))
        event = self.copy_of(self.event_pattern, kind)
        self.schema.put(event, [ENTITY, ENTITY_ID], 'I', role)
        self.schema.put(event, [START], 'f', start), self.schema.put(event, [END], 'f', end)
        return event

    def note(self, section, role, start, end):
        """The section lists from when to when each role is in it"""
        before = self.seen[section].get(role, (start, end))
        self.seen[section][role] = min(start, before[0]), max(end, before[1])

    def add_actor(self, name, clips, end, model=None, kind='ped', clip=None, start=0.0, preset=None, outfit=0, is_made=True):
        """name: the role. model: the name of the model for the scene to make, None if the script binds something to the role.
        is_made: False if the script brings a thing of this model; stock scenes name the model of such vehicles too
        clip: its name in the clip dictionary `clips`, the role's own if not given
        preset: joaat of a vehicle's preset, its paint and parts; outfit: of a person's, 0 for the usual one"""
        s, role = self.schema, self.new_role(name)
        entity = self.copy_of(self.entity_pattern, MODEL_KINDS[kind])
        s.put(entity, [MODEL], '8s', name_hash(model) if model else bytes(8))
        s.put(entity, [CREATE_ENTITY], 'B', model is not None and is_made)
        if kind == 'ped':
            s.put(entity, [OUTFIT], 'I', outfit)
        s.put_link(entity, [CONDITIONS], None)
        for field, value in MADE_LIKE_STOCK[MODEL_KINDS[kind]]:
            s.put(entity, [field], 'I', value)
        s.put_link(entity, [MOVED_BY], None)
        if preset is None:
            s.put_link(entity, [LOOK], None)
        else:
            s.put_link(entity, [LOOK], Part(LOOK_TYPE, bytes(s.size(LOOK_TYPE)))), s.put(entity, [LOOK, PRESET], 'I', preset)
        self.entities[role] = entity
        event = self.new_event(PLAY_ANIMATION, role, start, end)
        s.put(event, [CLIP, CLIP_DICTIONARY], 'I', joaat(clips)), s.put(event, [CLIP, CLIP_NAME], 'I', joaat(clip or name))
        self.play_plainly(event, PLAY_LIKE_STOCK)
        self.actor_events.append(event)
        self.note(ACTORS_SECTION, role, start, end)

    def add_running_engine(self, name, start, end):
        """The engine of a vehicle runs from the start on; a helicopter's rotors turn by it, and stock clips leave them out"""
        s = self.schema
        event = self.new_event(VEHICLE_EVENT, joaat(name), start, end)
        action = next((a for a in s.list_items(event, [AT_START]) if a.block_type == ENGINE_ACTION), None)
        if action is None or s.list_items(event, [AT_END]):
            raise ValueError("the stock scene's vehicle event does not just start an engine")
        for argument, value in zip(ENGINE_ARGUMENTS, (1, 1, 0)):
            s.put(action, [argument], 'B', value)
        s.put(action, [OVERRIDE_DURATION], 'f', USUAL_DURATION)
        s.put_list(event, [AT_START], T_POINTER, [action])
        self.actor_events.append(event)
        self.note(ACTORS_SECTION, joaat(name), start, end)

    def play_plainly(self, event, fields):
        """Without what the stock event had for its own scene"""
        self.schema.put_link(event, [CHILD_EVENTS], None), self.schema.put(event, [OFFSET], 'f', 0.0)
        for field, form, value in fields:
            self.schema.put(event, [field], form, value)

    def add_shot(self, name, clips, start, end):
        """A camera of its own, from one cut to the next; its clip begins at the cut"""
        s, role = self.schema, self.new_role(name)
        if self.shots and start < self.shots[-1]:
            raise ValueError('shot %s begins before the one before it ends' % name)
        self.shots.append(end)
        camera = self.copy_of(self.entity_pattern, CAMERA)
        condition = s.list_items(camera.links[s.field(camera, CAMERA, CONDITIONS)[1]], [CONDITIONS])[0]      # shown while the shot's value is its name
        s.put(condition, [VALUE], 'I', role)
        self.entities[role] = camera
        cut = self.new_event(CAMERA_CUT, role, start, end)
        play = next(e for e in s.list_items(cut, [CHILD_EVENTS, EVENTS]) if joaat('fwAnimScenePlayCameraAnimEventData', False) == e.block_type)
        play = copy.deepcopy(play)
        s.put(play, [ENTITY, ENTITY_ID], 'I', role), s.put(play, [START], 'f', 0.0), s.put(play, [END], 'f', end - start)
        s.put(play, [CLIP, CLIP_DICTIONARY], 'I', joaat(clips)), s.put(play, [CLIP, CLIP_NAME], 'I', role)
        self.play_plainly(play, CAMERA_LIKE_STOCK)
        s.put_list(cut, [CHILD_EVENTS, EVENTS], T_POINTER, [play])
        choose = self.new_event(SET_SHOT, SHOT_ROLE, start, end)
        s.put(choose, [VALUE], 'I', role), s.put_link(choose, [SHOT_BOUNDS], None)
        self.camera_events += [cut, choose]
        for part in (role, SHOT_ROLE):
            self.note(CAMERA_SECTION, part, start, end)

    def add_subtitle(self, start, end, table, label, speaker):
        """table, label: the text's place in the game's text tables; speaker: a role's name"""
        s = self.schema
        self.entities.setdefault(SUBTITLES_ROLE, self.copy_of(self.entity_pattern, SUBTITLE_ROLE))
        event = self.new_event(SUBTITLE, SUBTITLES_ROLE, start, end)
        s.put_text(event, [TEXT_TABLE], table), s.put_text(event, [TEXT_LABEL], label), s.put(event, [SPEAKER], 'I', joaat(speaker))
        self.actor_events.append(event)
        self.note(ACTORS_SECTION, SUBTITLES_ROLE, start, end)

    def add_sound(self, name, start, end, offset=0.0):
        """name: a set of sounds; offset: seconds of it that are left out at its beginning"""
        s = self.schema
        self.entities[SOUND_ROLE] = sound = self.copy_of(self.entity_pattern, SOUND)
        s.put(sound, [SOUND_SET], 'I', joaat(name))
        event = self.new_event(PLAY_SOUND, SOUND_ROLE, start, end)
        s.put(event, [SOUND_OFFSET], 'f', offset), s.put(event, [PLAIN_SOUND], 'B', 1)
        self.sound_events.append(event)

    def add_fade(self, start, end, to_colour=0.0, from_colour=0.0, colour=BLACK):
        """to_colour, from_colour: seconds that the picture takes to become the colour, and to come back"""
        event = self.new_event(FADE, 0, start, end)
        self.schema.put(event, [COLOUR], 'i', colour)
        self.schema.put(event, [TO_COLOUR], 'f', to_colour), self.schema.put(event, [FROM_COLOUR], 'f', from_colour)
        self.actor_events.append(event)

    def finish(self, length):
        s = self.schema
        if not self.actor_events and not self.camera_events and not self.sound_events:
            raise ValueError('a scene without roles')
        late = max(struct.unpack_from('<f', e.data, s.member(e.block_type, END)[1])[0] for e in self.actor_events + self.camera_events + self.sound_events)
        if late > length + 1e-3:
            raise ValueError('an event ends at %.3f s, after the scene (%.3f s)' % (late, length))
        self.root = copy.deepcopy(self.root)
        parts = {key: self.section(key, events) for key, events in ((ACTORS_SECTION, self.actor_events), (CAMERA_SECTION, self.camera_events), (SOUND_SECTION, self.sound_events)) if events}
        together = copy.deepcopy(self.sections[ALL_SECTIONS])
        s.put_list(together, [SECTION_LIST], 0x4A, list(parts))
        s.put_map(self.root, [SECTIONS], s.map_type(self.root, [SECTIONS]), {**parts, ALL_SECTIONS: together})
        s.put_map(self.root, [ENTITIES], s.map_type(self.root, [ENTITIES]), self.entities)
        lists = s.map_entries(self.root, [PLAY_LISTS])
        name = next(key for key in lists if key not in OTHER_PLAY_LISTS)
        play_list = lists[name]
        s.put_list(play_list, [SECTIONS], 0x4A, [ALL_SECTIONS])
        location_type = s.map_type(play_list, [LOCATIONS])
        s.put_map(play_list, [SPEAKERS], 0, {}), s.put_map(play_list, [CAMERA_SPOTS], 0, {}), s.put_map(play_list, [OFFSETS], 0, {})
        both = {}
        for seen in self.seen.values():
            both.update(seen)
        s.put_map(play_list, [LOCATIONS], location_type, self.locations(both, s.map_entries(play_list, [LOCATIONS])))
        s.put_map(self.root, [PLAY_LISTS], s.map_type(self.root, [PLAY_LISTS]), {name: play_list})
        return s.file(self.root)

    def section(self, key, events):
        section = copy.deepcopy(self.sections[key])
        self.schema.put_list(section, [EVENTS, EVENTS], T_POINTER, events)
        if key == SOUND_SECTION:                       # without places
            return section
        location_type = self.schema.map_type(section, [LOCATIONS])
        self.schema.put_map(section, [CAMERA_SPOTS], 0, {})
        patterns = self.schema.map_entries(section, [LOCATIONS])
        self.schema.put_map(section, [LOCATIONS], location_type, self.locations(self.seen[key], patterns))
        return section

    def locations(self, seen, patterns):
        """Each role's times in a section; its places are left as not measured, as in stock files"""
        found = {}
        for role, (start, end) in seen.items():
            found[role] = location = copy.deepcopy(next(iter(patterns.values())))
            for name in (START_PLACE, END_PLACE, START_TURN, END_TURN):
                self.schema.put(location, [name], '4f', *[NO_PLACE] * 4)
            self.schema.put(location, [START], 'f', start), self.schema.put(location, [END], 'f', end)
        return found
