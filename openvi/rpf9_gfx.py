"""Scaleform GFx movies: the GFX container around a SWF tag stream (port of larp's larp-formats gfx.rs).

Reads a movie's header, tags, shapes, sprites, placements and class names; writes solid vector shapes;
builds a copy of a movie with some of its shapes replaced. Beyond larp: compressed movies (CFX: zlib after
the 8-byte header, as SWF's CWS) are inflated before reading. Scripts, fonts, bitmaps and placement
matrices are not interpreted (their tags are listed).
"""
import struct
import zlib
from dataclasses import dataclass, field

# Tag codes of the SWF tag stream.
END, SHOW_FRAME, PLACE_OBJECT, REMOVE_OBJECT, DEFINE_BUTTON = 0, 1, 4, 5, 7
DEFINE_BUTTON_2, PLACE_OBJECT_2, REMOVE_OBJECT_2, DEFINE_SHAPE_3 = 34, 26, 28, 32
DEFINE_SPRITE, PLACE_OBJECT_3, SYMBOL_CLASS = 39, 70, 76
# SWF tag names (public SWF file format) for listings.
TAG_NAMES = {
    0: 'End', 1: 'ShowFrame', 2: 'DefineShape', 4: 'PlaceObject', 5: 'RemoveObject', 6: 'DefineBits',
    7: 'DefineButton', 8: 'JPEGTables', 9: 'SetBackgroundColor', 10: 'DefineFont', 11: 'DefineText',
    12: 'DoAction', 13: 'DefineFontInfo', 14: 'DefineSound', 15: 'StartSound', 17: 'DefineButtonSound',
    18: 'SoundStreamHead', 19: 'SoundStreamBlock', 20: 'DefineBitsLossless', 21: 'DefineBitsJPEG2',
    22: 'DefineShape2', 23: 'DefineButtonCxform', 24: 'Protect', 26: 'PlaceObject2', 28: 'RemoveObject2',
    32: 'DefineShape3', 33: 'DefineText2', 34: 'DefineButton2', 35: 'DefineBitsJPEG3',
    36: 'DefineBitsLossless2', 37: 'DefineEditText', 39: 'DefineSprite', 43: 'FrameLabel',
    45: 'SoundStreamHead2', 46: 'DefineMorphShape', 48: 'DefineFont2', 56: 'ExportAssets',
    57: 'ImportAssets', 58: 'EnableDebugger', 59: 'DoInitAction', 60: 'DefineVideoStream', 61: 'VideoFrame',
    62: 'DefineFontInfo2', 64: 'EnableDebugger2', 65: 'ScriptLimits', 66: 'SetTabIndex', 69: 'FileAttributes',
    70: 'PlaceObject3', 71: 'ImportAssets2', 73: 'DefineFontAlignZones', 74: 'CSMTextSettings',
    75: 'DefineFont3', 76: 'SymbolClass', 77: 'Metadata', 78: 'DefineScalingGrid', 82: 'DoABC',
    83: 'DefineShape4', 84: 'DefineMorphShape2', 86: 'DefineSceneAndFrameLabelData',
    87: 'DefineBinaryData', 88: 'DefineFontName', 89: 'StartSound2', 90: 'DefineBitsJPEG4', 91: 'DefineFont4',
}

LONG_TAG = 0x3F                   # a tag header's length field when a u32 length follows
PLACE_MOVES, PLACE_NAMES_CHARACTER, PLACE_CLIPS = 1, 2, 0x40   # PlaceObject2 flags
MOVE_TO, FILL_STYLE_0 = 0b00001, 0b00010                      # shape record style-change flags
HEADER_BYTES = 8                  # GFX, a version, the movie's length
WIDEST_FIELD_BITS = 31            # widest signed bounds / move field
WIDEST_EDGE_BITS = 17             # widest signed edge delta (a 4-bit count plus 2)
MOVIE, COMPRESSED_MOVIE = b'GFX', b'CFX'


@dataclass(frozen=True)
class Point:
    """A position in twips (a twentieth of a pixel), y down."""
    x: int
    y: int


@dataclass(frozen=True)
class Line:
    to: object


@dataclass(frozen=True)
class Curve:
    """A quadratic curve."""
    control: object
    to: object


def edge_points(edge):
    """The edge's control and end; a line's control is its end."""
    return (edge.to, edge.to) if isinstance(edge, Line) else (edge.control, edge.to)


def edge_map(edge, place):
    return Line(place(edge.to)) if isinstance(edge, Line) else Curve(place(edge.control), place(edge.to))


@dataclass
class Contour:
    """One closed outline."""
    start: object
    edges: list

    def points(self):
        """Its start, then each edge's control and end."""
        out = [self.start]
        for edge in self.edges:
            out += edge_points(edge)
        return out

    def map(self, place):
        return Contour(place(self.start), [edge_map(edge, place) for edge in self.edges])

    def closed(self):
        return bool(self.edges) and edge_points(self.edges[-1])[1] == self.start


@dataclass(frozen=True)
class ShapeBody:
    """The body of a DefineShape3 tag made by shape(); it carries the id of the shape it defines."""
    id: int
    bytes: bytes


@dataclass(frozen=True)
class Change:
    """What a placement does at its depth: kind 'place', 'mask', 'replace' (with a character), 'modify',
    'remove' or 'unread' (PlaceObject3)."""
    kind: str
    character: int = None


@dataclass(frozen=True)
class Placement:
    frame: int
    depth: int
    change: Change


@dataclass
class Sprite:
    id: int
    placements: list


@dataclass(frozen=True)
class Tag:
    code: int
    start: int
    body: range

    @property
    def name(self):
        return TAG_NAMES.get(self.code, 'tag %d' % self.code)


@dataclass(frozen=True)
class ShapeLook:
    """A shape's bounds in twips and the colour of its first fill style when that is solid."""
    low: Point
    high: Point
    rgba: tuple = None


def u16_at(data, at):
    return struct.unpack_from('<H', data, at)[0] if 0 <= at and at + 2 <= len(data) else None


def u32_at(data, at):
    return struct.unpack_from('<I', data, at)[0] if 0 <= at and at + 4 <= len(data) else None


def tags(data, start, end):
    """The tags in data[start:end], up to and including the first end tag; None when a tag runs past."""
    if start > end or end > len(data):
        return None
    found, at = [], start
    while at < end:
        head = u16_at(data, at)
        if head is None:
            return None
        code = head >> 6
        if head & LONG_TAG == LONG_TAG:
            length = u32_at(data, at + 2)
            if length is None:
                return None
            body = at + 6
        else:
            body, length = at + 2, head & LONG_TAG
        if body + length > end:
            return None
        found.append(Tag(code, at, range(body, body + length)))
        if code == END:
            break
        at = body + length
    return found


def placements(data, tag_list):
    """The placements among tag_list, frame by frame; None when one is too short for its fields."""
    found, frame = [], 0
    for tag in tag_list:
        body = data[tag.body.start:tag.body.stop]
        if tag.code == SHOW_FRAME:
            frame = min(frame + 1, 0xFFFF)
            continue
        if tag.code == PLACE_OBJECT:              # a character, then a depth
            depth, character = u16_at(body, 2), u16_at(body, 0)
            if None in (depth, character):
                return None
            change = Change('place', character)
        elif tag.code == PLACE_OBJECT_2:          # flags, a depth, the character when the flags name one
            if not body:
                return None
            flags, depth = body[0], u16_at(body, 1)
            moves, names = flags & PLACE_MOVES != 0, flags & PLACE_NAMES_CHARACTER != 0
            if names:
                character = u16_at(body, 3)
                if character is None:
                    return None
                kind = 'replace' if moves else ('mask' if flags & PLACE_CLIPS else 'place')
                change = Change(kind, character)
            else:
                change = Change('modify')
        elif tag.code == PLACE_OBJECT_3:          # two bytes of flags, then a depth
            depth, change = u16_at(body, 2), Change('unread')
        elif tag.code == REMOVE_OBJECT:           # a character, then a depth
            depth, change = u16_at(body, 2), Change('remove')
        elif tag.code == REMOVE_OBJECT_2:         # the depth alone
            depth, change = u16_at(body, 0), Change('remove')
        else:
            continue
        if depth is None:
            return None
        found.append(Placement(frame, depth, change))
    return found


def names_movie(header, length):
    """Whether an 8-byte header starts an uncompressed movie `length` bytes long."""
    return len(header) >= HEADER_BYTES and header[:3] == MOVIE and u32_at(header, 4) == length


def inflate(data):
    """An uncompressed movie of a GFX or CFX one (CFX: the header's length is the inflated length)."""
    if data[:3] != COMPRESSED_MOVIE:
        return data
    length = u32_at(data, 4)
    if length is None:
        raise ValueError('compressed movie without a header')
    body = zlib.decompress(data[HEADER_BYTES:])
    return MOVIE + data[3:HEADER_BYTES] + body[:max(length - HEADER_BYTES, 0)]


def signed_field(data, start_bit, width):
    """A signed big-endian bit field; a field of no bits is 0. None when it runs past the data."""
    value = 0
    for bit in range(start_bit, start_bit + width):
        if bit // 8 >= len(data):
            return None
        value = (value << 1) | ((data[bit // 8] >> (7 - bit % 8)) & 1)
    if width and value >> (width - 1):
        value -= 1 << width
    return value


def look(data):
    """A shape's look from the bytes after its id: the bounds (a 5-bit field width, then x min, x max,
    y min, y max), then the fill styles (a count, 0xFF and a u16 for a long one; solid: type 0, RGBA)."""
    if not data:
        return None
    width = data[0] >> 3
    left, right, top, bottom = (signed_field(data, 5 + i * width, width) for i in range(4))
    if None in (left, right, top, bottom):
        return None
    at = (5 + 4 * width + 7) // 8
    if at >= len(data):
        return None
    count = data[at]
    if count == 0xFF:
        at += 2
        count = u16_at(data, at - 1)
        if count is None:
            return None
    rgba = None
    if count >= 1 and at + 1 < len(data) and data[at + 1] == 0:
        if at + 6 > len(data):
            return None
        rgba = tuple(data[at + 2:at + 6])
    return ShapeLook(Point(left, top), Point(right, bottom), rgba)


@dataclass
class Movie:
    """An uncompressed movie with its top-level tags listed (Movie.parse)."""
    data: bytes
    first: int                       # where the first tag starts, after the header
    tags: list
    shape_counts: dict = field(default_factory=dict)   # how many DefineShape3 tags define each id

    @classmethod
    def parse(cls, data):
        """None when data is not a movie, its header length is not its own, or a tag runs past the end."""
        try:
            data = inflate(bytes(data))
        except (ValueError, zlib.error):
            return None
        if not names_movie(data[:HEADER_BYTES], len(data)) or len(data) <= HEADER_BYTES:
            return None
        # The frame rectangle: a 5-bit field width, then four fields; the frame rate and count follow.
        field_bits = data[8] >> 3
        first = 8 + (5 + 4 * field_bits + 7) // 8 + 4
        found = tags(data, first, len(data))
        if found is None:
            return None
        counts = {}
        for tag in found:
            if tag.code == DEFINE_SHAPE_3:
                shape_id = u16_at(data[tag.body.start:tag.body.stop], 0)
                if shape_id is not None:
                    counts[shape_id] = counts.get(shape_id, 0) + 1
        return cls(data, first, found, counts)

    # --- header ------------------------------------------------------------------------------------
    @property
    def version(self):
        return self.data[3]

    def frame_rect(self):
        """(x min, x max, y min, y max) of the stage in twips."""
        width = self.data[8] >> 3
        return tuple(signed_field(self.data[8:], 5 + i * width, width) for i in range(4))

    def frame_rate(self):
        """Frames a second (8.8 fixed point) and the frame count."""
        at = self.first - 4
        return self.data[at + 1] + self.data[at] / 256, u16_at(self.data, at + 2)

    # --- tags --------------------------------------------------------------------------------------
    def bodies(self, code):
        return [self.data[t.body.start:t.body.stop] for t in self.tags if t.code == code]

    def shape_look(self, shape_id):
        """Bounds and first fill of shape_id, when exactly one DefineShape3 defines it."""
        if self.shape_counts.get(shape_id) != 1:
            return None
        body = next(b for b in self.bodies(DEFINE_SHAPE_3) if u16_at(b, 0) == shape_id)
        return look(body[2:])

    def defines_buttons(self):
        """Whether the movie defines buttons, whose records place characters not read here."""
        return any(t.code in (DEFINE_BUTTON, DEFINE_BUTTON_2) for t in self.tags)

    def timeline(self):
        """The placements of the movie's own timeline; None when one is too short."""
        return placements(self.data, self.tags)

    def sprites(self):
        """The movie's sprites: an id, a frame count, then tags of their own. None when a sprite's tags
        run past its body or a placement is too short."""
        out = []
        for body in self.bodies(DEFINE_SPRITE):
            own = tags(body, 4, len(body))
            sprite_id = u16_at(body, 0)
            if own is None or sprite_id is None:
                return None
            placed = placements(body, own)
            if placed is None:
                return None
            out.append(Sprite(sprite_id, placed))
        return out

    def classes(self):
        """[(character id, class name bytes)]: a count, then an id and a NUL-terminated name each.
        None when a table is cut short."""
        found = []
        for body in self.bodies(SYMBOL_CLASS):
            count = u16_at(body, 0)
            if count is None:
                return None
            at = 2
            for _ in range(count):
                character = u16_at(body, at)
                end = body.find(b'\0', at + 2)
                if character is None or end < 0:
                    return None
                found.append((character, body[at + 2:end]))
                at = end + 1
        return found

    def replace_shapes(self, bodies):
        """A copy in which each ShapeBody replaces the shape it names, every other tag as it was. None
        when two bodies name one shape, or a body names no DefineShape3 or more than one."""
        by_id = {}
        for body in bodies:
            if self.shape_counts.get(body.id) != 1 or body.id in by_id:
                return None
            by_id[body.id] = body
        out = bytearray(self.data[:self.first])
        for tag in self.tags:
            shape_id = u16_at(self.data[tag.body.start:tag.body.stop], 0) if tag.code == DEFINE_SHAPE_3 else None
            body = by_id.get(shape_id)
            if body is None:
                out += self.data[tag.start:tag.body.stop]
                continue
            out += struct.pack('<HI', (DEFINE_SHAPE_3 << 6) | LONG_TAG, len(body.bytes)) + body.bytes
        out[4:8] = struct.pack('<I', len(out))
        return bytes(out)


# --- writing shapes --------------------------------------------------------------------------------
class Bits:
    """Bits written most significant first."""

    def __init__(self, data=b''):
        self.bytes, self.free = bytearray(data), 0

    def put(self, value, count):
        for bit in range(count - 1, -1, -1):
            if self.free == 0:
                self.bytes.append(0)
                self.free = 8
            self.free -= 1
            self.bytes[-1] |= ((value >> bit) & 1) << self.free

    def signed(self, value, count):
        self.put(value & 0xFFFFFFFF, count)


def field_bits(values):
    """The bits a signed field needs to hold every value."""
    widths = [33 - (32 - ((v ^ (v >> 31)) & 0xFFFFFFFF).bit_length()) for v in values]
    return max(widths) if widths else 1


def shape(shape_id, rgba, contours):
    """A DefineShape3 body: contours filled with one solid colour (holes running the other way), every
    edge carrying the colour as fill style 0. None when a contour is not closed or a coordinate does not
    fit the record's fields."""
    if not all(c.closed() for c in contours):
        return None
    points = [p for c in contours for p in c.points()]
    bounds = [min((p.x for p in points), default=0), max((p.x for p in points), default=0),
              min((p.y for p in points), default=0), max((p.y for p in points), default=0)]
    bits = Bits(struct.pack('<H', shape_id))
    count = field_bits(bounds)
    if count > WIDEST_FIELD_BITS:
        return None
    bits.put(count, 5)
    for value in bounds:
        bits.signed(value, count)
    # Byte-aligned from here: one solid fill style, no line styles, one fill-index bit, no line bits.
    bits.free = 0
    bits.bytes += bytes([1, 0]) + bytes(rgba) + bytes([0, 0x10])
    for index, contour in enumerate(contours):
        first = index == 0
        bits.put(0, 1)
        bits.put(FILL_STYLE_0 | MOVE_TO if first else MOVE_TO, 5)
        count = field_bits([contour.start.x, contour.start.y])
        bits.put(count, 5)
        bits.signed(contour.start.x, count)
        bits.signed(contour.start.y, count)
        if first:
            bits.put(1, 1)
        at = contour.start
        for edge in contour.edges:
            if isinstance(edge, Line):
                deltas = [edge.to.x - at.x, edge.to.y - at.y]
                if deltas == [0, 0]:
                    continue
                straight = True
            else:
                deltas = [edge.control.x - at.x, edge.control.y - at.y,
                          edge.to.x - edge.control.x, edge.to.y - edge.control.y]
                straight = False
            count = max(field_bits(deltas), 2)
            if count > WIDEST_EDGE_BITS:
                return None
            # An edge record: straight or curved, the deltas' width less two, a straight edge's general form.
            bits.put(0b11 if straight else 0b10, 2)
            bits.put(count - 2, 4)
            if straight:
                bits.put(1, 1)
            for value in deltas:
                bits.signed(value, count)
            at = edge.to
    bits.put(0, 6)            # the end record: a non-edge record with no flags
    return ShapeBody(shape_id, bytes(bits.bytes))


def summary(data):
    """Plain description of a movie for viewers, or None when the data is no movie."""
    movie = Movie.parse(data)
    if movie is None:
        return None
    rate, frames = movie.frame_rate()
    counts = {}
    for tag in movie.tags:
        counts[tag.name] = counts.get(tag.name, 0) + 1
    shapes = {}
    for shape_id in sorted(movie.shape_counts):
        found = movie.shape_look(shape_id)
        if found is not None:
            shapes[shape_id] = {'low': [found.low.x, found.low.y], 'high': [found.high.x, found.high.y],
                                'rgba': list(found.rgba) if found.rgba else None}
    sprites = movie.sprites()
    timeline = movie.timeline()
    classes = movie.classes()

    def placed(items):
        return [{'frame': p.frame, 'depth': p.depth, 'change': p.change.kind, 'character': p.change.character}
                for p in items]

    return {
        'compressed': bytes(data[:3]) == COMPRESSED_MOVIE, 'version': movie.version, 'bytes': len(movie.data),
        'stage twips': movie.frame_rect(), 'frame rate': rate, 'frames': frames,
        'tag counts': counts, 'defines buttons': movie.defines_buttons(),
        'classes': {c: n.decode('latin-1') for c, n in classes} if classes is not None else 'table cut short',
        'shapes': shapes,
        'timeline': placed(timeline) if timeline is not None else 'a placement is cut short',
        'sprites': {s.id: placed(s.placements) for s in sprites} if sprites is not None else 'a sprite is cut short',
        'tags': [{'tag': t.name, 'code': t.code, 'at': t.start, 'bytes': len(t.body)} for t in movie.tags],
    }
