"""Checks rpf9_gfx: larp's gfx.rs unit tests ported (byte for byte where they give bytes), then every
Scaleform movie of Xbox 1.0.2.1 (needs the game files and keys).

Run: RPF9_CRYPT_CFG=... RPF9_KEYBANK=... python3 test_rpf9_gfx.py
"""
import struct
import sys
import zlib

from rpf9_gfx import (DEFINE_SHAPE_3, DEFINE_SPRITE, END, PLACE_OBJECT_2, PLACE_OBJECT_3, REMOVE_OBJECT_2,
                      SHOW_FRAME, SYMBOL_CLASS, Change, Contour, Curve, Line, Movie, Placement, Point, ShapeBody,
                      Sprite, Tag, names_movie, shape, tags)

MOVIE_ARCHIVE, MOVIE_FOLDER = 'data', 'data/data/ui/scaleform'
GAME_MOVIES = 87               # GFX members found under data/ui/scaleform (all uncompressed)


def tag(code, body):
    return struct.pack('<H', (code << 6) | len(body)) + bytes(body)


def long_tag(code, body):
    return struct.pack('<HI', (code << 6) | 0x3F, len(body)) + bytes(body)


def movie(tag_bytes):
    """The magic, a version, the length, a frame rectangle of 11-bit fields (7 bytes), a rate and a frame
    count, then the tags."""
    data = bytearray(b'GFX\x0b\0\0\0\0' + bytes([11 << 3, 0, 0, 0, 0, 0, 0]) + bytes([0, 30, 1, 0]))
    data += b''.join(tag_bytes)
    data[4:8] = struct.pack('<I', len(data))
    return bytes(data)


def point(x, y):
    return Point(x, y)


def lines(start, to):
    return Contour(start, [Line(p) for p in to])


def record_flags(body, bounds_bytes):
    """Flags of each style-change record of a written shape, decoded apart from the writer."""
    data, state = body.bytes, {'at': (2 + bounds_bytes + 8) * 8}

    def take(count):
        value = 0
        for _ in range(count):
            at = state['at']
            value = (value << 1) | ((data[at // 8] >> (7 - at % 8)) & 1)
            state['at'] += 1
        return value

    found = []
    while True:
        if take(1) == 0:
            flags = take(5)
            if flags == 0:
                return found
            found.append(flags)
            if flags & 1:
                width = take(5)
                take(2 * width)
            take(int(flags & 2 != 0) + int(flags & 4 != 0))
        elif take(1) == 1:
            width = take(4) + 2
            both = take(1) == 1
            take(2 * width if both else 1 + width)
        else:
            width = take(4) + 2
            take(4 * width)


# --- larp's unit tests -----------------------------------------------------------------------------
def check_tags_with_short_and_long_headers_are_listed_up_to_the_end_tag(_):
    data = movie([tag(DEFINE_SPRITE, [1, 2, 3, 4]), long_tag(DEFINE_SHAPE_3, [4, 5]), tag(END, []),
                  tag(DEFINE_SPRITE, [9])])
    parsed = Movie.parse(data)
    # The first tag starts after 8 header bytes, 7 of the rectangle and 4 of the rate and frame count.
    return parsed.first == 19 and parsed.tags == [Tag(DEFINE_SPRITE, 19, range(21, 25)),
                                                   Tag(DEFINE_SHAPE_3, 25, range(31, 33)),
                                                   Tag(END, 33, range(35, 35))]


def check_a_tag_past_its_range_is_refused(_):
    data = tag(DEFINE_SPRITE, [1, 2, 3])
    huge = bytes([0xFF, 0x09, 0xFF, 0xFF, 0xFF, 0xFF])
    return tags(data, 0, 4) is None and tags(data, 0, 1) is None and tags(huge, 0, len(huge)) is None


def check_bytes_that_are_no_movie_are_not_parsed(_):
    good = movie([tag(END, [])])
    wrong_length = bytearray(good)
    wrong_length[4] += 1
    return (Movie.parse(good) is not None and Movie.parse(b'CFX' + good[3:]) is None
            and Movie.parse(bytes(wrong_length)) is None and Movie.parse(b'GFX') is None
            and Movie.parse(b'') is None)


def check_replacing_a_shape_keeps_every_other_tag_and_fixes_the_length(_):
    sprite, kept = tag(DEFINE_SPRITE, [1, 0, 1, 0]), tag(DEFINE_SHAPE_3, [8, 0, 0xAA])
    original = movie([sprite, tag(DEFINE_SHAPE_3, [7, 0, 0xAA]), kept, tag(END, [])])
    new = bytes([7, 0, 1, 2, 3, 4, 5])
    replaced = Movie.parse(original).replace_shapes([ShapeBody(7, new)])
    return replaced == movie([sprite, long_tag(DEFINE_SHAPE_3, new), kept, tag(END, [])])


def check_a_body_that_names_no_shape_once_is_refused(_):
    twice = Movie.parse(movie([tag(DEFINE_SHAPE_3, [7, 0]), tag(DEFINE_SHAPE_3, [7, 0]), tag(END, [])]))
    once = Movie.parse(movie([tag(DEFINE_SHAPE_3, [7, 0]), tag(END, [])]))
    return (twice.shape_counts == {7: 2} and twice.replace_shapes([ShapeBody(7, b'\x07\0')]) is None
            and once.replace_shapes([ShapeBody(8, b'\x08\0')]) is None
            and once.replace_shapes([ShapeBody(7, b'\x07\0\x01'), ShapeBody(7, b'\x07\0\x02')]) is None)


def check_a_shape_gives_its_bounds_and_solid_colour(_):
    outline = Contour(point(-40, 10), [Line(p) for p in (point(300, 10), point(300, 700), point(-40, 10))])
    written = shape(7, [1, 2, 3, 4], [outline])
    gradient = bytes([8, 0, 0x08, 0, 0xFF, 1, 0, 0x10])          # no one colour; a long count read past
    long_count = bytes([9, 0, 0x08, 0, 0xFF, 1, 0, 0, 9, 8, 7, 6])
    parsed = Movie.parse(movie([long_tag(DEFINE_SHAPE_3, written.bytes), tag(DEFINE_SHAPE_3, gradient),
                                tag(DEFINE_SHAPE_3, long_count), tag(END, [])]))
    found = parsed.shape_look(7)
    return ((found.low, found.high) == (point(-40, 10), point(300, 700)) and found.rgba == (1, 2, 3, 4)
            and parsed.shape_look(8).rgba is None and parsed.shape_look(9).rgba == (9, 8, 7, 6)
            and parsed.shape_look(10) is None)


def check_a_shape_tag_too_short_for_an_id_names_no_shape(_):
    parsed = Movie.parse(movie([tag(DEFINE_SHAPE_3, []), tag(END, [0] * 7)]))
    return not parsed.shape_counts and parsed.replace_shapes([ShapeBody(7, b'\x07\0')]) is None


def check_a_sprite_lists_what_each_placement_does_frame_by_frame(_):
    own = b''.join([
        tag(PLACE_OBJECT_2, [0b110, 1, 0, 2, 1, 0]),       # places 0x0102 at depth 1
        tag(PLACE_OBJECT_2, [0b011, 1, 0, 3, 0]),          # replaces depth 1 with 3
        tag(PLACE_OBJECT_2, [0x46, 2, 0, 9, 0]),           # places 9 at depth 2 as a mask
        tag(SHOW_FRAME, []),
        tag(PLACE_OBJECT_2, [0b101, 1, 0, 0]),             # moves depth 1
        tag(REMOVE_OBJECT_2, [1, 0]),
        tag(PLACE_OBJECT_3, [0, 0, 4, 0]),
        tag(END, []),
    ])
    sprites = Movie.parse(movie([tag(DEFINE_SPRITE, bytes([5, 0, 2, 0]) + own), tag(END, [])])).sprites()
    return sprites == [Sprite(5, [Placement(0, 1, Change('place', 0x0102)), Placement(0, 1, Change('replace', 3)),
                                  Placement(0, 2, Change('mask', 9)), Placement(1, 1, Change('modify')),
                                  Placement(1, 1, Change('remove')), Placement(1, 4, Change('unread'))])]


def check_a_placement_too_short_for_its_fields_is_refused(_):
    own = tag(PLACE_OBJECT_2, [0b10, 1, 0]) + tag(END, [])
    parsed = Movie.parse(movie([tag(DEFINE_SPRITE, bytes([5, 0, 1, 0]) + own), tag(PLACE_OBJECT_2, [0b10, 1]),
                                tag(END, [])]))
    return parsed.sprites() is None and parsed.timeline() is None


def check_classes_are_read_name_by_name_and_a_cut_table_is_refused(_):
    table = bytes([2, 0, 5, 0]) + b'first\0' + bytes([6, 0]) + b'second\0'
    good = Movie.parse(movie([tag(SYMBOL_CLASS, table), tag(END, [])]))
    cut = Movie.parse(movie([tag(SYMBOL_CLASS, table[:-1]), tag(END, [])]))
    return good.classes() == [(5, b'first'), (6, b'second')] and cut.classes() is None


def check_a_clockwise_triangle_is_filled_with_style_zero(_):
    body = shape(7, [0xFF] * 4, [lines(point(0, 0), [point(20, 0), point(0, 20), point(0, 0)])])
    return body.id == 7 and body.bytes == bytes([
        0x07, 0x00, 0x30, 0x0A, 0x00, 0xA0, 0x01, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x10,
        0x0C, 0x27, 0x4A, 0x80, 0x69, 0xB1, 0x4D, 0x20, 0x58, 0x00])


def check_a_curve_is_written_as_a_control_and_an_anchor_delta(_):
    leaf = Contour(point(10, 10), [Curve(point(30, 10), point(30, 30)), Line(point(10, 10))])
    return shape(1, [0, 0, 0, 0xFF], [leaf]).bytes == bytes([
        0x01, 0x00, 0x31, 0x4F, 0x14, 0xF0, 0x01, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x00, 0x10,
        0x0C, 0xAA, 0x56, 0x45, 0x00, 0x01, 0x4D, 0x36, 0x58, 0x00])


def check_only_the_first_contour_sets_the_fill_and_every_contour_moves(_):
    triangle = shape(1, [0] * 4, [lines(point(0, 0), [point(0, 20), point(20, 0), point(0, 0)])])
    outer = lines(point(0, 0), [point(0, 40), point(40, 40), point(40, 0), point(0, 0)])
    hole = lines(point(10, 10), [point(30, 10), point(30, 30), point(10, 30), point(10, 10)])
    ring = shape(2, [0] * 4, [hole, outer])
    # Bounds of 6-bit fields take 4 bytes, of 7-bit fields 5.
    return record_flags(triangle, 4) == [0b00011] and record_flags(ring, 5) == [0b00011, 0b00001]


def check_a_movie_with_a_button_says_so(_):
    return (not Movie.parse(movie([tag(END, [])])).defines_buttons()
            and Movie.parse(movie([tag(34, [1, 0, 0, 0, 0, 0]), tag(END, [])])).defines_buttons())


def check_an_outline_moves_into_other_points(_):
    moved = lines(point(1, 2), [point(3, 4), point(1, 2)]).map(lambda p: (p.x / 2.0, float(p.y)))
    return (moved.start == (0.5, 2.0) and moved.edges == [Line((1.5, 4.0)), Line((0.5, 2.0))]
            and moved.points() == [(0.5, 2.0), (1.5, 4.0), (1.5, 4.0), (0.5, 2.0), (0.5, 2.0)])


def check_a_shape_without_contours_is_empty(_):
    return shape(0x0102, [0, 0, 0, 0xFF], []).bytes == bytes([
        0x02, 0x01, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x00, 0x10, 0x00])


def check_an_edge_too_long_for_its_record_is_refused(_):
    long_edge = lines(point(0, 0), [point(1 << 16, 0), point(0, 0)])
    far = lines(point(2 ** 31 - 1, 0), [point(-2 ** 31, 0), point(2 ** 31 - 1, 0)])
    return shape(1, [0] * 4, [long_edge]) is None and shape(1, [0] * 4, [far]) is None


def check_a_contour_that_does_not_end_where_it_starts_is_refused(_):
    return (shape(1, [0] * 4, [lines(point(0, 0), [point(20, 0), point(0, 20)])]) is None
            and shape(1, [0] * 4, [lines(point(0, 0), [])]) is None)


def check_a_header_names_a_movie_of_its_own_length(_):
    header = b'GFX\x0b\x20\0\0\0'
    return names_movie(header, 32) and not names_movie(header, 31) and not names_movie(b'CFX\x0b\x20\0\0\0', 32)


def check_truncated_movie_and_sprite_headers_are_refused(_):
    truncated = b'GFX\x0b\x09\x00\x00\x00\x00'       # header length 9: the first tag would start at 13
    sprite = Movie.parse(movie([tag(DEFINE_SPRITE, [1, 0]), tag(END, [])]))
    return Movie.parse(truncated) is None and sprite.sprites() is None


# --- beyond larp -----------------------------------------------------------------------------------
def check_a_compressed_movie_reads_as_its_uncompressed_form(_):
    plain = movie([tag(DEFINE_SHAPE_3, [7, 0]), tag(END, [])])
    compressed = b'CFX' + plain[3:8] + zlib.compress(plain[8:])
    parsed = Movie.parse(compressed)
    return parsed is not None and parsed.data == plain and parsed.shape_counts == {7: 1}


def check_every_game_movie_parses_with_its_sprites_timeline_and_classes(browser):
    from explorer_search import SearchIndex
    archive = browser.archive(MOVIE_ARCHIVE)
    parsed = 0
    for path, entry in SearchIndex.archive_rows(browser, MOVIE_ARCHIVE):
        if not path.startswith(MOVIE_FOLDER) or entry.resource_version is not None:
            continue
        if archive.head(entry)[:3] != b'GFX':
            continue
        found = Movie.parse(archive.read(entry))
        if found is None or None in (found.sprites(), found.timeline(), found.classes()):
            return False
        parsed += 1
    return parsed == GAME_MOVIES


CHECKS = [check_tags_with_short_and_long_headers_are_listed_up_to_the_end_tag, check_a_tag_past_its_range_is_refused,
          check_bytes_that_are_no_movie_are_not_parsed,
          check_replacing_a_shape_keeps_every_other_tag_and_fixes_the_length,
          check_a_body_that_names_no_shape_once_is_refused, check_a_shape_gives_its_bounds_and_solid_colour,
          check_a_shape_tag_too_short_for_an_id_names_no_shape,
          check_a_sprite_lists_what_each_placement_does_frame_by_frame,
          check_a_placement_too_short_for_its_fields_is_refused,
          check_classes_are_read_name_by_name_and_a_cut_table_is_refused,
          check_a_clockwise_triangle_is_filled_with_style_zero,
          check_a_curve_is_written_as_a_control_and_an_anchor_delta,
          check_only_the_first_contour_sets_the_fill_and_every_contour_moves, check_a_movie_with_a_button_says_so,
          check_an_outline_moves_into_other_points, check_a_shape_without_contours_is_empty,
          check_an_edge_too_long_for_its_record_is_refused,
          check_a_contour_that_does_not_end_where_it_starts_is_refused,
          check_a_header_names_a_movie_of_its_own_length, check_truncated_movie_and_sprite_headers_are_refused,
          check_a_compressed_movie_reads_as_its_uncompressed_form,
          check_every_game_movie_parses_with_its_sprites_timeline_and_classes]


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
