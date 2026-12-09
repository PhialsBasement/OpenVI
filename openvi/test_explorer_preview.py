"""Checks the explorer's Qt-free previews; the first two need nothing, the rest the game files and keys.

Run: RPF9_CRYPT_CFG=... RPF9_KEYBANK=... python3 test_explorer_preview.py
"""
import json
import sys

import numpy as np
from PIL import Image

import explorer_preview
import explorer_tools
from explorer_search import SearchIndex

TWENTY_BYTES = bytes(range(0x41, 0x55))       # 'A'..'T'
FIRST_HEX_ROW = '00000000  41 42 43 44 45 46 47 48 49 4a 4b 4c 4d 4e 4f 50  ABCDEFGHIJKLMNOP'
GRAPHICS_DICTIONARY = 'textures/textures/graphics/graphics'
GRAPHICS_TEXTURES = 134                        # as test_rpf9_texture
FRAGMENT = 'core_restofworld/levels/americas/props/cvar/am_cvar/cvar_am_victim_junkyard_01a'
SCRIPT_ARCHIVE, SCRIPT_NAME = 'story000_script', 'compoundkingfishersseedymotel'
BINK_VIDEO = 'core_restofworld/movies/tv/promo_seni.bk2'
# Read from its header by hand: 730 frames of 1920x1080 at 30 fps, one audio track.
BINK_FRAMES, BINK_SIZE, BINK_FPS, BINK_AUDIO_TRACKS = 730, (1920, 1080), 30, 1
SCALEFORM_MOVIE = 'data/data/ui/scaleform/scaleform_general/minimap'
SCALEFORM_VERSION = 0x2A                       # every game movie's header version byte
BVH_QUAD = 'core_bvh4/#088b6b4ee8795302/int_abd_1_rt_1_lp'
BVH_QUAD_TRIANGLES = 2                         # its drawable is one quad


def check_hex_dump_shows_offset_hex_and_text(_):
    rows = explorer_preview.hex_dump(TWENTY_BYTES).splitlines()
    return len(rows) == 2 and rows[0] == FIRST_HEX_ROW and rows[1].startswith('00000010  51 52 53 54')


def check_plain_makes_reader_values_json_safe(_):
    largest_u64 = 2 ** 64 - 1
    value = {'array': np.zeros((3, 4), np.float32), 'raw': b'\x01\x02', 'span': range(2, 5), 'hash': largest_u64}
    return explorer_preview.plain(value) == {'array': {'array': [3, 4], 'dtype': 'float32'}, 'raw': '0102',
                                             'span': [2, 5], 'hash': largest_u64}


def read(browser, path):
    node = browser.resolve(path)
    return node.archive.read(node.entry), node.entry


def check_every_graphics_texture_gets_an_image(browser):
    data, entry = read(browser, GRAPHICS_DICTIONARY)
    found = explorer_preview.textures(data, entry.system_size)
    return len(found) == GRAPHICS_TEXTURES and all(isinstance(image, Image.Image) for _, _, image in found)


def check_fragment_meshes_index_their_vertices_and_include_collision(browser):
    data, entry = read(browser, FRAGMENT)
    meshes = explorer_preview.meshes(data, entry)
    names = [name for name, _, _ in meshes]
    return ('collision' in names and len(meshes) > 1
            and all(len(t) == 0 or t.max() < len(p) for _, p, t in meshes))


def check_script_tools_disassemble_and_decompile(browser):
    path, entry = next((p, e) for p, e in SearchIndex.archive_rows(browser, SCRIPT_ARCHIVE)
                       if p.endswith('/' + SCRIPT_NAME))
    data = browser.archive(SCRIPT_ARCHIVE).read(entry)
    disassembly = explorer_tools.disassemble(data, entry.offset)
    source = explorer_tools.decompile(data, entry.offset)
    return disassembly.startswith('; scrasm text') and f'script: {SCRIPT_NAME}' in source


def check_bink2_header_reads_frames_size_and_rate(browser):
    data, entry = read(browser, BINK_VIDEO)
    header = explorer_preview.bink2_header(data)
    return (header['frames'] == BINK_FRAMES and (header['width'], header['height']) == BINK_SIZE
            and header['fps numerator'] / header['fps denominator'] == BINK_FPS
            and header['audio tracks'] == BINK_AUDIO_TRACKS and header['file size - 8'] == len(data) - 8)


def check_scaleform_movie_decodes_as_json_with_its_tags(browser):
    data, entry = read(browser, SCALEFORM_MOVIE)
    tree = explorer_preview.decoded_object(data, entry, {})
    json.dumps(tree)
    return (tree['version'] == SCALEFORM_VERSION and tree['bytes'] == len(data) and tree['tags']
            and tree['tags'][-1]['tag'] == 'End')


def check_bvh_preview_pairs_with_its_drawable_and_draws_leaves(browser):
    index = SearchIndex(browser)

    def find(name_hash, version):
        return [(browser.archive(a).read(e), e) for a, e in index.by_name(name_hash, version)]

    data, entry = read(browser, BVH_QUAD)
    out = explorer_preview.build_preview(data, entry, 'quad', BVH_QUAD, 'bvh', {}, find)
    notes = out.decoded['rehydration']
    leaves = next(m for m in out.meshes if m[0].endswith('leaves'))
    return (not out.errors and notes[0]['title takes it (traced geometry hash matches)']
            and notes[0]['geometry order (crc32c, stored planes)'] == [0] and len(leaves[2]) == BVH_QUAD_TRIANGLES)


CHECKS = [check_hex_dump_shows_offset_hex_and_text, check_plain_makes_reader_values_json_safe,
          check_every_graphics_texture_gets_an_image,
          check_fragment_meshes_index_their_vertices_and_include_collision,
          check_script_tools_disassemble_and_decompile, check_bink2_header_reads_frames_size_and_rate,
          check_scaleform_movie_decodes_as_json_with_its_tags, check_bvh_preview_pairs_with_its_drawable_and_draws_leaves]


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
