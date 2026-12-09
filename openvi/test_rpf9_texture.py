"""Checks rpf9_texture against addrlib known answers and allocations measured in Xbox 1.0.2.1.

The layout checks need nothing; the last check needs the game files and keys.
Run: RPF9_CRYPT_CFG=... RPF9_KEYBANK=... python3 test_rpf9_texture.py
"""
import io
import struct
import sys

from PIL import Image

from rpf9_texture import Level, Swizzle, Texture, dds_bytes, read_texture

BYTES_RGBA16F, BYTES_R8, BYTES_BC1, BYTES_BC7 = 8, 1, 8, 16
FULL_LEVELS_32 = 6          # 32 -> 1 texels
FULL_LEVELS_256_BC = 7      # 256 -> 4 px, i.e. 64 -> 1 blocks
# Gaps between consecutive textures in the game's dictionaries (texture start to next texture start):
GAP_17_CUBED_RGBA16F = 110592     # 110 volumes in textures.rpf; thick 8x8x8 blocks pad 17 to 24: 24^3 x 8
GAP_32_CUBED_R8_6_MIPS = 49152    # textures.rpf; 32 slices x (1024 + 256 + 4096 / 16) bytes per slice
GAP_256_BC1_7_MIPS = 45056        # core_restofworld.rpf; tail block + mips 3..0 of 4 KiB blocks
GRAPHICS_DICTIONARY = 'textures/textures/graphics/graphics'
GRAPHICS_TEXTURES = 134


def slab_total(element_size, thick, width, height, depth, levels):
    swizzle = Swizzle(element_size, thick)
    _, slab = swizzle.layout(width, height, depth if thick else 1, levels)
    return slab * (-(-depth // swizzle.block[2]) if thick else depth)


def check_volume_size_matches_game_allocation(_):
    return slab_total(BYTES_RGBA16F, True, 17, 17, 17, 1) == GAP_17_CUBED_RGBA16F


def check_volume_mip_chain_size_matches_game_allocation(_):
    return slab_total(BYTES_R8, True, 32, 32, 32, FULL_LEVELS_32) == GAP_32_CUBED_R8_6_MIPS


def check_2d_mip_chain_size_matches_game_allocation(_):
    return slab_total(BYTES_BC1, False, 64, 64, 1, FULL_LEVELS_256_BC) == GAP_256_BC1_7_MIPS


def check_small_mips_share_one_tail_block(_):
    # 16x16 BC7 (4x4 blocks), 3 levels: all in the tail at addrlib's slots; 110 such textures confirm it.
    levels, slab = Swizzle(BYTES_BC7).layout(4, 4, 1, 3)
    expected = [Level(0, 4, 4, 1, 8, 0), Level(0, 2, 2, 1, 4, 8), Level(0, 1, 1, 1, 0, 12)]
    return levels == expected and slab == 4096


def check_element_order_follows_addrlib_equation(_):
    # SW_4K_S 16-byte equation starts y0 y1 x0 x1: element 1 is (0, 1) and element 4 is (1, 0).
    swizzle = Swizzle(BYTES_BC7)
    raw = bytearray(4096)
    raw[1 * 16] = 0xA1
    raw[4 * 16] = 0xB4
    slab = swizzle.read_slab(bytes(raw), Level(0, 16, 16, 1))
    return slab[0, 1, 0, 0] == 0xA1 and slab[0, 0, 1, 0] == 0xB4


def check_dds_opens_in_pillow(_):
    # 8x8 BC1, 2 levels, every block solid red (color0 = 0xF800, all indices 0).
    red_block = struct.pack('<HHI', 0xF800, 0, 0)
    texture = Texture('red', 8, 8, 1, 2, 71, '2d', 0, 0)
    dds = dds_bytes(texture, [[red_block * 4, red_block]])
    image = Image.open(io.BytesIO(dds))
    return image.size == (8, 8) and image.convert('RGB').getpixel((7, 7)) == (255, 0, 0)


def check_game_dictionary_reads_every_texture(_):
    from rpf9_fs import Browser
    from rpf9_texture import parse_dictionary
    node = Browser().resolve(GRAPHICS_DICTIONARY)
    data = node.archive.read(node.entry)
    textures = parse_dictionary(data, node.entry.system_size)
    return len(textures) == GRAPHICS_TEXTURES and all(read_texture(data, t) for _, t in textures)


CHECKS = [check_volume_size_matches_game_allocation, check_volume_mip_chain_size_matches_game_allocation,
          check_2d_mip_chain_size_matches_game_allocation, check_small_mips_share_one_tail_block,
          check_element_order_follows_addrlib_equation, check_dds_opens_in_pillow,
          check_game_dictionary_reads_every_texture]


def main():
    failed = 0
    for check in CHECKS:
        ok = bool(check(None))
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {check.__name__}")
    print(f'{len(CHECKS) - failed}/{len(CHECKS)} passed')
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
