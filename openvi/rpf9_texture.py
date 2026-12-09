"""Texture dictionaries (RPF9 resource version 5): parse, detile (Xbox Series / AMD GFX10) and write DDS.

Texture header (0x70 bytes, from the game data): +0x18 pixel pointer, +0x30 name pointer, +0x38 u16 width,
+0x3a u16 height, +0x3c u16 depth or slice count, +0x3f DXGI format, +0x42 mip count, +0x60 kind.
Dictionary: +0x20 {hash pointer, u16 count}, +0x30 {texture pointer array, u16 count}.

Every texture uses swizzle mode SW_4KB_S, which the console's XG library picks for any texture that is
not a render target. 3D textures are thick (the 4K_S3 pattern), the rest thin. Layout rules are ported
from AMD addrlib (gfx10addrlib.cpp, addrlib2.cpp, gfx10SwizzlePattern.h; MIT licence, Copyright Advanced
Micro Devices): elements (texels, or 4x4 blocks of BC formats) inside a 4 KiB block follow the equation;
blocks are row-major over the padded mip; each slab (one slice, or one block depth of a 3D texture) holds
a whole mip chain, smallest first, after one shared mip-tail block.
"""
import struct
from dataclasses import dataclass

import numpy as np

SYSTEM_BASE, GRAPHICS_BASE = 0x50000000, 0x60000000
KINDS = {0x41: '2d', 0x61: 'array', 0x92: 'cube', 0xA3: '3d'}   # header +0x60
# Element bit orders of SW_4KB_S per element size: thin (GFX10_SW_4K_S) and thick (GFX10_SW_4K_S3)
THIN = {1: 'x0 x1 x2 x3 y0 y1 y2 y3 y4 x4 y5 x5', 2: 'x0 x1 x2 y0 y1 y2 x3 y3 x4 y4 x5',
        4: 'x0 x1 y0 y1 y2 x2 y3 x3 y4 x4', 8: 'x0 y0 y1 x1 x2 y2 x3 y3 x4', 16: 'y0 y1 x0 x1 y2 x2 y3 x3'}
THICK = {1: 'x0 x1 z0 y0 z1 y1 x2 z2 y2 x3 z3 y3', 2: 'x0 z0 y0 z1 y1 x1 z2 y2 x2 z3 y3',
         4: 'x0 y0 z0 y1 x1 z1 y2 x2 z2 y3', 8: 'x0 z0 y0 x1 z1 y1 x2 z2 y2', 16: 'z0 y0 x0 z1 y1 x1 z2 y2'}
# 256-byte micro blocks in elements (Block256_2d, Gfx10Lib::Block256_3d): place mips inside the tail
MICRO_THIN = {1: (16, 16), 2: (16, 8), 4: (8, 8), 8: (8, 4), 16: (4, 4)}
MICRO_THICK = {1: (8, 4), 2: (4, 4), 4: (4, 4), 8: (4, 2), 16: (2, 2)}
# DXGI format -> (bytes per element, block size in pixels)
FORMATS = {
    10: (8, 1), 24: (4, 1), 28: (4, 1), 29: (4, 1), 34: (4, 1), 41: (4, 1), 49: (2, 1), 54: (2, 1),
    56: (2, 1), 61: (1, 1), 65: (1, 1), 87: (4, 1),
    71: (8, 4), 72: (8, 4), 74: (16, 4), 77: (16, 4), 78: (16, 4), 80: (8, 4), 83: (16, 4),
    95: (16, 4), 98: (16, 4), 99: (16, 4),
}


@dataclass
class Texture:
    name: str
    width: int
    height: int
    depth: int       # depth (3d), cube faces x cubes (cube) or slice count (array)
    levels: int
    dxgi: int
    kind: str        # '2d', 'array', 'cube', '3d', or 'unknown 0x..'
    pixels: int      # file position of the pixel data
    header: int      # file position of the texture header


@dataclass
class Level:
    offset: int      # bytes from the start of the slab
    width: int       # in elements
    height: int
    depth: int       # slices of this mip (thick), else 1
    tail_x: int | None = None   # element position inside the mip-tail block, None outside the tail
    tail_y: int | None = None


def parse_dictionary(data, system_size):
    """[(name hash, Texture)] of a texture dictionary resource."""
    def at(address):
        return address - SYSTEM_BASE if address < GRAPHICS_BASE else system_size + address - GRAPHICS_BASE

    hashes_ptr, hash_count = struct.unpack_from('<QH', data, 0x20)
    textures_ptr, count = struct.unpack_from('<QH', data, 0x30)
    out = []
    for i in range(count):
        t = at(struct.unpack_from('<Q', data, at(textures_ptr) + 8 * i)[0])
        width, height, depth, _, dxgi = struct.unpack_from('<HHHBB', data, t + 0x38)
        name_ptr = struct.unpack_from('<Q', data, t + 0x30)[0]
        name = data[at(name_ptr):at(name_ptr) + 256].split(b'\0')[0].decode('latin-1') if name_ptr else ''
        name_hash = struct.unpack_from('<I', data, at(hashes_ptr) + 4 * i)[0] if i < hash_count else 0
        kind = KINDS.get(data[t + 0x60], 'unknown %#x' % data[t + 0x60])
        out.append((name_hash, Texture(name, width, height, depth, max(1, data[t + 0x42]), dxgi, kind,
                                       at(struct.unpack_from('<Q', data, t + 0x18)[0]), t)))
    return out


def shift_ceil(value, shift):
    return -(-value >> shift)


class Swizzle:
    """SW_4KB_S for one element size, thin or thick."""

    def __init__(self, element_size, thick=False):
        bits = (THICK if thick else THIN)[element_size].split()
        self.element_size, self.thick = element_size, thick
        self.block_log2 = (element_size.bit_length() - 1) + len(bits)
        index = np.arange(1 << len(bits))
        self.coord = {axis: np.zeros_like(index) for axis in 'xyz'}
        for i, name in enumerate(bits):
            self.coord[name[0]] |= ((index >> i) & 1) << int(name[1:])
        self.block = tuple(1 << sum(b[0] == axis for b in bits) for axis in 'xyz')

    def tail_dims(self):
        """GetMipTailDim: the largest mip (w, h) that fits in the tail block."""
        bw, bh, _ = self.block
        if not self.thick or self.block_log2 % 3 == 1:
            return bw // 2, bh
        return (bw, bh // 2) if self.block_log2 % 3 == 0 else (bw, bh)

    def max_mips_in_tail(self):
        effective = self.block_log2 - ((self.block_log2 - 8) // 3 if self.thick else 0)
        return 1 + (1 << (effective - 9)) if effective <= 11 else effective - 4

    def layout(self, width, height, depth, levels):
        """([Level], slab bytes) for element dims. Port of Gfx10Lib::ComputeSurfaceInfoMacroTiled."""
        bw, bh, bd = self.block
        dims = [(shift_ceil(width, i), shift_ceil(height, i), shift_ceil(depth, i) if self.thick else 1)
                for i in range(levels)]
        tail_w, tail_h = self.tail_dims()
        max_in_tail = self.max_mips_in_tail()
        first_tail = levels
        for i, (w, h, _) in enumerate(dims):
            if levels > 1 and w <= tail_w and h <= tail_h and levels - i <= max_in_tail:
                first_tail = i
                break
        out = [None] * levels
        offset = (1 << self.block_log2) if first_tail < levels else 0
        for i in range(first_tail - 1, -1, -1):
            out[i] = Level(offset, *dims[i])
            w, h, _ = dims[i]
            offset += -(-w // bw) * bw * -(-h // bh) * bh * self.element_size * bd
        for i in range(first_tail, levels):
            out[i] = Level(0, *dims[i], *self.tail_position(max_in_tail - 1 - (i - first_tail)))
        return out, offset

    def tail_position(self, m):
        """Element (x, y) of the m-th slot of the mip tail."""
        mip_offset = (16 << m) if m > 6 else (m << 8)
        mip_x = sum(((mip_offset >> (9 + 2 * k)) & 1) << k for k in range(6))
        mip_y = sum(((mip_offset >> (8 + 2 * k)) & 1) << k for k in range(6))
        if self.block_log2 & 1:
            mip_x, mip_y = mip_y, mip_x
            if (self.element_size.bit_length() - 1) & 1:
                mip_y, mip_x = (mip_y << 1) | (mip_x & 1), mip_x >> 1
        micro_w, micro_h = (MICRO_THICK if self.thick else MICRO_THIN)[self.element_size]
        return mip_x * micro_w, mip_y * micro_h

    def read_slab(self, raw, level):
        """One slab of a level as an array (block depth, height, width, element size), padding cropped."""
        bw, bh, bd = self.block
        es, n = self.element_size, bw * bh * bd
        in_tail = level.tail_x is not None
        nx, ny = (1, 1) if in_tail else (-(-level.width // bw), -(-level.height // bh))
        need = nx * ny * n * es
        if len(raw) < need:
            raise ValueError('level %dx%d needs %d bytes, only %d left' % (level.width, level.height, need, len(raw)))
        blocks = np.frombuffer(raw[:need], dtype=np.uint8).reshape(ny, nx, n, es)
        grid = np.zeros((bd, ny, bh, nx, bw, es), dtype=np.uint8)
        grid[self.coord['z'], :, self.coord['y'], :, self.coord['x']] = blocks.transpose(2, 0, 1, 3)
        grid = grid.reshape(bd, ny * bh, nx * bw, es)
        x0, y0 = (level.tail_x, level.tail_y) if in_tail else (0, 0)
        return grid[:, y0:y0 + level.height, x0:x0 + level.width]


def element_dims(texture):
    _, block = FORMATS[texture.dxgi]
    return -(-texture.width // block), -(-texture.height // block)


def read_texture(data, texture):
    """Linear subresources in DDS order: [slice][level] bytes. A 3D texture has one slice whose levels
    hold all their depth slices."""
    if texture.dxgi not in FORMATS:
        raise ValueError('unsupported DXGI format %d' % texture.dxgi)
    if texture.kind.startswith('unknown'):
        raise ValueError('texture kind %s' % texture.kind)
    if not (texture.width and texture.height and texture.depth):
        raise ValueError('empty texture %dx%dx%d' % (texture.width, texture.height, texture.depth))
    thick = texture.kind == '3d'
    swizzle = Swizzle(FORMATS[texture.dxgi][0], thick)
    levels, slab_bytes = swizzle.layout(*element_dims(texture), texture.depth if thick else 1, texture.levels)
    block_depth = swizzle.block[2]

    def slab(index, level):
        start = texture.pixels + index * slab_bytes + level.offset
        return swizzle.read_slab(data[start:], level)

    if not thick:
        return [[slab(s, level)[0].tobytes() for level in levels] for s in range(texture.depth)]
    out = []
    for level in levels:
        slabs = [slab(s, level) for s in range(-(-level.depth // block_depth))]
        out.append(np.concatenate(slabs)[:level.depth].tobytes())
    return [out]


DDS_MAGIC = b'DDS '
DDSD_FLAGS = 0x1 | 0x2 | 0x4 | 0x1000 | 0x20000          # caps, height, width, pixelformat, mipmapcount
DDSD_DEPTH = 0x800000
DDSCAPS = 0x1000 | 0x400000 | 0x8                         # texture, mipmap, complex
DDSCAPS2_CUBEMAP_ALL = 0x200 | 0xFC00
DDSCAPS2_VOLUME = 0x200000
DDPF_FOURCC = 0x4
DX10 = b'DX10'
DIMENSION_2D, DIMENSION_3D = 3, 4
MISC_TEXTURECUBE = 0x4
CUBE_FACES = 6


def dds_bytes(texture, subresources):
    """A DDS file (DX10 header) holding read_texture's subresources."""
    thick, cube = texture.kind == '3d', texture.kind == 'cube'
    flags = DDSD_FLAGS | (DDSD_DEPTH if thick else 0)
    caps2 = DDSCAPS2_VOLUME if thick else DDSCAPS2_CUBEMAP_ALL if cube else 0
    header = struct.pack('<7I44x', 124, flags, texture.height, texture.width, 0,
                         texture.depth if thick else 1, texture.levels)
    pixel_format = struct.pack('<2I4s5I', 32, DDPF_FOURCC, DX10, 0, 0, 0, 0, 0)
    caps = struct.pack('<5I', DDSCAPS, caps2, 0, 0, 0)
    array_size = 1 if thick else texture.depth // CUBE_FACES if cube else texture.depth
    dx10 = struct.pack('<5I', texture.dxgi, DIMENSION_3D if thick else DIMENSION_2D,
                       MISC_TEXTURECUBE if cube else 0, array_size, 0)
    body = b''.join(level for levels in subresources for level in levels)
    return DDS_MAGIC + header + pixel_format + caps + dx10 + body
