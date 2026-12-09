"""Previews for the RPF9 explorer, free of Qt so they can be tested on their own.

Each function takes decoded member bytes (Archive.read) plus the table entry and returns plain data:
text for the info, hex and decoded panes, PIL images for texture dictionaries.
"""
import dataclasses
import io
import json
import os
import struct

import numpy as np
from PIL import Image

import rpf9_anim
import rpf9_animdata
import rpf9_bounds
import rpf9_bvh
import rpf9_computegraph
import rpf9_computescheme
import rpf9_fragment
import rpf9_gfx
import rpf9_model
import rpf9_motion
import rpf9_navmesh
import rpf9_ptfx
import rpf9_secmotion
import rpf9_spatialnav
import rpf9_stns
import rpf9_texture
from rpf9_fs import (ANIMATION_VERSIONS, BOUNDS_VERSION, MODEL_VERSIONS, NAVMESH_VERSION, PSO_NAMES,
                     TEXTURE_DICTIONARY_VERSION, decode_json)

HEX_PREVIEW_BYTES = 64 * 1024
HEX_ROW_BYTES = 16
DECODED_TEXT_LIMIT = 400_000      # characters shown in the decoded pane
MAX_LIST_ITEMS = 2_000            # longer lists are cut in the decoded view

# sRGB block formats share their linear twin's block layout; Pillow only reads the linear codes.
SRGB_TO_LINEAR = {72: 71, 75: 74, 78: 77, 99: 98}
# Uncompressed DXGI formats decoded here: code -> (numpy dtype, channels, channel order)
UNCOMPRESSED = {
    10: ('<f2', 4, 'RGBA'), 28: ('u1', 4, 'RGBA'), 29: ('u1', 4, 'RGBA'), 87: ('u1', 4, 'BGRA'),
    34: ('<u2', 2, 'RG'), 49: ('u1', 2, 'RG'), 41: ('<f4', 1, 'L'), 54: ('<f2', 1, 'L'),
    56: ('<u2', 1, 'L'), 61: ('u1', 1, 'L'), 65: ('u1', 1, 'L'),
}
PACKED_R10G10B10A2 = 24


def info_text(label, path, entry, content_type):
    """Plain facts about one table entry."""
    if entry is None:
        return f'{path}\nfolder'
    lines = [path, f'name: {label}', f'type: {content_type}',
             f'offset: {entry.offset:#x}', f'stored: {entry.stored:,} bytes',
             f'decoded: {entry.decoded:,} bytes', f'encrypted: {entry.record is not None}']
    if entry.resource_version is not None:
        lines += [f'resource version: {entry.resource_version}', f'system part: {entry.system_size:,} bytes',
                  f'graphics part: {entry.decoded - entry.system_size:,} bytes']
    if entry.name_hash:
        lines.append(f'name hash: {entry.name_hash.hex()}')
    return '\n'.join(lines)


def hex_dump(data, limit=HEX_PREVIEW_BYTES):
    """Offset, hex and ASCII columns for the first `limit` bytes."""
    rows = []
    for at in range(0, min(len(data), limit), HEX_ROW_BYTES):
        chunk = data[at:at + HEX_ROW_BYTES]
        hexes = ' '.join(f'{b:02x}' for b in chunk)
        text = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        rows.append(f'{at:08x}  {hexes:<{HEX_ROW_BYTES * 3 - 1}}  {text}')
    if len(data) > limit:
        rows.append(f'... {len(data) - limit:,} more bytes')
    return '\n'.join(rows)


# --- textures ---------------------------------------------------------------------------------------
def first_image_bytes(texture, subresources):
    """Top mip of the first slice (first depth slice for volumes)."""
    level = subresources[0][0]
    if texture.kind != '3d':
        return level
    return level[:len(level) // max(texture.depth, 1)]


def to_display_range(values):
    """Float channels scaled to 0..255 by their finite maximum, for viewing only."""
    values = np.nan_to_num(values.astype(np.float32), nan=0.0, posinf=0.0, neginf=0.0)
    top = values.max() if values.size else 0.0
    return np.clip(values / top * 255 if top > 0 else values, 0, 255).astype(np.uint8)


def uncompressed_image(texture, raw):
    dtype, channels, order = UNCOMPRESSED[texture.dxgi]
    values = np.frombuffer(raw, dtype=dtype)[:texture.width * texture.height * channels]
    values = values.reshape(texture.height, texture.width, channels)
    if values.dtype.kind == 'f':
        values = to_display_range(values)
    elif values.dtype.itemsize == 2:
        values = (values >> 8).astype(np.uint8)
    if order == 'BGRA':
        values = values[..., [2, 1, 0, 3]]
    if order == 'RG':
        values = np.dstack([values, np.zeros(values.shape[:2], np.uint8)])
        return Image.fromarray(values, 'RGB')
    return Image.fromarray(values[..., 0] if channels == 1 else values, 'L' if channels == 1 else 'RGBA')


def packed_rgb10a2_image(texture, raw):
    words = np.frombuffer(raw, dtype='<u4')[:texture.width * texture.height].reshape(texture.height, texture.width)
    channels = [((words >> shift) & 0x3FF) >> 2 for shift in (0, 10, 20)] + [((words >> 30) & 3) * 85]
    return Image.fromarray(np.dstack(channels).astype(np.uint8), 'RGBA')


def block_image(texture, raw):
    """BCn top mip through Pillow's DDS reader, as a single 2D level."""
    single = dataclasses.replace(texture, kind='2d', depth=1, levels=1,
                                 dxgi=SRGB_TO_LINEAR.get(texture.dxgi, texture.dxgi))
    image = Image.open(io.BytesIO(rpf9_texture.dds_bytes(single, [[raw]])))
    image.load()
    return image


def texture_image(data, texture):
    """PIL image of a texture's top mip; raises ValueError when it cannot be shown."""
    raw = first_image_bytes(texture, rpf9_texture.read_texture(data, texture))
    if texture.dxgi in UNCOMPRESSED:
        return uncompressed_image(texture, raw)
    if texture.dxgi == PACKED_R10G10B10A2:
        return packed_rgb10a2_image(texture, raw)
    try:
        return block_image(texture, raw)
    except (OSError, NotImplementedError) as error:
        raise ValueError(f'DXGI {texture.dxgi}: {error}') from error


def image_file(data):
    """PIL image of a loose DDS or PNG member, or None."""
    if data[:4] not in (b'DDS ', b'\x89PNG'):
        return None
    image = Image.open(io.BytesIO(data))
    image.load()
    return image


def textures(data, system_size):
    """[(name, texture, PIL image or error text)] of a texture dictionary."""
    out = []
    for name_hash, texture in rpf9_texture.parse_dictionary(data, system_size):
        name = texture.name or f'{name_hash:08x}'
        try:
            out.append((name, texture, texture_image(data, texture)))
        except ValueError as error:
            out.append((name, texture, str(error)))
    return out


# --- decoded structure ------------------------------------------------------------------------------
def plain(value, depth=0):
    """JSON-safe copy of reader output: dataclasses, numpy arrays, bytes and ranges included."""
    if depth > 40:
        return '...'
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, bytes):
        return value[:64].hex() + ('...' if len(value) > 64 else '')
    if isinstance(value, np.ndarray):
        return {'array': list(value.shape), 'dtype': str(value.dtype)}
    if isinstance(value, np.generic):
        return value.item()
    if isinstance(value, range):
        return [value.start, value.stop]
    if dataclasses.is_dataclass(value):
        return plain({f.name: getattr(value, f.name) for f in dataclasses.fields(value)}, depth + 1)
    if isinstance(value, dict):
        return {str(k): plain(v, depth + 1) for k, v in list(value.items())[:MAX_LIST_ITEMS]}
    if isinstance(value, (list, tuple, set)):
        items = [plain(v, depth + 1) for v in list(value)[:MAX_LIST_ITEMS]]
        if len(value) > MAX_LIST_ITEMS:
            items.append(f'... {len(value) - MAX_LIST_ITEMS:,} more')
        return items
    return repr(value)


def model_summary(data, system_size, version):
    res = rpf9_model.Resource(data, system_size)
    out = []
    for name, drawable in rpf9_model.resource_drawables(res, version):
        meshes = rpf9_model.drawable_meshes(res, drawable)
        out.append({'drawable': plain(name), 'meshes': [
            {'lod': lod, 'geometry': g, 'vertices': len(mesh.positions), 'triangles': len(mesh.triangles)}
            for lod, _, g, mesh in meshes]})
    return out


def texture_summary(data, system_size):
    return [{'name': t.name, 'size': [t.width, t.height, t.depth], 'levels': t.levels, 'dxgi': t.dxgi,
             'kind': t.kind} for _, t in rpf9_texture.parse_dictionary(data, system_size)]


def animation_summary(data, system_size, version):
    """Every animation of a clip (v67) or cutscene (v78) dictionary with its tracks."""
    res = rpf9_model.Resource(data, system_size)
    bone_names = rpf9_anim.load_bone_names()
    return [{'name': a.name, 'frames': a.frames, 'duration': a.duration, 'blocks': len(a.blocks),
             'tracks': [{'bone': '%08x' % t.bone, 'bone_name': bone_names.get(t.bone), 'kind': '%08x' % t.kind,
                         'format': t.value_format} for t in a.tracks]}
            for a in rpf9_anim.animations(res, version)]


def vertex_set_summary(data, system_size):
    res = rpf9_model.Resource(data, system_size)
    return [{'vertices': len(positions), 'streams': sorted(streams)}
            for positions, streams in rpf9_model.vertex_buffer_set(res)]


GPU_BUFFER_HEADERS = {101: {'buffer object': 0x10}, 103: {'buffer object': 0x10, 'category hash': 0x58}}


def gpu_buffer_summary(data, version):
    """v101 / v103 head data: GPU buffers whose element layout is defined by shader code only."""
    out = {'note': 'GPU buffer of 4-byte elements; layout defined by shaders (not decoded)'}
    for name, at in GPU_BUFFER_HEADERS[version].items():
        out[name] = '%#x' % struct.unpack_from('<Q' if 'object' in name else '<I', data, at)[0]
    return out


READERS = {
    2: lambda d, s: model_summary(d, s, 2), 4: lambda d, s: model_summary(d, s, 4),
    3: rpf9_fragment.read_fragment, 5: texture_summary, 6: rpf9_bounds.read_resource,
    70: lambda d, s: rpf9_motion.read_motions(d, s)[0], 72: lambda d, s: rpf9_ptfx.read_ptfx(d, s)[0],
    79: rpf9_navmesh.read_navmesh, 88: rpf9_secmotion.read_asset, 95: rpf9_computegraph.read_graph,
    99: rpf9_computescheme.read_scheme, 100: rpf9_spatialnav.read_tile,
    102: lambda d, s: rpf9_motion.read_motion_matchers(d, s)[0], 110: rpf9_secmotion.read_asset_map,
    114: rpf9_computegraph.read_constants, 18: vertex_set_summary,
    67: lambda d, s: animation_summary(d, s, 67), 78: lambda d, s: animation_summary(d, s, 78),
    69: lambda d, s: rpf9_animdata.read(d, s, 69), 77: lambda d, s: rpf9_animdata.read(d, s, 77),
    86: lambda d, s: rpf9_animdata.read(d, s, 86), 109: lambda d, s: rpf9_animdata.read(d, s, 109),
    101: lambda d, s: gpu_buffer_summary(d, 101), 103: lambda d, s: gpu_buffer_summary(d, 103),
    15: lambda d, s: rpf9_bvh.summary(d, 15, s), 16: lambda d, s: rpf9_bvh.summary(d, 16, s),
    17: lambda d, s: rpf9_bvh.summary(d, 17, s),
}


def load_pso_names():
    return json.load(open(PSO_NAMES)) if os.path.exists(PSO_NAMES) else {}


BINK2_MAGIC = b'KB2'
BINK_HEADER = struct.Struct('<4s11I')
BINK_FIELDS = ('file size - 8', 'frames', 'largest frame bytes', 'frames (repeat)', 'width', 'height',
               'fps numerator', 'fps denominator', 'flags', 'audio tracks')


def bink2_header(data):
    """Header of a Bink 2 video (standard Bink layout), or None for other data."""
    if data[:3] != BINK2_MAGIC or len(data) < BINK_HEADER.size:
        return None
    signature, *values = BINK_HEADER.unpack_from(data)
    out = {'format': 'Bink 2 (%s)' % signature.decode('latin-1')}
    out.update(zip(BINK_FIELDS, values))
    out['flags'] = '%#x' % out['flags']
    out['duration s'] = round(out['frames'] * out['fps denominator'] / out['fps numerator'], 3) \
        if out['fps numerator'] else None
    return out


def decoded_object(data, entry, pso_names):
    """Structured view (JSON-safe), or None when no reader applies."""
    bink = bink2_header(data)
    if bink is not None:
        return bink
    if data[:3] in (rpf9_gfx.MOVIE, rpf9_gfx.COMPRESSED_MOVIE):
        movie = rpf9_gfx.summary(data)
        return None if movie is None else plain(movie)
    tree = decode_json(data, pso_names, entry.system_size)
    if tree is None and entry.resource_version in READERS:
        tree = READERS[entry.resource_version](data, entry.system_size)
    return None if tree is None else plain(tree)


def decoded_text(data, entry, pso_names):
    """decoded_object as indented JSON (cut at DECODED_TEXT_LIMIT), or None."""
    tree = decoded_object(data, entry, pso_names)
    if tree is None:
        return None
    text = json.dumps(tree, indent=1)
    if len(text) > DECODED_TEXT_LIMIT:
        text = text[:DECODED_TEXT_LIMIT] + f'\n... cut, {len(text) - DECODED_TEXT_LIMIT:,} more characters'
    return text


def decode_safely(function, *args):
    """(result, None) or (None, error text): bad or unknown data must never take the explorer down."""
    try:
        return function(*args), None
    except (ValueError, KeyError, IndexError, LookupError, struct.error, OSError, MemoryError,
            OverflowError, TypeError, AttributeError, ZeroDivisionError) as error:
        return None, f'{type(error).__name__}: {error}'


def text_view(data):
    """Text of XML / plain-text members, or None for binary data."""
    head = data[:4096]
    if not head or sum(b in TEXT_BYTES for b in head) < TEXT_SHARE * len(head):
        return None
    return data[:DECODED_TEXT_LIMIT].decode('utf-8', 'replace')


TEXT_BYTES = set(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D} | set(range(0x80, 0x100))
TEXT_SHARE = 0.95
PARSED_RESOURCE_TAG_AT, PARSED_RESOURCE_TAG = 0x10, b'0DRP'


class NameTables:
    """Decrypts the encrypted name tables parsed resources carry at +0x40 (kinds 0x102 and 0x11F only;
    the others need a key this build does not ship). The cipher is built on first use: it is slow."""

    def __init__(self):
        self.cipher = None

    def names(self, data):
        """[(kind, [names] or reason)] or [] when the member has no name table."""
        if data[PARSED_RESOURCE_TAG_AT:PARSED_RESOURCE_TAG_AT + 4] != PARSED_RESOURCE_TAG:
            return []
        out = []
        for kind, ciphertext in rpf9_stns.parsed_resource_table(data):
            if kind not in rpf9_stns.DECRYPTABLE_KINDS:
                out.append((kind, 'key not in this build'))
                continue
            if self.cipher is None:
                self.cipher = rpf9_stns.StnsCipher()
            out.append((kind, rpf9_stns.names(self.cipher.decrypt(ciphertext))))
        return out


# --- meshes for the 3D view -------------------------------------------------------------------------
def meshes(data, entry, lod=0):
    """[(name, positions (n, 3), triangles (t, 3))] of a model at one LOD, its collision, a bounds resource
    or a navmesh; [] for other members. Stream-vertex sets (v18) come with no triangles (points)."""
    version = entry.resource_version
    res = rpf9_model.Resource(data, entry.system_size)
    if version == BOUNDS_VERSION:
        vertices, triangles = rpf9_bounds.collision_mesh(rpf9_bounds.read_bound(res, 0))
        return [('collision', vertices, triangles)]
    if version == NAVMESH_VERSION:
        navmesh = rpf9_navmesh.read_navmesh(data, entry.system_size)
        return [('navmesh', navmesh.vertices, rpf9_navmesh.triangles(navmesh))]
    if version == 18:
        return [('vertices %d' % i, positions, np.zeros((0, 3), np.int64))
                for i, (positions, _) in enumerate(rpf9_model.vertex_buffer_set(res))]
    if version not in MODEL_VERSIONS:
        return []
    out = []
    for name_hash, drawable in rpf9_model.resource_drawables(res, version):
        label = 'drawable' if name_hash is None else '%08x' % name_hash
        for level, _, geometry, mesh in rpf9_model.drawable_meshes(res, drawable):
            if level == lod:
                out.append(('%s geometry %d' % (label, geometry), mesh.positions, mesh.triangles))
    if version == 3:
        collision = rpf9_bounds.holder_bound(res)
        if collision is not None:
            vertices, triangles = rpf9_bounds.collision_mesh(collision)
            out.append(('collision', vertices, triangles))
    return out


def lod_count(data, entry):
    """Number of LOD levels any drawable of a model resource has (1 for other meshes)."""
    if entry.resource_version not in MODEL_VERSIONS:
        return 1
    res = rpf9_model.Resource(data, entry.system_size)
    levels = {level for _, d in rpf9_model.resource_drawables(res, entry.resource_version)
              for level, _ in rpf9_model.lod_models(res, d)}
    return max(levels) + 1 if levels else 1


SCRIPT_VERSION = 89
BVH_VERSIONS = (15, 16, 17)
BVH_MODEL_VERSION = {15: rpf9_model.DRAWABLE, 17: rpf9_model.DRAWABLE_HOLDER}
BVH_BOX_DEPTH = 2                       # box levels below the root drawn in the 3D view


def bvh_pairs(data, entry, find):
    """[(label, bvh bytes, bvh entry, [(model bytes, model entry)], drawable index)] of a BVH resource, through
    find(entry name hash, version) -> [(bytes, entry)] (names repeat: the traced hash picks the model). v16
    items name v15 members and pair with drawable i of the dictionaries named as the v16 is."""
    version = entry.resource_version
    if version in BVH_MODEL_VERSION:
        return [('structure', data, entry, find(entry.name_hash, BVH_MODEL_VERSION[version]), 0)]
    dictionaries = find(entry.name_hash, rpf9_model.DRAWABLE_DICTIONARY)
    out = []
    for i, (_, name) in enumerate(rpf9_bvh.read_dictionary(data, entry.system_size)):
        members = find(struct.pack('<Q', name), 15) if name is not None else []
        if members:
            out.append(('item %d' % i,) + members[0] + (dictionaries, i))
    return out


def pair_with_any(bvh_data, bvh_entry, models, drawable):
    """(Paired, model entry): the first model whose traced hash matches, else the first whose geometry the
    header CRC proves; (None, None) when neither."""
    fallback = (None, None)
    for model_data, model_entry in models:
        paired = rpf9_bvh.pair(bvh_data, bvh_entry.system_size, model_data, model_entry.system_size,
                               model_entry.resource_version, drawable)
        if paired.hash_matches and paired.order is not None:
            return paired, model_entry
        if paired.order is not None and fallback[0] is None:
            fallback = (paired, model_entry)
    return fallback


def bvh_view(data, entry, find):
    """(decoded additions, meshes) of a BVH rehydrated against its drawables."""
    notes, meshes = [], []
    for label, bvh_data, bvh_entry, models, drawable in bvh_pairs(data, entry, find):
        paired, model_entry = pair_with_any(bvh_data, bvh_entry, models, drawable)
        notes.append({'pair': label, 'same-name models': len(models), 'drawable': drawable,
                      'model': None if model_entry is None else
                      'version %d at %#x' % (model_entry.resource_version, model_entry.offset),
                      'title takes it (traced geometry hash matches)': None if paired is None else paired.hash_matches,
                      'geometry order (crc32c, stored planes)': None if paired is None else paired.order,
                      'chosen by tree tightness, not proven [(bvh geometry, candidates)]':
                          None if paired is None else paired.ambiguous})
        if paired is None or paired.order is None:
            continue
        structure = paired.root.structure
        positions, triangles = rpf9_bvh.leaf_triangles(structure, paired.meshes, paired.root.transform)
        meshes.append(('%s leaves' % label, positions, triangles))
        boxes = rpf9_bvh.top_boxes(structure, paired.boxes, BVH_BOX_DEPTH, paired.frame)
        meshes.append(('%s boxes (top %d levels)' % (label, BVH_BOX_DEPTH),) + rpf9_bvh.box_mesh(boxes))
    return notes, meshes


@dataclasses.dataclass
class Preview:
    """Everything the explorer shows for one member; each part is None when it does not apply and its
    error text (in errors) when its decoder failed."""
    data: bytes
    info: str
    hex: str
    decoded: object = None
    textures: list = None
    image: object = None
    meshes: list = None
    lods: int = 1
    text: str = None
    is_script: bool = False
    has_name_table: bool = False
    errors: dict = dataclasses.field(default_factory=dict)


def add_bvh_view(out, data, entry, find):
    """Pairs a BVH with its drawables for the Decoded and 3D views (find: see bvh_pairs)."""
    view, error = decode_safely(bvh_view, data, entry, find)
    if error:
        out.errors['bvh rehydration'] = error
        return
    notes, meshes = view
    if isinstance(out.decoded, dict):
        out.decoded['rehydration'] = notes or 'no paired drawable found (the name index may still be building)'
    if meshes:
        out.meshes = meshes


def build_preview(data, entry, label, path, content_type, pso_names, find=None):
    """find(entry name hash, version) -> [(bytes, entry)] lets BVHs reach their drawables."""
    out = Preview(data, info_text(label, path, entry, content_type), hex_dump(data))
    out.is_script = entry.resource_version == SCRIPT_VERSION
    parts = {
        'decoded': (decoded_object, data, entry, pso_names),
        'image': (image_file, data),
        'text': (text_view, data),
        'meshes': (meshes, data, entry),
        'lods': (lod_count, data, entry),
    }
    if entry.resource_version == TEXTURE_DICTIONARY_VERSION:
        parts['textures'] = (textures, data, entry.system_size)
    for name, (function, *args) in parts.items():
        value, error = decode_safely(function, *args)
        if error:
            out.errors[name] = error
        elif value is not None:
            setattr(out, name, value)
    if entry.resource_version in BVH_VERSIONS and find is not None:
        add_bvh_view(out, data, entry, find)
    table, _ = decode_safely(rpf9_stns.parsed_resource_table, data) if data[0x10:0x14] == b'0DRP' else ([], None)
    out.has_name_table = bool(table)
    return out
