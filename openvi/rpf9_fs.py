"""Browse RPF9 archives at any depth: ls, tree, cat, extract, learn.

A path is <archive>/<entry>/<entry>..., where <archive> is a .rpf file name without extension
anywhere under RPF9_GAME. An entry is its name, or '#<name hash>' when the name is unknown.
Names containing '/' (top-level tables store full relative paths) show as folders; nested
archives show as folders too.

Decrypted tables are cached as RPF9_TOC_DIR/<archive>/<base:012x>.toc.bin, the files rpf9_nested
writes. Known names are RPF9_NAMES (tsv: name hash hex, name). `learn` (strings from files) and
`harvest` (strings inside the members under a path) add a name only when its hash matches an entry
of a cached table, so every name in it is proven. Each string is also tried without its device
prefix ($(target)/, common:/), per path suffix, and without its extension.

usage: rpf9_fs.py ls PATH | tree PATH [--depth N] | cat PATH | json PATH | extract PATH OUT_DIR
                  | dds PATH OUT_DIR | obj PATH OUT_DIR [--lod N] | learn FILE... | harvest PATH
`json` decodes a PSO, parsed resource (psolib) or RBF0 with field names from data/pso_names.json.
`dds` writes each texture of a texture dictionary (resource version 5) as a detiled DDS file.
`obj` writes each drawable of a model resource (versions 2, 3, 4) at one LOD as a Wavefront OBJ, and
collision (bounds resource version 6, or a version-3 holder's physics) as <name>_collision.obj, and a
navmesh (version 79) as <name>_navmesh.obj (polygons fan-triangulated).
"""
import argparse
import json
import os
import re
import struct
import sys
import zlib
from dataclasses import dataclass

import rpf9_build
from rpf9_decrypt import Rpf9Cipher, decrypt_toc, read_at
from rpf9_extract import (DEFLATE_WBITS, ENCRYPTION_RECORD, ZLIB_WBITS, MemberReader, decode_payload,
                          is_zlib_header, next_nonzero)
from rpf9_filecrypt import FileRecord
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'psolib'))
from pres_decode import TAG as PARSED_RESOURCE_TAG, TAG_OFFSET as PARSED_RESOURCE_TAG_OFFSET, ParsedResource  # noqa: E402
import pso6  # noqa: E402
from pso_decode import Pso  # noqa: E402
from pso_v import VPso  # noqa: E402
from rbf_decode import MAGIC as RBF_MAGIC, Rbf  # noqa: E402
from rpf9_content import content_type
from rpf9_namehash import fold, name_hash
from rpf9_nested import NAME_COLUMN
from rpf9_toc import Table
import rpf9_anim
import rpf9_bounds
import rpf9_model
import rpf9_navmesh
import rpf9_texture

GAME = os.environ.get('RPF9_GAME', '')          # the game folder holding the .rpf archives
TOC_DIR = os.environ.get('RPF9_TOC_DIR', os.path.join(os.path.expanduser('~'), '.cache', 'openvi', 'toc'))
NAMES = os.environ.get('RPF9_NAMES', os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                  '..', 'data', 'rpf9_names.tsv'))
PSO_NAMES = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'data', 'pso_names.json')
PSO_MAGIC = b'PSIN'
V_SCHEMA_SECTION = 'PSCH'  # GTA V-dialect PSO (pso_v); VI's own dialect has LSCH instead
HASH_PREFIX = '#'
RPF9_MAGIC = b'9FPR'
TYPE_WIDTH = 38  # fits xml:CDataFileMgr__ContentChangeSetDef
MAX_LEARN_NAME = 300
MAX_HARVEST_MEMBER = 8 * 1024 * 1024
TEXTURE_DICTIONARY_VERSION = 5
MODEL_VERSIONS = (2, 3, 4)
BOUNDS_VERSION = 6
NAVMESH_VERSION = 79
ANIMATION_VERSIONS = (rpf9_anim.CLIP_DICTIONARY_VERSION, rpf9_anim.CUTSCENE_VERSION)
SNIFF_STORED = 0x2000   # stored bytes read to type a member (covers a zero-page prefix)
SNIFF_PAYLOAD = 0x200   # payload bytes after that prefix decrypted / inflated for typing
TOKEN = re.compile(rb'[A-Za-z0-9_@./\\:$()-]{3,300}')
DEVICE_PREFIX = re.compile(r'^(\$\([a-z_]+\)|[a-z0-9_]+:)/*')  # $(target)/, common:/, platform:/


@dataclass
class Entry:
    offset: int        # absolute offset in the .rpf file
    stored: int
    decoded: int
    name_hash: bytes   # empty when the table has no name column
    record: object     # FileRecord for encrypted members, else None
    resource_version: int = None  # resource type from the location record; None for plain files
    system_size: int = None       # resources: size of the system part (graphics part follows it)


class Names:
    def __init__(self, path=NAMES):
        self.path, self.by_hash = path, {}
        if os.path.exists(path):
            for line in open(path, encoding='utf-8'):
                digest, _, name = line.rstrip('\n').partition('\t')
                self.by_hash[digest] = name

    def label(self, entry):
        if not entry.name_hash:
            return f'@{entry.offset:x}'
        digest = entry.name_hash.hex()
        return self.by_hash.get(digest, HASH_PREFIX + digest)

    def add(self, found):
        """Append new {hash hex: name} pairs to the names file."""
        new = {d: n for d, n in found.items() if d not in self.by_hash}
        with open(self.path, 'a', encoding='utf-8') as out:
            for digest, name in sorted(new.items(), key=lambda item: item[1]):
                out.write(f'{digest}\t{name}\n')
        self.by_hash.update(new)
        return len(new)


def inflate_head(data, start, stored_raw):
    """Decoded prefix, choosing zlib / raw / raw deflate in decode_payload's order."""
    if is_zlib_header(data, start):
        wbits = ZLIB_WBITS
    elif stored_raw:
        return data
    else:
        wbits = DEFLATE_WBITS
    try:
        return zlib.decompressobj(wbits).decompress(data[start:], SNIFF_PAYLOAD)
    except zlib.error:
        return data


def entries_of(table, base):
    names = table.column_index(NAME_COLUMN)
    records = table.column_index(ENCRYPTION_RECORD)
    entries = []
    for row in range(table.header.rows):
        location = table.location(row)
        if location is None:
            continue
        name = table.value(row, names) if names is not None else None
        record = table.value(row, records) if records is not None else None
        entries.append(Entry(base + location.offset, location.stored_size, location.decoded_size,
                             bytes(name) if name else b'', FileRecord(record) if record else None,
                             location.resource_version, location.system_size))
    return entries


class Archive:
    def __init__(self, name, path):
        self.name, self.stream = name, open(path, 'rb')
        self.cache_dir = os.path.join(TOC_DIR, name)
        self.cipher = None
        self.reader = MemberReader(self.stream, {})
        self.tables = {}

    def table(self, base=0):
        """Entries of the table at base (0 = the archive itself; else a nested archive's offset)."""
        if base not in self.tables:
            self.tables[base] = entries_of(Table(self._table_bytes(base)), base)
        return self.tables[base]

    def _table_bytes(self, base):
        cached = os.path.join(self.cache_dir, f'{base:012x}.toc.bin')
        if os.path.exists(cached):
            return open(cached, 'rb').read()
        if self.cipher is None:
            self.cipher = Rpf9Cipher()
        _, buf = decrypt_toc(self.cipher, self.stream, base)
        os.makedirs(self.cache_dir, exist_ok=True)
        with open(cached, 'wb') as out:
            out.write(buf)
        return buf

    def is_archive(self, entry):
        """Nested archives are stored plain, so the stored prefix shows them."""
        return entry.offset != 0 and entry.stored > 0 and read_at(self.stream, entry.offset, 4) == RPF9_MAGIC

    def content_type(self, entry):
        if self.is_archive(entry):
            return 'rpf9'
        return content_type(self.head(entry), entry.resource_version)

    def head(self, entry):
        """The first decoded bytes of a member, from a short stored prefix (cheap enough for listings)."""
        if not entry.stored:
            return b''
        data = bytearray(read_at(self.stream, entry.offset, min(entry.stored, SNIFF_STORED)))
        payload = next_nonzero(data, 0)
        del data[payload + SNIFF_PAYLOAD:]
        if entry.record is not None:
            self.reader.decrypt(data, entry.record, entry.stored)
        return inflate_head(bytes(data), payload, entry.stored >= entry.decoded)

    def read(self, entry):
        data = bytearray(read_at(self.stream, entry.offset, entry.stored))
        if entry.record is not None:
            self.reader.decrypt(data, entry.record)
        parts = None
        if entry.system_size is not None:
            parts = [entry.system_size, entry.decoded - entry.system_size]
        return decode_payload(bytes(data), entry.decoded, parts)


def archive_paths():
    if not GAME:
        raise rpf9_build.MissingSetting('set RPF9_GAME to the game folder holding the .rpf archives (see README)')
    out = {}
    for root, _, files in os.walk(GAME):
        for name in files:
            if name.endswith('.rpf'):
                out.setdefault(name[:-4], os.path.join(root, name))
    return out


@dataclass
class Node:
    """What a path points at: a table (base) seen under a folder prefix, or one entry in it."""
    archive: Archive
    base: int
    prefix: str = ''
    entry: Entry = None


class Browser:
    def __init__(self, names=None):
        self.names = names or Names()
        self.paths = archive_paths()
        self.archives = {}

    def archive(self, name):
        if name not in self.paths:
            raise LookupError(f'no archive {name!r} under {GAME}')
        if name not in self.archives:
            self.archives[name] = Archive(name, self.paths[name])
        return self.archives[name]

    def resolve(self, path):
        archive_name, _, rest = path.strip('/').partition('/')
        node = Node(self.archive(archive_name), 0)
        while rest:
            node, rest = self._step(node, rest)
        return node

    def _step(self, node, rest):
        """Consume the longest entry name at the start of rest; returns (node, remaining path)."""
        labelled = [(self.names.label(e), e) for e in node.archive.table(node.base)]
        for label, entry in sorted(labelled, key=lambda item: -len(item[0])):
            if rest == label:
                return Node(node.archive, node.base, entry=entry), ''
            if rest.startswith(label + '/') and node.archive.is_archive(entry):
                return Node(node.archive, entry.offset), rest[len(label) + 1:]
        folder = rest.rstrip('/') + '/'
        if any(label.startswith(folder) for label, _ in labelled):
            return Node(node.archive, node.base, prefix=folder), ''
        raise LookupError(f'{rest!r} not found in {node.archive.name} table @{node.base:#x}')

    def children(self, node):
        """[(label, entry or None)] directly under a table/folder node; None marks a subfolder."""
        if node.entry is not None:
            if not node.archive.is_archive(node.entry):
                return []
            node = Node(node.archive, node.entry.offset)
        out, folders = [], set()
        for entry in node.archive.table(node.base):
            label = self.names.label(entry)
            if not label.startswith(node.prefix):
                continue
            head, slash, _ = label[len(node.prefix):].partition('/')
            if slash:
                folders.add(head)
                continue
            out.append((head, entry))
        return sorted([(f, None) for f in folders]) + sorted(out, key=lambda item: item[0])

    def child_node(self, node, label, entry):
        base = node.entry.offset if node.entry is not None else node.base
        if entry is None:
            prefix = '' if node.entry is not None else node.prefix
            return Node(node.archive, base, prefix=prefix + label + '/')
        return Node(node.archive, base, entry=entry)


def describe(archive, label, entry):
    if entry is None:
        return f'{"dir":<{TYPE_WIDTH}} {"":>12}  {label}/'
    try:
        ctype = archive.content_type(entry)
    except (ValueError, zlib.error):
        ctype = 'unreadable'
    suffix = '/' if ctype == 'rpf9' else ''
    return f'{ctype:<{TYPE_WIDTH}} {entry.decoded:>12}  {label}{suffix}'


def cmd_ls(browser, path):
    node = browser.resolve(path)
    if node.entry is not None and not node.archive.is_archive(node.entry):
        print(describe(node.archive, path, node.entry))
        return
    for label, entry in browser.children(node):
        print(describe(node.archive, label, entry))


def cmd_tree(browser, path, depth):
    def walk(node, level):
        for label, entry in browser.children(node):
            print('  ' * level + describe(node.archive, label, entry).lstrip())
            child = browser.child_node(node, label, entry)
            if level + 1 < depth and (entry is None or node.archive.is_archive(entry)):
                walk(child, level + 1)
    walk(browser.resolve(path), 0)


def cmd_cat(browser, path):
    node = browser.resolve(path)
    if node.entry is None or node.archive.is_archive(node.entry):
        raise LookupError(f'{path!r} is a folder or archive; use ls or extract')
    sys.stdout.buffer.write(node.archive.read(node.entry))


def decode_json(data, names, system_size=None):
    """JSON tree of a PSO or parsed resource, or None for other content."""
    if data[:4] == PSO_MAGIC:
        if V_SCHEMA_SECTION in pso6.sections(data):
            return VPso(data, names).root()
        return Pso(data, names).root()
    if data[PARSED_RESOURCE_TAG_OFFSET:PARSED_RESOURCE_TAG_OFFSET + 4] == PARSED_RESOURCE_TAG:
        return ParsedResource(data, names, system_size).root()
    if data[:4] == RBF_MAGIC:
        return Rbf(data).root()
    return None


def cmd_json(browser, path):
    node = browser.resolve(path)
    if node.entry is None or node.archive.is_archive(node.entry):
        raise LookupError(f'{path!r} is a folder or archive')
    names = json.load(open(PSO_NAMES)) if os.path.exists(PSO_NAMES) else {}
    try:
        tree = decode_json(node.archive.read(node.entry), names, node.entry.system_size)
    except (KeyError, IndexError, struct.error) as error:
        raise ValueError(f'{path!r}: undecodable ({type(error).__name__}: {error})') from error
    if tree is None:
        raise ValueError(f'{path!r} is not a PSO or parsed resource')
    print(json.dumps(tree, indent=1))


def cmd_extract(browser, path, out_dir):
    """Write every member under path to out_dir, nested archives and folders as directories."""
    counts = {'written': 0, 'failed': 0}

    def write(node, label, target):
        try:
            data = node.archive.read(node.entry)
        except (ValueError, zlib.error) as error:
            print(f'skip {label}: {error}', file=sys.stderr)
            counts['failed'] += 1
            return
        os.makedirs(os.path.dirname(target) or '.', exist_ok=True)
        with open(target, 'wb') as out:
            out.write(data)
        counts['written'] += 1

    def walk(node, target):
        for label, entry in browser.children(node):
            child = browser.child_node(node, label, entry)
            if entry is None or node.archive.is_archive(entry):
                walk(child, os.path.join(target, label))
                continue
            write(child, label, os.path.join(target, label))

    node = browser.resolve(path)
    if node.entry is not None and not node.archive.is_archive(node.entry):
        write(node, path, os.path.join(out_dir, os.path.basename(path)))
    else:
        walk(node, out_dir)
    print(f"{counts['written']} written, {counts['failed']} failed", file=sys.stderr)


def dds_file_name(texture, name_hash, used):
    """A safe, unique file name for one texture of a dictionary."""
    stem = re.sub(r'[^A-Za-z0-9_.-]', '_', texture.name) or '%08x' % name_hash
    name, n = stem + '.dds', 1
    while name in used:
        n += 1
        name = f'{stem}_{n}.dds'
    used.add(name)
    return name


def cmd_dds(browser, path, out_dir):
    """Write every texture of a texture dictionary (resource version 5) as a DDS file."""
    node = browser.resolve(path)
    if node.entry is None or node.entry.resource_version != TEXTURE_DICTIONARY_VERSION:
        raise LookupError(f'{path!r} is not a texture dictionary')
    data = node.archive.read(node.entry)
    os.makedirs(out_dir, exist_ok=True)
    used, written, failed = set(), 0, 0
    for name_hash, texture in rpf9_texture.parse_dictionary(data, node.entry.system_size):
        name = dds_file_name(texture, name_hash, used)
        try:
            dds = rpf9_texture.dds_bytes(texture, rpf9_texture.read_texture(data, texture))
        except ValueError as error:
            print(f'skip {name}: {error}', file=sys.stderr)
            failed += 1
            continue
        with open(os.path.join(out_dir, name), 'wb') as out:
            out.write(dds)
        written += 1
    print(f'{written} written, {failed} failed', file=sys.stderr)


def write_collision(out_dir, name, root):
    vertices, triangles = rpf9_bounds.collision_mesh(root)
    mesh = rpf9_model.Mesh(vertices, triangles)
    with open(os.path.join(out_dir, name + '.obj'), 'w') as out:
        out.write(rpf9_model.obj_text([('collision', mesh)]))


def cmd_obj(browser, path, out_dir, lod):
    """Write each drawable of a model resource (versions 2, 3, 4) at one LOD as a Wavefront OBJ, and the
    collision of a bounds resource (version 6) or drawable holder (version 3) as <name>_collision.obj."""
    node = browser.resolve(path)
    version = node.entry.resource_version if node.entry is not None else None
    if version not in MODEL_VERSIONS + (BOUNDS_VERSION, NAVMESH_VERSION):
        raise LookupError(f'{path!r} is not a model, bounds or navmesh resource (version 2, 3, 4, 6 or 79)')
    res = rpf9_model.Resource(node.archive.read(node.entry), node.entry.system_size)
    stem = re.sub(r'[^A-Za-z0-9_.-]', '_', os.path.basename(path.rstrip('/')))
    os.makedirs(out_dir, exist_ok=True)
    if version == BOUNDS_VERSION:
        write_collision(out_dir, stem + '_collision', rpf9_bounds.read_bound(res, 0))
        print('1 written', file=sys.stderr)
        return
    if version == NAVMESH_VERSION:
        navmesh = rpf9_navmesh.read_navmesh(res.data, res.system_size)
        mesh = rpf9_model.Mesh(navmesh.vertices, rpf9_navmesh.triangles(navmesh))
        with open(os.path.join(out_dir, stem + '_navmesh.obj'), 'w') as out:
            out.write(rpf9_model.obj_text([('navmesh', mesh)]))
        print('1 written', file=sys.stderr)
        return
    collision = rpf9_bounds.holder_bound(res) if version == rpf9_model.DRAWABLE_HOLDER else None
    if collision is not None:
        write_collision(out_dir, stem + '_collision', collision)
    written = 0
    for name_hash, drawable in rpf9_model.resource_drawables(res, version):
        meshes = [(f'lod{l}_model{m:x}_geometry{g}', mesh)
                  for l, m, g, mesh in rpf9_model.drawable_meshes(res, drawable) if l == lod]
        if not meshes:
            continue
        name = stem if name_hash is None else f'{stem}_{name_hash:08x}'
        with open(os.path.join(out_dir, name + '.obj'), 'w') as out:
            out.write(rpf9_model.obj_text(meshes))
        written += 1
    print(f'{written} written', file=sys.stderr)


def cached_hashes():
    """Hex name hashes of every entry in every cached table."""
    hashes = set()
    for archive in os.listdir(TOC_DIR):
        folder = os.path.join(TOC_DIR, archive)
        if not os.path.isdir(folder):
            continue
        for name in os.listdir(folder):
            if not name.endswith('.toc.bin'):
                continue
            for entry in entries_of(Table(open(os.path.join(folder, name), 'rb').read()), 0):
                if entry.name_hash:
                    hashes.add(entry.name_hash.hex())
    return hashes


def name_variants(text):
    """Entry names a string may stand for: without device prefix, each path suffix, with/without extension."""
    path = DEVICE_PREFIX.sub('', fold(text.strip()))
    parts = [p for p in path.split('/') if p]
    out = set()
    for i in range(len(parts)):
        tail = '/'.join(parts[i:])
        out.add(tail)
        stem, dot, _ = tail.rpartition('.')
        if dot and '/' not in tail[len(stem):]:
            out.add(stem)
    return {v for v in out if 0 < len(v) <= MAX_LEARN_NAME}


def learn(names, candidates):
    """Add every candidate variant whose hash matches a cached table entry; returns (matched, new)."""
    hashes = cached_hashes()
    found, tried = {}, set()
    for text in candidates:
        for name in name_variants(text):
            if name in tried:
                continue
            tried.add(name)
            digest = name_hash(name).hex()
            if digest in hashes:
                found[digest] = name
    return len(found), names.add(found)


def cmd_learn(names, files):
    candidates = (line for path in files for line in open(path, encoding='utf-8', errors='replace'))
    matched, new = learn(names, candidates)
    print(f'{matched} names match cached tables, {new} new')


def cmd_harvest(browser, path):
    """Learn names from the strings inside every member under path (up to MAX_HARVEST_MEMBER bytes)."""
    strings, members, failed = set(), 0, 0

    def walk(node):
        nonlocal members, failed
        for label, entry in browser.children(node):
            child = browser.child_node(node, label, entry)
            if entry is None or node.archive.is_archive(entry):
                walk(child)
                continue
            if entry.decoded > MAX_HARVEST_MEMBER:
                continue
            try:
                data = node.archive.read(entry)
            except (ValueError, zlib.error):
                failed += 1
                continue
            members += 1
            strings.update(t.decode('latin-1') for t in TOKEN.findall(data))

    walk(browser.resolve(path))
    matched, new = learn(browser.names, strings)
    print(f'{members} members read, {failed} unreadable, {len(strings)} strings; {matched} names match, {new} new')


def cmd_anim(browser, path, out_dir):
    """Write each animation of a clip dictionary (resource version 67) or cutscene animation dictionary (78)
    as JSON: its tracks (bone id hash, bone name when data/bone_names.tsv knows it, track kind hash, value
    format) with one value per frame (quaternion x y z w, vector x y z, vector x y, or float)."""
    node = browser.resolve(path)
    version = node.entry.resource_version if node.entry is not None else None
    if version not in ANIMATION_VERSIONS:
        raise LookupError(f'{path!r} is not an animation dictionary (version 67 or 78)')
    res = rpf9_model.Resource(node.archive.read(node.entry), node.entry.system_size)
    os.makedirs(out_dir, exist_ok=True)
    used, bone_names = set(), rpf9_anim.load_bone_names()
    for index, animation in enumerate(rpf9_anim.animations(res, version)):
        values = animation.evaluate()
        tracks = [{'bone': '%08x' % track.bone, 'bone_name': bone_names.get(track.bone),
                   'kind': '%08x' % track.kind, 'format': track.value_format,
                   'values': values[t, :, :rpf9_anim.FORMAT_COMPONENTS[track.value_format]].round(6).tolist()}
                  for t, track in enumerate(animation.tracks)]
        stem = re.sub(r'[^A-Za-z0-9_.@-]', '_', animation.name.split('/')[-1]) or f'animation{index}'
        while stem in used:
            stem += '_'
        used.add(stem)
        with open(os.path.join(out_dir, stem + '.json'), 'w') as out:
            json.dump({'name': animation.name, 'frames': animation.frames, 'duration': animation.duration,
                       'tracks': tracks}, out)
    print(f'{len(used)} written', file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('ls').add_argument('path')
    tree = sub.add_parser('tree')
    tree.add_argument('path')
    tree.add_argument('--depth', type=int, default=2)
    sub.add_parser('cat').add_argument('path')
    sub.add_parser('json').add_argument('path')
    extract = sub.add_parser('extract')
    extract.add_argument('path')
    extract.add_argument('out_dir')
    dds = sub.add_parser('dds')
    dds.add_argument('path')
    dds.add_argument('out_dir')
    obj = sub.add_parser('obj')
    obj.add_argument('path')
    obj.add_argument('out_dir')
    obj.add_argument('--lod', type=int, default=0)
    anim = sub.add_parser('anim')
    anim.add_argument('path')
    anim.add_argument('out_dir')
    sub.add_parser('learn').add_argument('files', nargs='+')
    sub.add_parser('harvest').add_argument('path')
    args = parser.parse_args()
    if args.command == 'learn':
        cmd_learn(Names(), args.files)
        return
    browser = Browser()
    try:
        if args.command == 'ls':
            cmd_ls(browser, args.path)
        elif args.command == 'tree':
            cmd_tree(browser, args.path, args.depth)
        elif args.command == 'cat':
            cmd_cat(browser, args.path)
        elif args.command == 'json':
            cmd_json(browser, args.path)
        elif args.command == 'harvest':
            cmd_harvest(browser, args.path)
        elif args.command == 'dds':
            cmd_dds(browser, args.path, args.out_dir)
        elif args.command == 'anim':
            cmd_anim(browser, args.path, args.out_dir)
        elif args.command == 'obj':
            cmd_obj(browser, args.path, args.out_dir, args.lod)
        else:
            cmd_extract(browser, args.path, args.out_dir)
    except (LookupError, ValueError, zlib.error) as error:
        sys.exit(f'rpf9_fs: {error}')


if __name__ == '__main__':
    main()
