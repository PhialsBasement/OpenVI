"""Build the PSO field / type name dictionary (joaat hash -> name) for pso_decode and pres_decode.

Names come from the game itself: every XML element and attribute name in the XML members under the
given archive paths (the .meta files are written by the same parser, so their tags are the field and
class names PSO hashes), plus data/hashnames_runtime.tsv. A --candidates list (e.g. GTA V field names)
adds only names whose hash occurs in the schemas of --schema-dir files.
Output: data/pso_names.json ({"0x..": name}).

usage: pso_names.py [PATH...] [--candidates FILE --schema-dir DIR]
"""
import argparse
import json
import os
import re
import struct
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from pres_decode import ParsedResource  # noqa: E402
from pso_decode import Pso  # noqa: E402
from rpf9_fs import Browser  # noqa: E402

DATA = os.path.join(HERE, '..', '..', 'data')
OUT = os.path.join(DATA, 'pso_names.json')
RUNTIME_NAMES = os.path.join(DATA, 'hashnames_runtime.tsv')
XML_NAME = re.compile(rb'<([A-Za-z_][\w.:]*)|\s([A-Za-z_][\w]*)="')
MAX_XML_MEMBER = 32 * 1024 * 1024


def joaat(name):
    h = 0
    for c in name.lower().encode():
        h = (h + c) & 0xFFFFFFFF
        h = (h + (h << 10)) & 0xFFFFFFFF
        h ^= h >> 6
    h = (h + (h << 3)) & 0xFFFFFFFF
    h ^= h >> 11
    return (h + (h << 15)) & 0xFFFFFFFF


def xml_names(browser, path):
    """Element and attribute names of every XML member under path."""
    names, members = set(), 0

    def walk(node):
        nonlocal members
        for label, entry in browser.children(node):
            child = browser.child_node(node, label, entry)
            if entry is None or node.archive.is_archive(entry):
                walk(child)
                continue
            if entry.decoded > MAX_XML_MEMBER or not node.archive.content_type(entry).startswith('xml'):
                continue
            try:
                data = node.archive.read(entry)
            except (ValueError, zlib.error):
                continue
            members += 1
            for element, attribute in XML_NAME.findall(data):
                names.add((element or attribute).decode('latin-1'))

    walk(browser.resolve(path))
    print(f'{path}: {members} XML members, {len(names)} names', file=sys.stderr)
    return names


def runtime_names():
    out = set()
    for line in open(RUNTIME_NAMES, encoding='utf-8', errors='replace'):
        parts = line.rstrip('\n').split('\t')
        if len(parts) > 1 and parts[1]:
            out.add(parts[1])
    return out


def schema_hashes(directory):
    """Struct, member and enum hashes in the schemas of the PSO / parsed-resource files in directory."""
    hashes = set()
    for name in os.listdir(directory):
        data = open(os.path.join(directory, name), 'rb').read()
        try:
            schema = ParsedResource(data) if data[:4] != b'PSIN' else Pso(data)
        except (ValueError, KeyError, struct.error):
            continue
        for sdef in schema.structs.values():
            hashes.add(sdef['name'])
            hashes.update(struct.unpack_from('<I', m)[0] for m in sdef['members'])
        hashes.update(schema.enums)
    return hashes


def proven_candidates(path, directory):
    """Names from a candidate list whose hash occurs in the schemas under directory."""
    hashes = schema_hashes(directory)
    names = {line.strip() for line in open(path, encoding='utf-8') if line.strip()}
    kept = {n for n in names if joaat(n) in hashes}
    print(f'{path}: {len(kept)} of {len(names)} candidates occur in {directory} schemas', file=sys.stderr)
    return kept


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('paths', nargs='*', default=['common'], help='archive paths whose XML names to take')
    parser.add_argument('--candidates', help='name list kept only where its hash occurs in --schema-dir')
    parser.add_argument('--schema-dir', help='directory of PSO / parsed-resource files')
    args = parser.parse_args()
    browser = Browser()
    names = runtime_names()
    for path in args.paths:
        names |= xml_names(browser, path)
    if args.candidates and args.schema_dir:
        names |= proven_candidates(args.candidates, args.schema_dir)
    table = {hex(joaat(n)): n for n in sorted(names)}
    with open(OUT, 'w') as out:
        json.dump(table, out, indent=0, sort_keys=True)
    print(f'{len(table)} names -> {OUT}', file=sys.stderr)


if __name__ == '__main__':
    main()
