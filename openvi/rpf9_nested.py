"""Decrypt and index every nested RPF9 archive inside a top-level archive.

usage: rpf9_nested.py ARCHIVE OUT_DIR [--extracted DIR] [--workers N]
Key packages are chosen per table by decrypting a probe (rpf9_decrypt.decrypt_toc).
Writes OUT_DIR/<abs offset>.toc.bin per nested table and OUT_DIR/index.tsv with one row per member.
"""
import argparse
import multiprocessing
import os
from collections import Counter
from pathlib import Path

from rpf9_decrypt import Rpf9Cipher, decrypt_toc, read_at
from rpf9_toc import Table

MAX_DEPTH = 4
NAME_COLUMN = 0x73BCB72DCE74F11F      # u64 read by sub_145520AC0

cipher = None
archive_path = None


def init_worker(path):
    global cipher, archive_path
    cipher = Rpf9Cipher()
    archive_path = path


def payload_kind(prefix):
    if prefix[:4] == b'9FPR':
        return 'rpf9'
    if prefix[:3] == b'KB2':
        return 'bink2'
    if prefix[:1] == b'\x78' and prefix[1:2] in (b'\x01', b'\x5e', b'\x9c', b'\xda'):
        return 'zlib'
    return prefix[:4].hex()


def index_archive(stream, base, parent, depth, preferred, out_dir, rows, failures, packages):
    try:
        package, buf = decrypt_toc(cipher, stream, base, preferred)
    except ValueError as error:
        failures.append((base, parent, str(error)))
        return
    packages[package] += 1
    (out_dir / f'{base:012x}.toc.bin').write_bytes(buf)
    table = Table(buf)
    name_column = table.column_index(NAME_COLUMN)
    trailing_column = table.header.column_count - 1 if table.header.trailing_columns else None
    for row in range(table.header.rows):
        location = table.location(row)
        if location is None:
            continue
        absolute = base + location.offset
        kind = payload_kind(read_at(stream, absolute, 8)) if location.stored_size else 'empty'
        name = table.value(row, name_column) if name_column is not None else None
        trailing = table.value(row, trailing_column) if trailing_column is not None else None
        rows.append((absolute, base, row, location.stored_size, location.decoded_size, location.flags, kind,
                     name.hex() if name else '', trailing.hex() if trailing else '', table.header.column_count))
        if kind == 'rpf9' and depth < MAX_DEPTH and absolute != base:
            index_archive(stream, absolute, base, depth + 1, [package], out_dir, rows, failures, packages)


def index_child(task):
    base, parent, preferred, out_dir = task
    rows, failures, packages = [], [], Counter()
    with open(archive_path, 'rb') as stream:
        index_archive(stream, base, parent, 1, preferred, Path(out_dir), rows, failures, packages)
    return rows, failures, packages


def top_level_children(archive):
    local = Rpf9Cipher()
    global cipher
    cipher = local
    with open(archive, 'rb') as stream:
        package_used, buf = decrypt_toc(cipher, stream, 0)
        table = Table(buf)
        children, rows = [], []
        for row in range(table.header.rows):
            location = table.location(row)
            if location is None:
                continue
            kind = payload_kind(read_at(stream, location.offset, 8))
            rows.append((location.offset, 0, row, location.stored_size, location.decoded_size, location.flags, kind,
                         '', '', table.header.column_count))
            if kind == 'rpf9':
                children.append(location.offset)
    return package_used, children, rows


def extracted_offsets(directory):
    if not directory or not os.path.isdir(directory):
        return {}
    offsets = {}
    for name in os.listdir(directory):
        try:
            offsets[int(name.split('.')[0], 16)] = name
        except ValueError:
            continue
    return offsets


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive')
    parser.add_argument('out_dir')
    parser.add_argument('--extracted', help='directory of blind-extracted streams named by hex offset')
    parser.add_argument('--workers', type=int, default=os.cpu_count())
    args = parser.parse_args()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    package, children, rows = top_level_children(args.archive)
    print(f'top level: package {package}, {len(rows)} members, {len(children)} nested archives')
    failures, packages = [], Counter()
    tasks = [(base, 0, [package], str(out_dir)) for base in children]
    with multiprocessing.Pool(args.workers, init_worker, (args.archive,)) as pool:
        for child_rows, child_failures, child_packages in pool.imap_unordered(index_child, tasks):
            rows += child_rows
            failures += child_failures
            packages += child_packages

    extracted = extracted_offsets(args.extracted)
    with open(out_dir / 'index.tsv', 'w') as tsv:
        tsv.write('abs_offset\tparent\trow\tstored\tdecoded\tflags\tkind\tname_hash\ttrailing_hash\textracted\n')
        for r in sorted(rows):
            tsv.write('%#x\t%#x\t%d\t%#x\t%#x\t%#x\t%s\t%s\t%s\t%s\n' % (*r[:9], extracted.get(r[0], '')))
    print('nested tables decrypted:', sum(packages.values()), 'packages:', dict(packages))
    print('failures:', len(failures))
    for failure in failures[:10]:
        print('   %#x (parent %#x): %s' % failure)
    print('members:', len(rows), 'kinds:', Counter(r[6] for r in rows).most_common(10))
    if extracted:
        hit = sum(1 for r in rows if r[0] in extracted)
        print(f'members starting exactly at an extracted stream: {hit}; extracted streams covered: {hit}/{len(extracted)}')


if __name__ == '__main__':
    main()
