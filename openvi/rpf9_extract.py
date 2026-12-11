"""Extract RPF9 members using the decrypted index.

Stored bytes are, after optional per-file decryption (rpf9_filecrypt):
- raw (ADAT, Bink): padded to 16 bytes, cut to the decoded size;
- a chain of 64 KiB chunks on 16-byte boundaries, each zlib (or raw deflate when the member has no
  zlib header) or stored uncompressed. A decode is accepted only if it yields exactly the decoded
  size and uses the stored bytes up to zero padding.
usage: rpf9_extract.py ARCHIVE INDEX_TSV OUT_DIR [--match SUBSTRING] [--validate N]
The decrypted tables (*.toc.bin) are read from the index's directory.
"""
import argparse
import os
import random
import zlib
from collections import Counter
from itertools import accumulate

from rpf9_filecrypt import CounterCipher, FileRecord
from rpf9_toc import Table

ALIGN = 16
CHUNK = 0x10000
MAX_MEMBER = 2 * 1024 * 1024 * 1024
ZLIB_SECOND = (0x01, 0x5E, 0x9C, 0xDA)
ENCRYPTION_RECORD = 0x286030A358A789FB
# Per-member compressed-stream description {u32 offset to chunk descriptors, u16 count, u8, u8 mode}; the
# reader takes the chunked path whenever a member has one and no ENCRYPTION_RECORD (sub_14141D8A0).
COMPRESSION_RECORD = 0xE0C12D7A5D4884C5
ZLIB_WBITS, DEFLATE_WBITS = 15, -15


def is_zlib_header(data, position):
    return position + 1 < len(data) and data[position] == 0x78 and data[position + 1] in ZLIB_SECOND


def next_nonzero(data, position):
    while position < len(data) and not any(data[position:position + ALIGN]):
        position += ALIGN
    return position


def inflate_one(data, position, wbits):
    """(bytes, end position) of a complete stream at position, or None."""
    if wbits == ZLIB_WBITS and not is_zlib_header(data, position):
        return None
    engine = zlib.decompressobj(wbits)
    try:
        piece = engine.decompress(data[position:])
    except zlib.error:
        return None
    if not engine.eof:
        return None
    return piece, len(data) - len(engine.unused_data)


def inflate_chain(data, decoded_size, wbits, part_sizes=None):
    """Decode 16-aligned chunks until decoded_size; raises ValueError if the bytes don't add up.
    A resource's system and graphics parts are chunked separately (part_sizes), so a chunk stored raw
    (incompressible) ends at its part's end, not after a full CHUNK."""
    out, total, position = [], 0, next_nonzero(data, 0)
    part_ends = list(accumulate(part_sizes or [decoded_size]))
    while total < decoded_size:
        if position >= len(data):
            raise ValueError(f'stored data ends after {total:#x} of {decoded_size:#x} bytes')
        skipped = next_nonzero(data, position)
        stream = inflate_one(data, skipped, wbits)
        if stream is not None:
            piece, end = stream
        else:
            part_end = next((e for e in part_ends if e > total), decoded_size)
            piece = data[position:position + min(CHUNK, part_end - total)]
            end = position + len(piece)
        out.append(piece)
        total += len(piece)
        position = (end + ALIGN - 1) & -ALIGN
    if total != decoded_size or any(data[position:]):
        raise ValueError(f'decoded {total:#x} of {decoded_size:#x}; {len(data) - position:#x} stored bytes unused')
    return b''.join(out)


def decode_payload(data, decoded_size, part_sizes=None):
    """part_sizes: [system, graphics] for resources (see inflate_chain); None = one part."""
    start = next_nonzero(data, 0)
    if is_zlib_header(data, start):
        return inflate_chain(data, decoded_size, ZLIB_WBITS, part_sizes)
    if len(data) >= decoded_size:
        return data[:decoded_size]
    return inflate_chain(data, decoded_size, DEFLATE_WBITS, part_sizes)


def load_records(table_dir):
    """Absolute member offset -> FileRecord for every encrypted member in the decrypted tables."""
    records = {}
    for name in os.listdir(table_dir):
        if not name.endswith('.toc.bin'):
            continue
        table = Table(open(os.path.join(table_dir, name), 'rb').read())
        column = table.column_index(ENCRYPTION_RECORD)
        if column is None:
            continue
        base = int(name.split('.')[0], 16)
        for row in range(table.header.rows):
            record = table.value(row, column)
            location = table.location(row)
            if record is not None and location is not None:
                records[base + location.offset] = FileRecord(record)
    return records


class MemberReader:
    def __init__(self, archive, records):
        self.archive, self.records = archive, records
        self.cipher, self.package = None, None

    def decrypt(self, data, record, stored_size=None):
        """Decrypt in place. data may be a prefix of the member if stored_size gives the full size."""
        if self.cipher is None:
            self.cipher = CounterCipher()
        if record.package() != self.package:
            self.package = record.package()
            self.cipher.load_package(self.package)
        # RAGE resources have a zero page prefix; counters and ranges are relative to the payload.
        prefix = next_nonzero(data, 0)
        if prefix >= len(data):
            raise ValueError('encrypted member has no payload')
        payload = bytearray(data[prefix:])
        payload_size = (stored_size if stored_size is not None else len(data)) - prefix
        for start, end in record.encrypted_ranges(payload_size):
            self.cipher.xor_range(payload, start, end, record.iv)
        data[prefix:] = payload

    def read(self, row):
        offset, stored, decoded = (int(row[k], 16) for k in ('abs_offset', 'stored', 'decoded'))
        if not 0 < stored <= MAX_MEMBER:
            raise ValueError(f'bad stored size {stored:#x}')
        self.archive.seek(offset)
        data = bytearray(self.archive.read(stored))
        record = self.records.get(offset)
        if record is not None:
            self.decrypt(data, record)
        return decode_payload(bytes(data), decoded), record is not None


def read_rows(index_path):
    lines = open(index_path).read().splitlines()
    header = lines[0].split('\t')
    return [dict(zip(header, line.split('\t'))) for line in lines[1:]]


def member_path(out_dir, row):
    name = row.get('name') or f"{int(row['abs_offset'], 16):012x}"
    return os.path.join(out_dir, f"{name}.{row['kind']}")


def extract(reader, rows, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    results = Counter()
    for row in rows:
        if row['kind'] == 'rpf9':
            results['skipped nested archive'] += 1
            continue
        try:
            data, _ = reader.read(row)
        except (ValueError, zlib.error) as error:
            results['error'] += 1
            print('error', row['abs_offset'], row.get('name', ''), error)
            continue
        results['ok'] += 1
        with open(member_path(out_dir, row), 'wb') as out:
            out.write(data)
    return results


def validate(reader, rows, per_kind):
    by_kind = {}
    for row in rows:
        by_kind.setdefault(row['kind'], []).append(row)
    random.seed(1)
    encrypted = [r for r in rows if int(r['abs_offset'], 16) in reader.records]
    for kind, members in sorted(by_kind.items(), key=lambda kv: -len(kv[1])) + [('ENCRYPTED', encrypted)]:
        if kind == 'rpf9':
            continue
        sample = members if kind == 'ENCRYPTED' else random.sample(members, min(per_kind, len(members)))
        results = Counter()
        for row in sample:
            try:
                reader.read(row)
                results['exact'] += 1
            except (ValueError, zlib.error) as error:
                results['error'] += 1
                print(f'   {row["abs_offset"]}: {error}')
        print(f'{kind:10} members={len(members):6} checked={len(sample):5} {dict(results)}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive')
    parser.add_argument('index')
    parser.add_argument('out_dir')
    parser.add_argument('--match', help='only members whose name contains this')
    parser.add_argument('--validate', type=int, help='check N random members per kind plus all encrypted ones')
    args = parser.parse_args()
    rows = read_rows(args.index)
    records = load_records(os.path.dirname(os.path.abspath(args.index)))
    with open(args.archive, 'rb') as archive:
        reader = MemberReader(archive, records)
        if args.validate:
            validate(reader, rows, args.validate)
            return
        if args.match:
            rows = [r for r in rows if args.match in r.get('name', '')]
        print(len(rows), 'members selected', dict(extract(reader, rows, args.out_dir)))


if __name__ == '__main__':
    main()
