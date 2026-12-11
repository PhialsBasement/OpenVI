"""Check build_vehicle_clone's archives against the stock ones they were cloned from.

Read as the identity-patched game reads them (rpf9_fixchains.decode_identity), every member must be
either byte-identical to its stock counterpart (same stored bytes and same column values) or one of the
intended edits, and the rows must follow the stock order rule. Every member is also decoded the way the
game's reader does it (game_read): through its own chunk descriptors when it has a COMPRESSION value.
    test_rpf9_clone.py DONOR NEW OUT
"""
import struct
import sys
import zlib

import os

import rpf9_fs
from build_vehicle_clone import VEHICLE_METADATA, MODEL_ARCHIVE, MODEL_LEVELS, INDEX_NAME, BUNDLE_LIST, stock_archive
from rpf9_clone import COMPRESSION, chunk_descriptors
from rpf9_fixchains import true_plain
from rpf9_namehash import name_hash
from rpf9_rename import joaat
from rpf9_toc import Table, LOCATION_RESOURCE, LOCATION_WIDE, LOCATION_COMPACT
from rpf9_write import read_identity_table, JOAAT_COLUMN, NAME_COLUMN

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'psolib'))
from pso_decode import Pso  # noqa: E402
from pres_decode import ParsedResource  # noqa: E402

LOCATIONS = (LOCATION_RESOURCE, LOCATION_WIDE, LOCATION_COMPACT)


def rows_by_name(table):
    nc = table.column_index(NAME_COLUMN)
    return {bytes(table.value(r, nc)): r for r in range(table.header.rows)}


def order_ok(table):
    nc, jc = table.column_index(NAME_COLUMN), table.column_index(JOAAT_COLUMN)
    keys = []
    for r in range(table.header.rows):
        j = table.value(r, jc)
        keys.append((1, int.from_bytes(j, 'little')) if j is not None else (0, int.from_bytes(table.value(r, nc), 'little')))
    return keys == sorted(keys)


CHUNK_PREFIX = 16
METHOD_RAW, METHOD_ZLIB = 0, 3


def game_read(table, row, data, base=0):
    """A member's content as the game reads it: raw when the row has no COMPRESSION value; else the
    chunks its mode-2 descriptors (sub_14550DB40) describe, after the 16-byte prefix."""
    from rpf9_write import _value_slot
    loc = table.location(row)
    stored = data[base + loc.offset:base + loc.offset + loc.stored_size]
    cc = table.column_index(COMPRESSION)
    if table.value(row, cc) is None:
        return bytes(stored[:loc.decoded_size])
    _, start, _, _ = _value_slot(table, row, cc)
    offset, count, _, mode = struct.unpack_from('<IHBB', table.buf, start)
    if mode != 2:
        raise ValueError('descriptor mode %d not handled here' % mode)
    out, at = bytearray(), CHUNK_PREFIX
    for i in range(count):
        d = struct.unpack_from('<Q', table.buf, start + offset + 8 * i)[0]
        decoded, size, pad, method = (d & 0xFFFFFF) * 16, ((d >> 32) & 0xFFFFFF) * 16, (d >> 58) & 0xF, d >> 62
        piece = stored[at:at + size - pad]
        out += zlib.decompress(piece) if method == METHOD_ZLIB else piece[:decoded]
        if len(out) % 16 and i < count - 1:
            raise ValueError('chunk %d decoded to an odd size' % i)
        at += size
    if len(out) != loc.decoded_size:
        raise ValueError('decoded %d of %d bytes' % (len(out), loc.decoded_size))
    return bytes(out)


def check(stock_path, built_path, expected):
    """expected: {new 64-bit name: (stock 64-bit name, new label or None, 'raw'|'copy')}; other rows
    must be copies of the same-named stock row."""
    pristine, base, _ = stock_archive(rpf9_fs.Browser(), stock_path)
    stock = Table(true_plain(pristine, base))
    built_bytes = open(built_path, 'rb').read()
    built = read_identity_table(built_bytes)
    stock_rows, built_rows = rows_by_name(stock), rows_by_name(built)
    skip = {stock.column_index(NAME_COLUMN), stock.column_index(JOAAT_COLUMN), stock.column_index(COMPRESSION)}
    skip |= {stock.column_index(k) for k in LOCATIONS}
    problems = []
    for name, r in built_rows.items():
        stock_name, label, how = expected.get(name, (name, None, 'copy'))
        s = stock_rows.get(stock_name)
        if s is None:
            problems.append('%s: no stock row' % name.hex())
            continue
        for ci in range(len(stock.columns)):
            if ci not in skip and stock.value(s, ci) != built.value(r, ci):
                problems.append('%s: column %#x differs' % (name.hex(), stock.columns[ci].name_hash))
        jc = stock.column_index(JOAAT_COLUMN)
        want_joaat = stock.value(s, jc)
        if label is not None and want_joaat is not None:
            want_joaat = struct.pack('<I', joaat(label))
        if built.value(r, jc) != want_joaat:
            problems.append('%s: joaat %s, expected %s' % (name.hex(), built.value(r, jc), want_joaat))
        sl, bl = stock.location(s), built.location(r)
        if how == 'copy':
            pristine.seek(base + sl.offset)
            cc = stock.column_index(COMPRESSION)
            same_value = (built.value(r, cc) is None) == (stock.value(s, cc) is None) and \
                (built.value(r, cc) is None or bytes(built.value(r, cc))[4:] == bytes(stock.value(s, cc))[4:])
            same_descriptors = built.value(r, cc) is None or \
                chunk_descriptors(built.buf, built, r, cc) == chunk_descriptors(stock.buf, stock, s, cc)
            if built_bytes[bl.offset:bl.offset + bl.stored_size] != pristine.read(sl.stored_size) \
                    or not same_value or not same_descriptors:
                problems.append('%s: stored bytes, compression value or chunk descriptors differ from stock' % name.hex())
        elif bl.flags != 0:
            problems.append('%s: new member still flagged compressed' % name.hex())
        if built.value(r, stock.column_index(LOCATION_RESOURCE)) is not None \
                and built.value(r, stock.column_index(COMPRESSION)) is None:
            problems.append('%s: resource stored raw (the game cannot read that)' % name.hex())
        try:
            content = game_read(built, r, built_bytes)
        except Exception as error:
            problems.append('%s: not readable as the game reads it: %s' % (name.hex(), error))
            continue
        if how == 'copy':
            pristine.seek(base + sl.offset)
            stock_stored = pristine.read(sl.stored_size)
            if content != game_read(stock, s, stock_stored, -sl.offset):
                problems.append('%s: copied member reads differently from stock' % name.hex())
    missing = set(expected) - set(built_rows)
    print('%s: %d rows (stock %d), %d problems, order rule %s, missing edits %d'
          % (built_path.split('/')[-1], built.header.rows, stock.header.rows, len(problems),
             'ok' if order_ok(built) else 'BROKEN', len(missing)))
    for p in problems[:10]:
        print('   ', p)
    return not problems and not missing and order_ok(built)


def index_bundles(built_path):
    """The bundle list of the vehicle index stored (raw) in the built archive, read as the game reads it."""
    data = open(built_path, 'rb').read()
    table = read_identity_table(data)
    return Pso(game_read(table, rows_by_name(table)[INDEX_NAME], data)).root()[hex(BUNDLE_LIST)]


def vehicleinfo_records(built_path, new):
    """The record list of NEW/vehicleinfo stored (raw) in the built archive, read as the game reads it."""
    data = open(built_path, 'rb').read()
    table = read_identity_table(data)
    row = rows_by_name(table)[name_hash(new + '/vehicleinfo')]
    return ParsedResource(game_read(table, row, data), {}, table.location(row).system_size).root()['0xb411fa7e']


def main(donor, new, out):
    meta_path = out + '/data/vehicles/%s_metadata.rpf' % new
    meta_ok = check(VEHICLE_METADATA, meta_path, {
        name_hash(new + '/vehicleinfo'): (name_hash(donor + '/vehicleinfo'), new + '/vehicleinfo', 'raw'),
        INDEX_NAME: (INDEX_NAME, None, 'raw'),
    })
    expected_bundles = ['common_vehicle', 'lights_and_vehicleinfo', new + '/vehicleinfo']
    bundles = index_bundles(meta_path)
    print('index bundle list read back: %r (%s)' % (bundles, 'as expected' if bundles == expected_bundles else 'WRONG'))
    records = vehicleinfo_records(meta_path, new)
    donor_records = 203   # records in the stock ambulance/vehicleinfo, all kept
    mains = [r for r in records if r.get('_type') == '0xe59aa857']
    info_ok = len(records) == donor_records and len(mains) == 1 and mains[0].get('0xb939623') == new
    print('vehicleinfo read back: %d records, main record model %r (%s)' % (len(records),
          mains[0].get('0xb939623') if mains else None, 'as expected' if info_ok else 'WRONG'))
    meta_ok = meta_ok and bundles == expected_bundles and info_ok
    model_ok = check(MODEL_ARCHIVE % donor, out + '/levels/americas/vehicles/vehicles_%s.rpf' % new, {
        name_hash(new + s): (name_hash(donor + s), new + s, 'copy') for s in MODEL_LEVELS
    })
    print('ALL OK' if meta_ok and model_ok else 'FAILED')
    sys.exit(0 if meta_ok and model_ok else 1)


if __name__ == '__main__':
    if len(sys.argv) != 4:
        raise SystemExit(__doc__)
    main(*sys.argv[1:4])
