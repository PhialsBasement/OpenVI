"""Sound tables of GTA VI (config/NAME_common.dat166.rel): read whole, and written.

  u32 type (166), u32 size and the records, which begin with VERSION; u32 size and the banks: u32 count, {first, how many} each, then their
  hashes; u32 size and the containers: u32 count, encrypted: an offset each, then their names, PACK\\FILE; then lists, each with its u32 count:
  the index {hash, offset of the record} by the hash's low byte, then the hash; nothing (0); where records name a container, where they name
  a bank by its number, {hash, 2} of every record that another one names, and where they do that by its number. Places are 8 more than from
  the first record's VERSION. Read from the game's loader, sub_14259FBC0; a stock table comes back byte for byte.
"""
import struct
from dataclasses import dataclass, field

TYPE, VERSION = 166, bytes.fromhex('ea885a04')
NAMES_KEY = struct.unpack('<4I', bytes.fromhex('dbd361f2bab9a80647a70c4f80b77080'))     # for tables with `common` in their name
PLACE_OFFSET = 8
WORD, DELTA = 0xFFFFFFFF, 0x9E3779B9


def mix(y, z, total, p, key):
    return ((((z >> 5) ^ (y << 2 & WORD)) + ((y >> 3) ^ (z << 4 & WORD))) ^ ((total ^ y) + (key[(p & 3) ^ (total >> 2 & 3)] ^ z))) & WORD


def decrypted(data, key=NAMES_KEY):
    """XXTEA; bytes after the last whole word are plain"""
    count = len(data) // 4
    v = list(struct.unpack_from('<%dI' % count, data))
    total = (6 + 52 // count) * DELTA & WORD
    y = v[0]
    while total:
        for p in range(count - 1, -1, -1):
            y = v[p] = (v[p] - mix(y, v[p - 1], total, p, key)) & WORD
        total = (total - DELTA) & WORD
    return struct.pack('<%dI' % count, *v) + data[4 * count:]


def encrypted(data, key=NAMES_KEY):
    count = len(data) // 4
    v = list(struct.unpack_from('<%dI' % count, data))
    total, z = 0, v[-1]
    for _ in range(6 + 52 // count):
        total = (total + DELTA) & WORD
        for p in range(count):
            z = v[p] = (v[p] + mix(v[(p + 1) % count], z, total, p, key)) & WORD
    return struct.pack('<%dI' % count, *v) + data[4 * count:]


@dataclass
class Table:
    records: bytes
    banks: list                                  # [[hash]]
    containers: list                             # names
    index: dict                                  # {hash: offset}
    container_places: list = field(default_factory=list)
    bank_places: list = field(default_factory=list)
    references: list = field(default_factory=list)            # [(hash, kind)]
    reference_places: list = field(default_factory=list)


class Reader:
    def __init__(self, data):
        self.data, self.at = data, 0

    def words(self, count):
        if self.at + 4 * count > len(self.data):
            raise ValueError('the sound table ends too early')
        words = struct.unpack_from('<%dI' % count, self.data, self.at)
        self.at += 4 * count
        return words

    def block(self):
        size = self.words(1)[0]
        if self.at + size > len(self.data):
            raise ValueError('the sound table ends too early')
        self.at += size
        return self.data[self.at - size:self.at]

    def list(self, width=1):
        words = self.words(width * self.words(1)[0])
        return list(words) if width == 1 else list(zip(*[iter(words)] * width))


def read(data):
    r = Reader(data)
    if r.words(1)[0] != TYPE:
        raise ValueError('not a sound table')
    records, banks, names = r.block(), Reader(r.block()), r.block()
    groups = banks.list(2)
    hashes = banks.words((len(banks.data) - banks.at) // 4)
    count = struct.unpack_from('<I', names)[0]
    text = decrypted(names[4:]) if count else b''
    containers = [text[4 * count + offset:].split(b'\0', 1)[0].decode('ascii') for offset in struct.unpack_from('<%dI' % count, text)]
    index = dict(r.list(2))
    if r.list():
        raise ValueError('a list that is empty in all known tables is not')
    table = Table(records, [list(hashes[first:first + many]) for first, many in groups], containers, index, r.list(), r.list(), r.list(2), r.list())
    if r.at != len(data):
        raise ValueError('%d bytes after the end' % (len(data) - r.at))
    return table


def write(table):
    words = lambda values: struct.pack('<%dI' % len(values), *values)
    counted = lambda values, width=1: struct.pack('<I', len(values) // width) + words(values)
    block = lambda data: struct.pack('<I', len(data)) + data
    first, groups = 0, []
    for bank in table.banks:
        groups += [first, len(bank)]
        first += len(bank)
    texts = [name.encode('ascii') + b'\0' for name in table.containers]
    offsets = [sum(map(len, texts[:0]))]
    for text in texts[:-1]:
        offsets.append(offsets[-1] + len(text))
    names = encrypted(words(offsets) + b''.join(texts)) if texts else b''
    index = [v for pair in sorted(table.index.items(), key=lambda pair: (pair[0] & 0xFF, pair[0])) for v in pair]
    return (struct.pack('<I', TYPE) + block(table.records) + block(counted(groups, 2) + words([h for bank in table.banks for h in bank]))
            + block(struct.pack('<I', len(texts)) + names) + counted(index, 2) + counted([]) + counted(table.container_places)
            + counted(table.bank_places) + counted([v for pair in table.references for v in pair], 2) + counted(table.reference_places))
