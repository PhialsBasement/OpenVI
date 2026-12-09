"""Parse a decrypted RPF9 table of contents (layout from sub_14087AFF0 / sub_14087B0F0)."""
import struct
from dataclasses import dataclass

DESCRIPTOR_SIZE = 24
NO_VALUE = {1: 0xFF, 2: 0xFFFF, 4: None}
MAX_ELEMENT_SIZE = 256

# Location attribute hashes and their record decoders (sub_1400C6950, sub_141330AD0, sub_141331670, sub_1400F62E0).
LOCATION_RESOURCE = 0xBA180AFB232D1B4B
LOCATION_WIDE = 0x33F70DFAF2C50989
LOCATION_COMPACT = 0x4EAA16DD829995BC
MASK_40_BITS_X16 = 0xFFFFFFFFFF0


@dataclass
class Location:
    offset: int        # bytes from the start of the archive that owns the table
    stored_size: int
    decoded_size: int
    flags: int
    resource_version: int = None   # resource records only: the resource type (V's RSC7 version)
    system_size: int = None        # resource records only: bytes of the system part; graphics follows


def decode_location(name_hash, record):
    if name_hash == LOCATION_RESOURCE:
        system, graphics, stored_units, offset_units = struct.unpack_from('<4I', record)
        return Location(16 * offset_units, 16 * stored_units, (system & 0x7FFFFFF0) + (graphics & 0xFFFFFFF0), record[17],
                        record[16], system & 0x7FFFFFF0)
    if name_hash == LOCATION_WIDE:
        q0, q1, q2 = struct.unpack_from('<3Q', record)
        return Location((16 * q0) & MASK_40_BITS_X16, (16 * q1) & MASK_40_BITS_X16, q2 & ((1 << 44) - 1), record[6])
    if name_hash == LOCATION_COMPACT:
        stored_units, offset_units, q1 = struct.unpack_from('<IIQ', record)
        return Location(16 * offset_units, 16 * stored_units, q1 & ((1 << 48) - 1), record[15])
    return None


@dataclass
class Column:
    name_hash: int
    value_count: int
    data_offset: int
    element_size: int


class Header:
    def __init__(self, raw):
        if len(raw) < 0x40 or raw[:4] != b'9FPR':
            raise ValueError('not an RPF9 header')
        self.toc_end, self.trailing_start = struct.unpack_from('<II', raw, 4)
        self.section1_count = struct.unpack_from('<H', raw, 26)[0]
        self.section2_size = struct.unpack_from('<I', raw, 28)[0]
        self.column_count, self.trailing_columns = struct.unpack_from('<HH', raw, 32)
        self.rows = struct.unpack_from('<I', raw, 36)[0]
        self.index_width = raw[44]
        self.align16 = raw[45] & 1
        if self.index_width not in NO_VALUE or self.trailing_columns > self.column_count:
            raise ValueError('bad RPF9 header fields')

    def layout(self):
        """Offsets inside the in-memory buffer (raw 0x40 header + decrypted bytes)."""
        a = self.align16
        mask = -16 if a else -8
        section1 = (64 + 15) & -16 if a else (64 + 3) & -4
        section2 = (section1 + 8 * self.section1_count + 8 * a + 7) & mask
        descriptors = (section2 + self.section2_size + 8 * a + 7) & mask
        w = self.index_width
        row_index = (descriptors + DESCRIPTOR_SIZE * self.column_count + w - 1) & -w
        main_columns = self.column_count - self.trailing_columns
        values = (row_index + w * self.rows * main_columns + 7) & -8
        trailing_index = (self.trailing_start + w - 1) & -w
        trailing_values = (trailing_index + w * self.rows * self.trailing_columns + 7) & -8
        return dict(descriptors=descriptors, row_index=row_index, values=values,
                    trailing_index=trailing_index, trailing_values=trailing_values)


class Table:
    def __init__(self, buf):
        self.buf = buf
        self.header = Header(buf)
        self.offsets = self.header.layout()
        self.columns = read_columns(buf, self.header, self.offsets['descriptors'])

    def column_index(self, name_hash):
        for i, column in enumerate(self.columns):
            if column.name_hash == name_hash:
                return i
        return None

    def value(self, row, column_index):
        """Raw value bytes for (row, column), or None when the row lacks the attribute (sub_140038300)."""
        h, o = self.header, self.offsets
        main_columns = h.column_count - h.trailing_columns
        if column_index >= main_columns:
            index_base, values_base = o['trailing_index'], o['trailing_values']
            column_in_table, width = column_index - main_columns, h.trailing_columns
        else:
            index_base, values_base = o['row_index'], o['values']
            column_in_table, width = column_index, main_columns
        slot = column_in_table + width * row
        w = h.index_width
        position = index_base + w * slot
        if position + w > len(self.buf):
            return None
        index = int.from_bytes(self.buf[position:position + w], 'little')
        if index == NO_VALUE[w]:
            return None
        column = self.columns[column_index]
        start = values_base + column.data_offset + index * column.element_size
        if start + column.element_size > len(self.buf):
            return None
        return self.buf[start:start + column.element_size]

    def location(self, row):
        for name_hash in (LOCATION_RESOURCE, LOCATION_WIDE, LOCATION_COMPACT):
            column_index = self.column_index(name_hash)
            if column_index is None:
                continue
            record = self.value(row, column_index)
            if record is not None:
                return decode_location(name_hash, record)
        return None


def read_columns(buf, header, descriptors):
    columns = []
    for i in range(header.column_count):
        name_hash, value_count, data_offset, element_size = struct.unpack_from('<QIIH', buf, descriptors + DESCRIPTOR_SIZE * i)
        columns.append(Column(name_hash, value_count, data_offset, element_size))
    return columns


def descriptors_plausible(buf, header):
    """True when every column descriptor is sane; used to tell the right key from garbage."""
    descriptors = header.layout()['descriptors']
    if descriptors + DESCRIPTOR_SIZE * header.column_count > len(buf):
        return False
    for column in read_columns(buf, header, descriptors):
        if not 0 < column.element_size <= MAX_ELEMENT_SIZE:
            return False
        if column.value_count > header.rows or column.data_offset > header.toc_end:
            return False
    return header.column_count > 0
