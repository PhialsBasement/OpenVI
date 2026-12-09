"""Decode RAGE binary XML ('RBF0') into a JSON tree.

Grammar (read from the game's RBF0 files):
  'RBF0', then tokens. A token is [u8 descriptor index][u8 type]:
  - index 0xFB, type 0xFF: header, u16 version.
  - index 0xFD, type 0xFF: data, u32 length + bytes (element text / blob).
  - index 0xFF, type 0xFF: close the current element.
  - otherwise an element, value or attribute; if index == number of descriptors so far, a new name
    follows (u16 length + bytes). By type:
      0x00 element: u32 (0 in every file seen), u16 attribute count; attributes, then children until close.
      0x60 string: u16 length + bytes. Value types (VALUE_FORMATS) carry their payload and no close.
Unknown tokens raise ValueError with their offset, so nothing is silently skipped.

usage: rbf_decode.py FILE
"""
import json
import struct
import sys

MAGIC = b'RBF0'
HEADER, DATA, CLOSE = 0xFB, 0xFD, 0xFF
SPECIAL_TYPE = 0xFF
T_ELEMENT, T_STRING = 0x00, 0x60
T_TRUE, T_FALSE = 0x20, 0x30
# Value types (children or attributes): type -> payload format (None = no payload, the type is the value).
# Read from the data. With the version-1 header (1490 files): 0x10 s64 (row 1, Alpha -2), 0x40 double
# (Thickness 4.0). Without a header (3 files): 0x10 s32, 0x40 float (EntityTreeVelocityScale 1.0).
VALUE_FORMATS = {0x10: '<q', T_TRUE: None, T_FALSE: None, 0x40: '<d', 0x50: '<3f'}
HEADERLESS_FORMATS = {**VALUE_FORMATS, 0x10: '<i', 0x40: '<f'}


class Rbf:
    def __init__(self, data):
        if data[:4] != MAGIC:
            raise ValueError('not an RBF0 file')
        self.data, self.pos, self.names = data, 4, []
        self.version = None
        self.formats = HEADERLESS_FORMATS

    def u8(self):
        value = self.data[self.pos]
        self.pos += 1
        return value

    def unpack(self, fmt):
        values = struct.unpack_from(fmt, self.data, self.pos)
        self.pos += struct.calcsize(fmt)
        return values[0] if len(values) == 1 else values

    def text(self, length):
        raw = self.data[self.pos:self.pos + length]
        if len(raw) != length:
            raise ValueError(f'text of {length} bytes runs past the end at {self.pos:#x}')
        self.pos += length
        return raw.decode('utf-8', 'replace')

    def token(self):
        """(index, type, name); name is set for elements and attributes."""
        at = self.pos
        index, ttype = self.u8(), self.u8()
        if ttype == SPECIAL_TYPE and index in (HEADER, DATA, CLOSE):
            return index, ttype, None
        if index == len(self.names):
            self.names.append(self.text(self.unpack('<H')))
        if index >= len(self.names):
            raise ValueError(f'descriptor {index} not defined at {at:#x}')
        return index, ttype, self.names[index]

    def element(self, name):
        _zero, attribute_count = self.unpack('<IH')
        node = {'_name': name}
        for _ in range(attribute_count):
            at = self.pos
            _, ttype, attr = self.token()
            if ttype == T_STRING:
                node['@' + attr] = self.text(self.unpack('<H'))
            elif ttype in self.formats:
                node['@' + attr] = self.value_node(attr, ttype)['_value']
            else:
                raise ValueError(f'attribute type {ttype:#x} at {at:#x}')
        children = []
        while True:
            at = self.pos
            index, ttype, child = self.token()
            if index == CLOSE and ttype == SPECIAL_TYPE:
                break
            if index == DATA and ttype == SPECIAL_TYPE:
                node['_data'] = self.text(self.unpack('<I')).rstrip('\0')
                continue
            if ttype in self.formats:
                children.append(self.value_node(child, ttype))
                continue
            if ttype != T_ELEMENT:
                raise ValueError(f'child type {ttype:#x} at {at:#x}')
            children.append(self.element(child))
        if children:
            node['_children'] = children
        return node

    def value_node(self, name, ttype):
        """A leaf element whose type carries its value (no attributes, no close token)."""
        fmt = self.formats[ttype]
        if fmt is None:
            return {'_name': name, '_value': ttype == T_TRUE}
        value = self.unpack(fmt)
        return {'_name': name, '_value': list(value) if isinstance(value, tuple) else value}

    def root(self):
        index, ttype, _ = self.token()
        if index == HEADER and ttype == SPECIAL_TYPE:
            self.version = self.unpack('<H')
            self.formats = VALUE_FORMATS
            index, ttype, name = self.token()
        else:
            name = self.names[index] if index < len(self.names) else None
        if ttype != T_ELEMENT:
            raise ValueError(f'root token type {ttype:#x}')
        tree = self.element(name)
        if any(self.data[self.pos:]):
            raise ValueError(f'{len(self.data) - self.pos} trailing non-zero bytes at {self.pos:#x}')
        return tree


def main(path):
    print(json.dumps(Rbf(open(path, 'rb').read()).root(), indent=1))


if __name__ == '__main__':
    main(sys.argv[1])
