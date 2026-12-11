"""Rename a vehicle inside a resource/archive by self-contained byte substitution.

A vehicle's identity in PSO / parsed-resource data is carried by three self-contained encodings, none of
which depends on surrounding layout, so swapping them in place turns a copy of a donor vehicle into a new
one (a true add-on: the donor and every other vehicle are untouched):

  - inline PSO strings: a 16-byte slot, bytes[:len] = text, byte 15 = 0x80 | len (pso_decode T_STRING);
  - 32-bit joaat of the lowercased name (the table joaat column, and stored id fields in records);
  - 64-bit MurmurHash3 name hash (rpf9 member-name hashes, manifest references).

`new_name` must be no longer than `old_name` so inline slots keep their size (we pad with NUL). LOD and
part suffixes (`_hi`, `_mid`, `_hidr`, ...) are renamed too. This does not re-encode geometry; it makes a
spawnable new vehicle that reuses the donor's model until real assets are converted in.
"""
import struct
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'psolib'))
from rpf9_namehash import name_hash  # noqa: E402

INLINE_STRING_BIT = 0x80


def joaat(text, lower=True):
    h = 0
    for c in (text.lower() if lower else text).encode():
        h = (h + c) & 0xFFFFFFFF
        h = (h + (h << 10)) & 0xFFFFFFFF
        h ^= h >> 6
    h = (h + (h << 3)) & 0xFFFFFFFF
    h ^= h >> 11
    h = (h + (h << 15)) & 0xFFFFFFFF
    return h


def _inline_slot(text):
    raw = text.encode()
    slot = bytearray(16)
    slot[:len(raw)] = raw
    slot[15] = INLINE_STRING_BIT | len(raw)
    return bytes(slot)


def rename_in_resource(data, old_name, new_name, suffixes=('', '_hi', '_mid', '_hidr', '_lod')):
    """Return (new_data, counts). new_name must be <= old_name in length (per suffix pair)."""
    out = bytearray(data)
    counts = {'inline': 0, 'joaat': 0, 'murmur': 0}
    for suffix in suffixes:
        old = old_name + suffix
        new = new_name + suffix
        if len(new) > len(old):
            raise ValueError('new name %r longer than donor %r' % (new, old))
        # 1. inline string slots (exact 16-byte encoding, so no false hits)
        old_slot, new_slot = _inline_slot(old), _inline_slot(new)
        start = 0
        while True:
            i = out.find(old_slot, start)
            if i < 0:
                break
            out[i:i + 16] = new_slot
            counts['inline'] += 1
            start = i + 16
        # 2. 32-bit joaat (lowercased, as the game computes it)
        old_j, new_j = struct.pack('<I', joaat(old)), struct.pack('<I', joaat(new))
        start = 0
        while True:
            i = out.find(old_j, start)
            if i < 0:
                break
            out[i:i + 4] = new_j
            counts['joaat'] += 1
            start = i + 4
        # 3. 64-bit murmur member-name hash
        old_m, new_m = name_hash(old), name_hash(new)
        start = 0
        while True:
            i = out.find(old_m, start)
            if i < 0:
                break
            out[i:i + 8] = new_m
            counts['murmur'] += 1
            start = i + 8
        # 4. NUL-terminated C-strings (parsed-resource model/txd names): overwrite in place, NUL-padded
        old_c = old.encode() + b'\0'
        new_c = new.encode() + b'\0' * (len(old_c) - len(new))
        start = 0
        while True:
            i = out.find(old_c, start)
            if i < 0:
                break
            out[i:i + len(old_c)] = new_c
            counts['cstring'] = counts.get('cstring', 0) + 1
            start = i + len(old_c)
    return bytes(out), counts
