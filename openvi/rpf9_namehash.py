"""RPF9 entry name hash: MurmurHash3 x64_128 (seed 0) of the folded name, first half.

Folding (the exe's folded variant): lowercase, '\\' -> '/'. Tables store h1 little-endian, so
name_hash() returns those 8 bytes, and .hex() of it equals index.tsv's name_hash column.
"""
MASK = (1 << 64) - 1
C1, C2 = 0x87C37B91114253D5, 0x4CF5AD432745937F


def _rotl(x, r):
    return ((x << r) | (x >> (64 - r))) & MASK


def _fmix(k):
    k ^= k >> 33
    k = (k * 0xFF51AFD7ED558CCD) & MASK
    k ^= k >> 33
    k = (k * 0xC4CEB9FE1A85EC53) & MASK
    return k ^ (k >> 33)


def _mix_k1(k1):
    return (_rotl((k1 * C1) & MASK, 31) * C2) & MASK


def _mix_k2(k2):
    return (_rotl((k2 * C2) & MASK, 33) * C1) & MASK


def murmur3_h1(data):
    h1 = h2 = 0
    blocks = len(data) // 16
    for i in range(blocks):
        k1 = int.from_bytes(data[16 * i:16 * i + 8], 'little')
        k2 = int.from_bytes(data[16 * i + 8:16 * i + 16], 'little')
        h1 ^= _mix_k1(k1)
        h1 = (_rotl(h1, 27) + h2) & MASK
        h1 = (h1 * 5 + 0x52DCE729) & MASK
        h2 ^= _mix_k2(k2)
        h2 = (_rotl(h2, 31) + h1) & MASK
        h2 = (h2 * 5 + 0x38495AB5) & MASK
    tail = data[16 * blocks:]
    if len(tail) > 8:
        h2 ^= _mix_k2(int.from_bytes(tail[8:], 'little'))
    if tail:
        h1 ^= _mix_k1(int.from_bytes(tail[:8], 'little'))
    h1 ^= len(data)
    h2 ^= len(data)
    h1 = (h1 + h2) & MASK
    h2 = (h2 + h1) & MASK
    h1, h2 = _fmix(h1), _fmix(h2)
    return (h1 + h2) & MASK


def fold(name):
    return name.lower().replace('\\', '/')


def name_hash(name):
    """The 8 bytes an RPF9 table stores for this entry name."""
    return murmur3_h1(fold(name).encode('utf-8')).to_bytes(8, 'little')
