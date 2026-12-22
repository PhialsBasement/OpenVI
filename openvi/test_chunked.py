"""Checks of rpf9_clone.chunked: content comes back from its chunks, and a resource's two parts share none. usage: test_chunked.py"""
import zlib

from rpf9_clone import BLOCK, CHUNK, CHUNKED_PREFIX, chunked

SYSTEM_SIZE, GRAPHICS_SIZE = CHUNK + 4 * BLOCK, 2 * CHUNK + BLOCK      # bytes: neither ends where a chunk would


def main():
    content = b'\x01' * SYSTEM_SIZE + b'\x02' * GRAPHICS_SIZE          # each part of one byte, so a mixed chunk shows
    whole, _ = chunked(content)
    split, descriptors = chunked(content, SYSTEM_SIZE)
    pieces, at = [], len(CHUNKED_PREFIX)
    while at < len(split):
        unpacker = zlib.decompressobj()
        pieces.append(unpacker.decompress(split[at:]))
        at = len(split) - len(unpacker.unused_data)
        at += (len(CHUNKED_PREFIX) - at) % BLOCK
    results = {'the content comes back': b''.join(pieces) == content,
               'no chunk holds both parts': all(len(set(piece)) == 1 for piece in pieces),
               'there is a descriptor for each chunk': len(descriptors) == 8 * len(pieces),
               'without a system size, content is one part': chunked(content, len(content))[0] == whole}
    for label, passed in results.items():
        print('PASS ' if passed else 'FAIL ', label)
    print('ALL OK' if all(results.values()) else 'FAILED')
    return 0 if all(results.values()) else 1


if __name__ == '__main__':
    raise SystemExit(main())
