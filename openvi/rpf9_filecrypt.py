"""Per-file RPF9 encryption (record column 0x286030A358A789FB, algorithm 17 = counter mode).

Keystream block = file_block(counter) (rpf9_build config, found by rpf9_roles.py) with the key
package whose metadata is key_id << 32 | 0x02000000; counter = IV (big-endian 128-bit) + block index.
Decrypting is XOR with the keystream.
"""
import struct

import rpf9_build
from rpf9_decrypt import Rpf9Cipher

COUNTER_MODE = 17
BLOCK = 16


class FileRecord:
    def __init__(self, record):
        if len(record) != 64:
            raise ValueError('encryption record must be 64 bytes')
        self.key_id, self.algorithm = struct.unpack_from('<IH', record, 0)
        self.iv = int.from_bytes(record[6:22], 'big')
        self.head, self.stripe, self.stripe_period, self.tail = struct.unpack_from('<4Q', record, 24)
        self.flags = record[56]

    def encrypted_ranges(self, size):
        """Byte ranges the game decrypts (sub_1428CEBC0 state, walked by sub_141616150)."""
        head_end = min(self.head, size)
        tail_start = max(size - self.tail, head_end) if self.tail < size else head_end
        ranges = [(0, head_end)]
        cycle = self.stripe + self.stripe_period
        if self.stripe and cycle:
            ranges += [(p, min(p + self.stripe, tail_start)) for p in range(head_end, tail_start, cycle)]
        ranges.append((tail_start, size))
        return [(s, e) for s, e in ranges if s < e]

    def package(self):
        if self.algorithm != COUNTER_MODE:
            raise ValueError(f'unsupported algorithm {self.algorithm} for key {self.key_id:#x}')
        return rpf9_build.file_key_package(self.key_id)


class CounterCipher(Rpf9Cipher):
    def __init__(self, function=None):
        super().__init__(function if function is not None else rpf9_build.config_value('file_block'))

    def keystream_block(self, counter):
        return self.transform(counter.to_bytes(BLOCK, 'big'))

    def xor_range(self, data, start, end, iv):
        """Decrypt data[start:end] in place; start is 16-aligned, counter = iv + block index."""
        for position in range(start, min(end, len(data)), BLOCK):
            stream = self.keystream_block((iv + position // BLOCK) % (1 << 128))
            chunk = data[position:position + BLOCK]
            data[position:position + len(chunk)] = bytes(a ^ b for a, b in zip(chunk, stream))
