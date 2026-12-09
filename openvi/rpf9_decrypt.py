"""Decrypt RPF9 tables (TOCs) by running the exe's own block cipher under emulation.

The block function, the header key and the key packages come from rpf9_build (pattern-found).
Each archive's main-TOC package is chosen by decrypting a probe and checking the table structure.
usage: rpf9_decrypt.py ARCHIVE OUTPUT
"""
import argparse
import struct
from pathlib import Path

import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
from unicorn.x86_const import UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_RSP

import rpf9_build
from rpf9_toc import NO_VALUE, Header, descriptors_plausible, read_columns

WORK, STACK, SENTINEL = 0x100000000, 0x110000000, 0xDEADBEEF000
HEADER_OFFSET, HEADER_SIZE, MAIN_OFFSET = 0x40, 0x100, 0x140
PROBE_MARGIN = 0x100
MAX_TOC_BYTES = 64 * 1024 * 1024
EMULATION_LIMIT = 2_000_000  # instructions per block call


def align_down(value):
    return value & -0x1000


def align_up(value):
    return (value + 0xFFF) & -0x1000


class Rpf9Cipher:
    """One exe block function (default: the TOC cipher) with a loaded key package."""

    def __init__(self, function=None):
        self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        pe = pefile.PE(str(rpf9_build.EXE.path), fast_load=True)
        for sec in pe.sections:
            va = pe.OPTIONAL_HEADER.ImageBase + sec.VirtualAddress
            raw = sec.get_data()
            self.uc.mem_map(align_down(va), align_up(va + max(sec.Misc_VirtualSize, len(raw))) - align_down(va))
            self.uc.mem_write(va, raw)
        self.uc.mem_map(WORK, 0x100000)
        self.uc.mem_map(STACK, 0x100000)
        self.context = WORK + 0x10000
        self.inp = WORK + 0x20000
        self.outp = WORK + 0x30000
        self.stack_top = STACK + 0xF0000
        self.function = function if function is not None else rpf9_build.config_value('toc_block')

    def load_package(self, index):
        self.uc.mem_write(self.context, rpf9_build.package_bytes(index)[4:])

    def transform(self, block):
        self.uc.mem_write(self.inp, block)
        self.uc.mem_write(self.outp, bytes(16))
        self.uc.mem_write(self.stack_top - 8, struct.pack('<Q', SENTINEL))
        self.uc.reg_write(UC_X86_REG_RSP, self.stack_top - 8)
        self.uc.reg_write(UC_X86_REG_RCX, self.inp)
        self.uc.reg_write(UC_X86_REG_RDX, self.outp)
        self.uc.reg_write(UC_X86_REG_R8, self.context)
        self.uc.emu_start(self.function, SENTINEL, count=EMULATION_LIMIT)
        return bytes(self.uc.mem_read(self.outp, 16))

    def decrypt_cbc(self, ciphertext, previous_block):
        if len(ciphertext) % 16 or len(previous_block) != 16:
            raise ValueError('CBC input and previous block must be 16-byte aligned')
        plaintext = bytearray()
        previous = previous_block
        for offset in range(0, len(ciphertext), 16):
            block = ciphertext[offset:offset + 16]
            transformed = self.transform(block)
            plaintext += bytes(a ^ b for a, b in zip(transformed, previous))
            previous = block
        return bytes(plaintext)


def read_at(stream, offset, size):
    stream.seek(offset)
    data = stream.read(size)
    if len(data) != size:
        raise ValueError(f'short read at {offset:#x}')
    return data


def row_indices_plausible(buf, header):
    """First row-index entries that fit in buf must reference existing values."""
    o = header.layout()
    columns = read_columns(buf, header, o['descriptors'])
    main_columns = header.column_count - header.trailing_columns
    w = header.index_width
    for slot in range(min(main_columns * header.rows, 64)):
        position = o['row_index'] + w * slot
        if position + w > len(buf):
            break
        index = int.from_bytes(buf[position:position + w], 'little')
        if index != NO_VALUE[w] and index >= columns[slot % main_columns].value_count:
            return False
    return True


def decrypt_toc(cipher, stream, base, preferred=()):
    """Return (main package, decrypted table) for the archive at base, trying preferred packages first."""
    raw = read_at(stream, base, 0x40)
    header = Header(raw)
    if not MAIN_OFFSET + 16 <= header.toc_end <= MAX_TOC_BYTES:
        raise ValueError(f'bad toc_end {header.toc_end:#x}')
    encrypted = read_at(stream, base + HEADER_OFFSET - 16, header.toc_end - HEADER_OFFSET + 16)
    header_iv, encrypted_header = encrypted[:16], encrypted[16:16 + HEADER_SIZE]
    main_iv, encrypted_main = encrypted[HEADER_SIZE:HEADER_SIZE + 16], encrypted[16 + HEADER_SIZE:]
    cipher.load_package(rpf9_build.header_package())
    plain_header = raw + cipher.decrypt_cbc(encrypted_header, header_iv)
    o = header.layout()
    probe_end = max(o['descriptors'] + 24 * header.column_count, o['row_index'] + 64) + PROBE_MARGIN
    probe_len = min(len(encrypted_main), (max(probe_end - MAIN_OFFSET, 16) + 15) & -16)
    order = list(dict.fromkeys(list(preferred) + list(range(rpf9_build.package_count()))))
    for package in order:
        cipher.load_package(package)
        probe = plain_header + cipher.decrypt_cbc(encrypted_main[:probe_len], main_iv)
        if descriptors_plausible(probe, header) and row_indices_plausible(probe, header):
            return package, plain_header + cipher.decrypt_cbc(encrypted_main, main_iv)
    raise ValueError('no key package produced a plausible table')


def main():
    parser = argparse.ArgumentParser(description='Decrypt an RPF9 TOC using the pattern-found key bank')
    parser.add_argument('archive', help='input .rpf file')
    parser.add_argument('output', help='decrypted TOC from archive offset 0x40 (top-level .toc.bin format)')
    args = parser.parse_args()
    with open(args.archive, 'rb') as stream:
        package, table = decrypt_toc(Rpf9Cipher(), stream, 0)
    plain = table[HEADER_OFFSET:]
    Path(args.output).write_bytes(plain)
    metadata = rpf9_build.package_metadata()[package]
    print(f'{Path(args.archive).name}: main package {package} (metadata {metadata:#018x}), '
          f'wrote {len(plain)} decrypted TOC bytes to {args.output}')


if __name__ == '__main__':
    main()
