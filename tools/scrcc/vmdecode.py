"""Reads script resources: header fields, the code block and function signatures, decoded with the
parameters in a vm.cfg (the same rules as scrdec_prog.c: op = word * scramble; operand byte i =
(b ^ key[i]) * mul)."""
import struct

PAGE_BASE = 0x50000000
HDR_NAME, HDR_CODE, HDR_CODE_SIZE = 0x10, 0xE8, 0xF8
OP_ENTER, OP_ENTER_WIDE, OP_ENTER_ALIGNED = 131, 132, 398
OP_RETURN, OP_RETURN_VALUE, OP_RETURN_MULTI = 144, 145, 146


class VmConfig:
    def __init__(self, path):
        self.lens = {}
        for line in open(path):
            parts = line.split()
            if not parts or parts[0].startswith("#"):
                continue
            if parts[0] == "len":
                self.lens[int(parts[1])] = int(parts[2])
            elif parts[0] == "scramble":
                self.scramble = int(parts[1], 0)
            elif parts[0] == "mul":
                self.mul = int(parts[1], 0)
            elif parts[0] == "key":
                self.key = bytes.fromhex(parts[1])

    def op(self, word):
        return (word * self.scramble) & 0xFFFF

    def operands(self, raw):
        return bytes(((b ^ self.key[i]) * self.mul) & 0xFF for i, b in enumerate(raw))


class Script:
    def __init__(self, data, cfg):
        self.data, self.cfg = data, cfg
        self.name_hash = self.u32(HDR_NAME)
        code = struct.unpack_from("<Q", data, HDR_CODE)[0] - PAGE_BASE
        self.code = data[code:code + self.u32(HDR_CODE_SIZE)]

    def u32(self, off):
        return struct.unpack_from("<I", self.data, off)[0]

    def insn(self, pos):
        """(op, decoded operands, length) at a code offset, or None past the end."""
        if pos + 2 > len(self.code):
            return None
        op = self.cfg.op(struct.unpack_from("<H", self.code, pos)[0])
        n = self.cfg.lens.get(op)
        if n is None or n < 0 or pos + 2 + n > len(self.code):
            return None
        return op, self.cfg.operands(self.code[pos + 2:pos + 2 + n]), 2 + n

    def signature(self, off):
        """(argument slots, return slots) of the function starting at off, or None if no code is there. One without an enter op has no arguments."""
        first = self.insn(off)
        if first is None:
            return None
        op, o, length = first
        nargs = o[0] if op == OP_ENTER_ALIGNED else o[0] >> 4 if op in (OP_ENTER, OP_ENTER_WIDE) else 0
        pos = off + length if op in (OP_ENTER, OP_ENTER_WIDE, OP_ENTER_ALIGNED) else off
        while True:
            cur = self.insn(pos)
            if cur is None or cur[0] in (OP_ENTER, OP_ENTER_WIDE, OP_ENTER_ALIGNED):
                return nargs, 0
            if cur[0] == OP_RETURN:
                return nargs, 0
            if cur[0] == OP_RETURN_VALUE:
                return nargs, 1
            if cur[0] == OP_RETURN_MULTI:
                return nargs, cur[1][0]
            pos += cur[2]
