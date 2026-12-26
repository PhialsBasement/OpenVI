# Every class's list of interfaces must end with class id -1: the engine searches until there (sub_1453D4600).
import struct
import sys

PAGE_BASE = 0x50000000
CLASS_COUNT, CLASS_TABLE, RECORD_BYTES = 0x2C, 0x30, 136
PAIRS, PAIR_COUNT, PAIR_BYTES = 0x60, 0x80, 8
END = 0xFFFFFFFF

data = open(sys.argv[1], "rb").read()
u16 = lambda at: struct.unpack_from("<H", data, at)[0]
u32 = lambda at: struct.unpack_from("<I", data, at)[0]
unended = []
for number in range(u32(CLASS_COUNT)):
    record = u32(CLASS_TABLE) - PAGE_BASE + RECORD_BYTES * number
    after_last = u32(record + PAIRS) - PAGE_BASE + PAIR_BYTES * u16(record + PAIR_COUNT)
    if u32(after_last) != END:
        unended.append(number)
print("%d classes, lists of interfaces without an end: %d" % (u32(CLASS_COUNT), len(unended)))
sys.exit(1 if unended else 0)
