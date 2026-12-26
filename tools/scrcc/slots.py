"""Gives the local variables of a function their places in its frame: two that are never needed at the same time share one.

The engine does not check how large a frame is, and a very large one runs into the stack beside it. The code generator numbers every variable
by itself; here each gets a stretch of the code, from where it is first used to where it is last used, and the stretches are laid out."""
import struct

PUSH, POP, PUSH_WIDE, POP_WIDE, ADDRESS, ADDRESS_WIDE = 12, 23, 393, 396, 22, 395
PUSH_MANY, POP_MANY, PUSH_MANY_WIDE, POP_MANY_WIDE = 20, 31, 394, 397
PUSH_FIRST, POP_FIRST, SHORT_FORMS = 13, 24, 7                    # ops 13 to 19 push slots 0 to 6, 24 to 30 pop them
ONE = {PUSH: (PUSH, PUSH_WIDE), PUSH_WIDE: (PUSH, PUSH_WIDE), POP: (POP, POP_WIDE), POP_WIDE: (POP, POP_WIDE),
       ADDRESS: (ADDRESS, ADDRESS_WIDE), ADDRESS_WIDE: (ADDRESS, ADDRESS_WIDE)}
MANY = {PUSH_MANY: (PUSH_MANY, PUSH_MANY_WIDE), PUSH_MANY_WIDE: (PUSH_MANY, PUSH_MANY_WIDE),
        POP_MANY: (POP_MANY, POP_MANY_WIDE), POP_MANY_WIDE: (POP_MANY, POP_MANY_WIDE)}
JUMPS = (156, 159, 161)


def decode(line):
    """(op without its short or wide form, slot, count or None) of a line that uses a local variable, or None"""
    parts = line.split()
    if not parts or not parts[0].startswith("op"):
        return None
    op = int(parts[0][2:])
    raw = [int(x, 16) for x in parts[1:]] if op in ONE or op in MANY else []
    if PUSH_FIRST <= op < PUSH_FIRST + SHORT_FORMS:
        return PUSH, op - PUSH_FIRST, None
    if POP_FIRST <= op < POP_FIRST + SHORT_FORMS:
        return POP, op - POP_FIRST, None
    if op in ONE:
        return ONE[op][0], raw[0] | (raw[1] << 8 if op == ONE[op][1] else 0), None
    if op in MANY:
        wide = op == MANY[op][1]
        return MANY[op][0], raw[0] | (raw[1] << 8 if wide else 0), raw[2] | raw[3] << 8 if wide else raw[1]
    return None


def encode(op, slot, count):
    if count is None:
        if op == PUSH and slot < SHORT_FORMS:
            return "    op%d" % (PUSH_FIRST + slot)
        if op == POP and slot < SHORT_FORMS:
            return "    op%d" % (POP_FIRST + slot)
        if slot <= 0xFF:
            return "    op%d %02x" % (op, slot)
        return "    op%d %s" % (ONE[op][1], " ".join("%02x" % b for b in struct.pack("<H", slot)))
    if slot <= 0xFF and count <= 0xFF:
        return "    op%d %02x %02x" % (op, slot, count)
    return "    op%d %s" % (MANY[op][1], " ".join("%02x" % b for b in struct.pack("<HH", slot, count)))


def stretches(lines, variables, aliases):
    """{first slot of a variable: [first line, last line]}. aliases: (variable, variable whose address it may hold)"""
    owner = {first + k: first for first, size in variables for k in range(size)}
    out = {}
    for at, line in enumerate(lines):
        use = decode(line)
        if use:
            stretch = out.setdefault(owner[use[1]], [at, at])
            stretch[1] = at
    labels = {line[:-1]: at for at, line in enumerate(lines) if line.endswith(":")}
    loops = []
    for at, line in enumerate(lines):
        parts = line.split()
        if parts and parts[0] in ["op%d" % j for j in JUMPS] and labels[parts[1]] <= at:
            loops.append((labels[parts[1]], at))
    changed = True
    while changed:
        changed = False
        for holder, held in aliases:
            if holder in out and held in out and out[held][1] < out[holder][1]:
                out[held][1], changed = out[holder][1], True
        for stretch in out.values():
            for first, last in loops:
                if stretch[0] <= last and stretch[1] >= first and (stretch[0] > first or stretch[1] < last):
                    stretch[0], stretch[1], changed = min(stretch[0], first), max(stretch[1], last), True
    return out


def share(lines, variables, aliases):
    """(the lines with the new places, how many slots the frame needs)"""
    sizes = dict(variables)
    used = stretches(lines, variables, aliases)
    places, busy, total = {}, [], 0                    # busy: (last line, place, size)
    for first in sorted(used, key=lambda v: (used[v][0], v)):
        start, size = used[first][0], sizes[first]
        busy = sorted((b for b in busy if b[0] >= start), key=lambda b: b[1])
        place = 0
        for _, other, other_size in busy:
            if other - place >= size:
                break
            place = max(place, other + other_size)
        places[first] = place
        busy.append((used[first][1], place, size))
        total = max(total, place + size)
    owner = {first + k: first for first, size in variables for k in range(size)}
    out = []
    for line in lines:
        use = decode(line)
        if not use:
            out.append(line)
            continue
        op, slot, count = use
        first = owner[slot]
        out.append(encode(op, places[first] + slot - first, count))
    return out, total
