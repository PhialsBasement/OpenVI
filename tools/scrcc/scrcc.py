#!/usr/bin/env python3
"""scrcc: compiles a scrcc source file to scrasm text (then assemble it with scrasm).

    scrcc.py [--platform ps5|xbox] <source.scr> <out.sasm>

The program shell (header fields, page table, entry table) follows the smallest real script
(moteltasks, 0x1fb0000) and the thread setup sub_239E980 (PS5): see COMPILER.md."""
import argparse
import os
import struct
import sys

from classes import BITMAP_CHUNK, KIND_TABLE
from classgen import method_table_lines, pair_lines
from codegen import Unit
from libraries import SLOT, Libraries, align_up
from lexer import CompileError, tokenize
from parser import parse
import template as tmpl
from vmdecode import VmConfig

HERE = os.path.dirname(os.path.abspath(__file__))
FLAG_STATIC_REFS = 0x2

# header +0x24 = rol(name_hash ^ CHECK, 12); the engine compares ror(+0x24, 12) with the name hash
HEADER_CHECK = {"xbox": 0x01D109B0, "ps5": 0x041987F0}
INITIAL_REFCOUNT = 1                     # header +0x14: the store's refcount; 1 in every file (the loader adds the importers)
SCRIPT_TYPE = 0x6F
HEADER_WORD_20 = "b2 ca 36 59"           # the same in every script of the archive
FLAGS_NO_STATIC_INIT = 0x190             # +0x110 as in moteltasks; bit 1 (statics hold references) added when needed


def joaat(text):
    h = 0
    for ch in text.lower().encode():
        h = (h + ch) & 0xFFFFFFFF
        h = (h + (h << 10)) & 0xFFFFFFFF
        h ^= h >> 6
    h = (h + (h << 3)) & 0xFFFFFFFF
    h ^= h >> 11
    return (h + (h << 15)) & 0xFFFFFFFF


def rol(value, n):
    return ((value << n) | (value >> (32 - n))) & 0xFFFFFFFF


def le32(value):
    return " ".join("%02x" % ((value >> (8 * i)) & 0xFF) for i in range(4))


# The order the engine walks a thread program's pages in (u16 array at data + header +0x130, one entry per
# import: its page index - 1). sub_239E980 / sub_6E3E7B0 / sub_239E690 read it for every program with
# imports and trap when +0x130 is -1. All 725 thread programs of the archive list their imports in this
# one global order (topological order of their pairs, no conflicting pair).
PAGE_ORDER = [0x48391b87, 0xe435bf6c, 0xb6cb0ceb, 0x08d17348, 0x17ca1d94, 0xbab1b2fb, 0x702b4d88, 0xc3607fd5,
              0x0206057f, 0x0427ff14, 0x0e8e47d1, 0x1b8bd131, 0x28810676, 0x36e7f7bd, 0xb63fe7d7, 0x3601dd81,
              0x9edaab12, 0xb95f45c9, 0xe47a9882]
PAGE_ORDER_AT = 1                        # data offset of the array, as in every archive script


def page_order_bytes(layout):
    """The data block's start: a pad byte, the import order, padded to a slot; b"" without imports."""
    if not layout:
        return b""
    hashes = [lib.name_hash for lib, _, _, _ in layout]
    unknown = [h for h in hashes if h not in PAGE_ORDER]
    if unknown:
        raise CompileError(1, "no page order known for %s" % " ".join("%08x" % h for h in unknown))
    order = sorted(range(len(hashes)), key=lambda k: PAGE_ORDER.index(hashes[k]))
    raw = bytes(PAGE_ORDER_AT) + struct.pack("<%dH" % len(order), *order)
    return raw + bytes(align_up(len(raw), SLOT) - len(raw))


def fnv1a32(name_hash):
    """The program's identity: any number of its own but 0. How the game's own are made is not known."""
    h = 0x811C9DC5
    for byte in struct.pack("<I", name_hash):
        h = (h ^ byte) * 0x01000193 & 0xFFFFFFFF
    return h


def header(name_hash, static_bytes, own_static_bytes, fills_statics, platform, flags, static_align, has_classes, has_bitmaps, order_bytes):
    check = rol(name_hash ^ HEADER_CHECK[platform], 12)
    return [
        "block header pad 0x0 align 16",
        "    zero 0x8",
        "    ptr pagemap",
        "    data %s %s %s 67 ce db ea" % (le32(name_hash), le32(INITIAL_REFCOUNT), le32(SCRIPT_TYPE)),   # +0x10
        "    data %s %s" % (HEADER_WORD_20, le32(check)),                                    # +0x20
        *(["    count32 classes 136", "    count32 classes 136", "    ptr classes", "    zero 0x78"]
          if has_classes else ["    zero 0x88"]),                                               # +0x28 .. +0xAF
        "    data 00 00 00 00 00 00 00 00 00 00 00 00%s" % ("" if fills_statics else " ff ff ff ff"),   # +0xB0
        *(["    code32 F_%s" % fills_statics] if fills_statics else []),                       # +0xBC: called before the entry
        "    data ff ff ff ff 01 00 00 00 %s 00 00 00 00" % le32(1),                          # +0xC0: +0xC8 entries
        "    zero 0x18",                                                                      # +0xD0
        "    ptr code",                                                                       # +0xE8
        "    ptr data",                                                                       # +0xF0
        "    size32 code",                                                                    # +0xF8
        "    size32 data",
        "    ptr entries",                                                                    # +0x100
        "    zero 0x8",
        "    data %s %s %s %s" % (le32(flags), le32(fnv1a32(name_hash)), le32(static_bytes), le32(own_static_bytes)),   # +0x110; +0x114 identity; +0x11C the program's own
        "    data %s %s 00 00 00 00 %s" % (le32(static_align), le32(len(order_bytes)), le32(8)),  # +0x124 bitmap
        "    data %s 00 00 00 00 00 00 00 00 00 00 00 00" % le32(PAGE_ORDER_AT if order_bytes else 0xFFFFFFFF),  # +0x130
        "    count32 pages 24",                                                               # +0x140
        "    count32 pages 24",
        "    ptr pages",                                                                      # +0x148
        "    zero 0x10",
        "    data 01 00 00 00 00 00 00 00",                                                   # +0x160
        *(["    size32 bitmaps", "    zero 0x4", "    ptr bitmaps", "    zero 0x8"]           # +0x168 / +0x170: kind-4 bitmaps
          if has_bitmaps else ["    zero 0x18"]),
        "end",
    ]


def page_lines(layout):
    lines = ["block pages pad 0x0 align 8", "    zero 0x18"]                   # page 0: the program itself
    for lib, static_off, first_id, end_id in layout:
        lines.append("    data %s %s %s %s %s %s" % (le32(lib.tag & 0xFFFFFFFF), le32(lib.tag >> 32), le32(lib.name_hash),
                                                     le32(static_off), le32(first_id), le32(end_id)))
    return lines + ["end"]


def bitmap_lines(ref_slots, total_slots, order_bytes):
    nbytes = align_up((total_slots + 7) // 8, SLOT)
    bitmap = bytearray(max(nbytes, SLOT))
    for slot in ref_slots:
        bitmap[slot // 8] |= 1 << (slot % 8)
    data = order_bytes + bytes(bitmap)
    lines = ["block data pad 0x0 align 16"]
    for at in range(0, len(data), 16):
        lines.append("    data " + " ".join("%02x" % b for b in data[at:at + 16]))
    return lines + ["end"]


def class_table_lines(classes):
    """Method tables and pairs, in the data block after the statics bitmap (8-byte aligned)."""
    lines = []
    for cls in classes:
        lines += method_table_lines(cls) + pair_lines(cls)
    return lines


def assign_bitmap_chunks(classes):
    """Kind-4 classes get a 128-byte chunk each of the +0x170 block; returns the block's bytes."""
    block = bytearray()
    for cls in classes:
        if cls.kind() != KIND_TABLE:
            continue
        cls.chunk = len(block) // BITMAP_CHUNK
        chunk = bytearray(BITMAP_CHUNK)
        for slot in cls.refs:
            chunk[slot // 8] |= 1 << (slot % 8)
        block += chunk
    return bytes(block)


def statics_plan(prog, libraries):
    """(pages, layout, total statics bytes, alignment, reference slots)"""
    own = SLOT * len(prog.statics)
    own_refs = [i for i, s in enumerate(prog.statics) if s.type not in ("int", "float", "bool")]
    if not prog.imports:
        return [], [], own, SLOT, own_refs
    pages = libraries.closure([imp.hash for imp in prog.imports])
    layout, total = libraries.layout(pages, own, len(prog.classes))
    lib_refs = libraries.library_ref_slots(pages)
    if lib_refs is None:
        raise CompileError(prog.imports[0].line, "no script in the archive imports exactly these libraries: "
                           "the GC bitmap for their statics is unknown (%s)" % " ".join("%08x" % h for h in pages))
    align = max([SLOT] + [lib.align for lib, _, _, _ in layout])
    return pages, layout, align_up(total, align), align, own_refs + [place // SLOT + s for (_, place, _, _), slots in zip(layout, lib_refs) for s in slots]


def template_text(prog, platform, libraries, args):
    """Template mode: our functions linked into the template's frame."""
    if prog.statics or prog.entry:
        raise CompileError(prog.template.line, "in template mode the statics and the entry are the template's")
    if {decl.name for decl in prog.classes} != set(prog.reuses):
        raise CompileError(prog.template.line, "in template mode every class takes the place of one: reuse 0xINDEX = Name;")
    lines, layout = tmpl.load(prog, args.archive, args.bin, libraries, os.path.dirname(os.path.abspath(args.out)))
    pages = {lib.name_hash for lib, _, _, _ in layout}
    for imp in prog.imports:
        if imp.hash not in pages:
            raise CompileError(imp.line, "the template doesn't import %08x" % imp.hash)
    unit = Unit(prog, layout, libraries)
    for offset, name in prog.replaces.items():
        if name not in unit.funcs:
            raise CompileError(prog.template.line, "replace 0x%x: unknown function %r" % (offset, name))
    classes = sorted(unit.classes.values(), key=lambda c: c.id)
    if any(cls.kind() == KIND_TABLE for cls in classes):
        raise CompileError(prog.template.line, "a class this large can't take the place of a template's")
    name_hash = joaat(prog.name)
    lines = tmpl.edit_code(lines, prog.skips, prog.sets)
    lines = tmpl.put_classes(lines, {cls.id: cls.record_lines(prog.name) for cls in classes}, class_table_lines(classes))
    code = tmpl.call_originals(unit.code(), lines, prog.originals)
    return "\n".join(tmpl.link(lines, code, prog.replaces, name_hash,
                                rol(name_hash ^ HEADER_CHECK[platform], 12))) + "\n"


def program_text(prog, platform, libraries):
    if not prog.name:
        raise CompileError(1, "missing: script \"name\";")
    pages, layout, static_bytes, static_align, ref_slots = statics_plan(prog, libraries)
    unit = Unit(prog, layout, libraries)
    if prog.entry is None or prog.entry.name not in unit.funcs:
        raise CompileError(prog.entry.line if prog.entry else 1, "missing or unknown entry function")
    entry = unit.funcs[prog.entry.name]
    if len(entry.params) > 1 or entry.ret != "void":
        raise CompileError(entry.line, "the entry function takes at most the object given to the script and returns void")
    lines = ["; compiled by scrcc from script \"%s\"" % prog.name, "format 2"]
    flags = FLAGS_NO_STATIC_INIT | (FLAG_STATIC_REFS if ref_slots else 0)
    classes = sorted(unit.classes.values(), key=lambda c: c.id)
    bitmaps = assign_bitmap_chunks(classes)
    order_bytes = page_order_bytes(layout)
    fills = prog.fills_statics
    if fills and (fills.name not in unit.funcs or unit.funcs[fills.name].params or unit.funcs[fills.name].ret != "void"):
        raise CompileError(fills.line, "static init needs a function without arguments that returns nothing")
    lines += header(joaat(prog.name), static_bytes, SLOT * len(prog.statics), fills.name if fills else None, platform, flags, static_align, bool(classes), bool(bitmaps),
                    order_bytes)
    lines += ["block pagemap pad 0x0 align 16", "    pagemap", "end"]
    lines += page_lines(layout)
    lines += ["code code pad 0x0 align 16"] + unit.code() + ["end"]
    lines += bitmap_lines(ref_slots, static_bytes // SLOT, order_bytes)[:-1] + class_table_lines(classes) + ["end"]
    if classes:
        lines += ["block classes pad 0x0 align 16"]
        for cls in classes:
            lines += cls.record_lines(prog.name)
        lines += ["end"]
    if bitmaps:
        lines += ["block bitmaps pad 0x0 align 16"] + ["    data " + " ".join("%02x" % b for b in bitmaps[k:k + 16])
                                                       for k in range(0, len(bitmaps), 16)] + ["end"]
    lines += ["block entries pad 0x0 align 16", "    zero 0x4", "    code32 F_%s" % entry.name,
              "    data %02x 00 00 00" % len(entry.params), "end"]
    lines += ["fileend tail 0x0"]
    return "\n".join(lines) + "\n"


def read_source(path, seen=()):
    """The tokens of a file, with those of each file it includes in place of: include "file";"""
    if path in seen:
        raise CompileError(1, "%s includes itself" % path)
    out, tokens, at = [], tokenize(open(path).read()), 0
    while at < len(tokens):
        if tokens[at].text == "include" and tokens[at + 1].kind == "string":
            name = os.path.join(os.path.dirname(path), tokens[at + 1].text.strip('"'))
            try:
                out += read_source(name, seen + (path,))[:-1]          # without its end mark
            except CompileError as err:
                raise CompileError(tokens[at].line, "%s: %s" % (name, err))
            at += 3                                 # include, the name, the semicolon
            continue
        out.append(tokens[at])
        at += 1
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--platform", choices=sorted(HEADER_CHECK), default="xbox")
    ap.add_argument("--archive", default=os.environ.get("RPF9_SCRIPT_ARCHIVE"),
                    help="decrypted story000_script folder, the libraries (default $RPF9_SCRIPT_ARCHIVE)")
    ap.add_argument("--bin", default=os.path.join(HERE, "..", "..", "build"), help="scrasm_dis for template mode")
    ap.add_argument("source")
    ap.add_argument("out")
    args = ap.parse_args()
    vm_cfg = os.environ.get("RPF9_VM_CFG")
    if not args.archive or not vm_cfg:
        print("scrcc: set RPF9_SCRIPT_ARCHIVE (or --archive) and RPF9_VM_CFG (see README)", file=sys.stderr)
        return 1
    try:
        prog = parse(read_source(args.source))
        libraries = Libraries(args.archive, VmConfig(vm_cfg))
        if prog.template:
            text = template_text(prog, args.platform, libraries, args)
        else:
            text = program_text(prog, args.platform, libraries)
    except CompileError as err:
        print("%s: %s" % (args.source, err), file=sys.stderr)
        return 1
    with open(args.out, "w") as f:
        f.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
