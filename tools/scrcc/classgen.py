"""Builds the program's classes: layout, method table and (class id, slot) pairs, in our numbering,
from the base class (the engine root, one of our classes, or a library's class).

Rules (COMPILER.md "Classes", checked against finalecontinue's mission class and its s35b000 base):
- method table: the base's, with the base library's pages translated to ours; `method N = f` replaces
  slot N, `method new = f` appends;
- pairs: the base's ancestors (slot 0), then the base itself at slot 0, then the base's interfaces;
- fields follow the base's slots; the GC references are the base's plus our reference-typed fields."""
from classes import (ENGINE_PAGE, ENGINE_ROOT, ROOT_METHODS, SLOT, LibraryClass, OwnClass)
from lexer import CompileError
from vmdecode import PAGE_BASE
import struct

VALUE_FIELD_TYPES = ("int", "float", "bool")
NO_CODE = 0xFFFFFFFF


class LibraryView:
    """A library as seen from our program: its pages and classes translated to our numbering."""

    def __init__(self, lib, page_of, first_id_of):
        self.lib, self.page_of, self.first_id_of = lib, page_of, first_id_of
        data = lib.script.data
        n = struct.unpack_from("<I", data, 0x144)[0]
        table = struct.unpack_from("<Q", data, 0x148)[0] - PAGE_BASE
        self.pages = [struct.unpack_from("<QIIII", data, table + 24 * k) for k in range(n)]   # its own page table
        self.own_count = struct.unpack_from("<I", data, 0x2C)[0]

    def our_page(self, page):
        if page == ENGINE_PAGE:
            return ENGINE_PAGE
        h = self.lib.name_hash if page == 0 else self.pages[page][1]
        return self.page_of[h]

    def our_id(self, cid):
        if cid & 0x80000000:
            return cid
        if cid < self.own_count:
            return self.first_id_of[self.lib.name_hash] + cid
        for _, h, _, first, end in self.pages[1:]:
            if first <= cid < end:
                return self.first_id_of[h] + cid - first
        raise KeyError("class id 0x%x is not in %08x's pages" % (cid, self.lib.name_hash))

    def cls(self, index):
        return LibraryClass(self.lib.script.data, index)


def build_classes(prog, unit):
    """OwnClass objects for every declared class, in declaration order (their ids)."""
    out = {}
    for index, decl in enumerate(prog.classes):
        own_id = prog.reuses.get(decl.name, index)
        if decl.name in out:
            raise CompileError(decl.line, "class %s is declared twice" % decl.name)
        cls = OwnClass(decl, own_id)
        inherit(cls, decl.base, unit, out)
        for field in decl.fields:
            if cls.field(field.name):
                raise CompileError(field.line, "%s.%s is declared twice" % (decl.name, field.name))
            slot = cls.nslots
            cls.fields[field.name] = (slot, field.type)
            if field.type not in VALUE_FIELD_TYPES:
                cls.refs.add(slot)
        bind_methods(cls, decl, unit)
        out[decl.name] = cls
    return out


def inherit(cls, base, unit, done):
    if base.kind == "root":
        cls.methods = list(ROOT_METHODS)
        cls.pairs = [(ENGINE_ROOT, 0)]
        return
    if base.kind == "ownclass":
        parent = done.get(base.name)
        if parent is None:
            raise CompileError(base.line, "the base class %s must be declared before" % base.name)
        ancestors = [p for p in parent.pairs if p[1] == 0]
        interfaces = [p for p in parent.pairs if p[1] != 0]
        cls.methods, cls.pairs = list(parent.methods), ancestors + [(parent.id, 0)] + interfaces
        cls.base_id, cls.base_slots, cls.refs = parent.id, parent.nslots, set(parent.refs)
        cls.inherited = dict(parent.inherited, **parent.fields)
        cls.align_log2, cls.base_is_script = parent.align_log2, True
        return
    view = unit.library_view(base.lib, base.line)
    try:
        lc = view.cls(base.index)
    except KeyError as err:
        raise CompileError(base.line, "%s[0x%x]: %s" % (base.lib, base.index, err))
    if lc.ref_slots is None or lc.size % SLOT:
        raise CompileError(base.line, "%s[0x%x] has a layout scrcc can't extend" % (base.lib, base.index))
    cls.methods = [(view.our_page(p), off) for p, off in lc.methods]
    pairs = [(view.our_id(cid), slot) for cid, slot in lc.pairs]
    ancestors = [p for p in pairs if p[1] == 0]
    interfaces = [p for p in pairs if p[1] != 0]
    cls.base_id = view.our_id(base.index)
    cls.pairs = ancestors + [(cls.base_id, 0)] + interfaces
    cls.base_slots, cls.refs = lc.size // SLOT, set(lc.ref_slots)
    cls.align_log2, cls.base_is_script = max(3, lc.align_log2), True
    cls.base_view, cls.base_class = view, lc


def bind_methods(cls, decl, unit):
    for m in decl.methods:
        if m.func not in unit.funcs:
            raise CompileError(m.line, "unknown function %r" % m.func)
        entry = (0, m.func)
        if m.slot == "new":
            cls.methods.append(entry)
            continue
        if not 0 <= m.slot < len(cls.methods):
            raise CompileError(m.line, "%s has no method slot %d (it has %d)" % (decl.name, m.slot, len(cls.methods)))
        check_override(cls, m, unit)
        cls.methods[m.slot] = entry


def check_override(cls, m, unit):
    """Our function must take the same argument slots as the method it replaces (this included)."""
    want = unit.method_signature(cls, m.slot)
    if want is None:
        return
    func = unit.funcs[m.func]
    if len(func.params) != want[0]:
        raise CompileError(m.line, "%s replaces slot %d, which takes %d argument slots (this included); %s takes %d"
                           % (m.func, m.slot, want[0], m.func, len(func.params)))


def method_table_lines(cls):
    lines = ["D_methods_%d:" % cls.id]
    for page, target in cls.methods:
        if page == 0 and isinstance(target, str):
            lines += ["    code32 F_%s" % target, "    zero 0x4"]
        else:
            value = target | page << 32
            lines.append("    data " + " ".join("%02x" % (value >> (8 * i) & 0xFF) for i in range(8)))
    return lines


def pair_lines(cls):
    lines = ["D_pairs_%d:" % cls.id]
    for cid, slot in cls.pairs:
        value = cid | slot << 32
        lines.append("    data " + " ".join("%02x" % (value >> (8 * i) & 0xFF) for i in range(8)))
    return lines
