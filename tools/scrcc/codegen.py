"""AST -> scrasm instructions. Values are 8-byte stack slots; int/bool use the i32 ops, float the f32 ops.

Opcode numbers and their meaning come from the decompiler's lifter (scrdec_lift_ops.c), which is the
spec: every op emitted here is one scrdec turns back into the source construct."""
import os
import re
import struct

from classgen import LibraryView, build_classes
from classes import ENGINE_PAGE, ENGINE_ROOT
from lexer import CompileError
from parser import Node
from slots import share

# Frame variables. Arguments (a<N>) and frame locals (l<N>) are separate slot spaces.
ARG_PUSH_SHORT, ARG_PUSH_SHORT_MAX, ARG_PUSH, ARG_POP = 2, 4, 1, 9          # ops 2..6: a0..a4
LOCAL_PUSH_SHORT, LOCAL_PUSH_SHORT_MAX, LOCAL_PUSH = 13, 6, 12              # ops 13..19: l0..l6
LOCAL_POP_SHORT, LOCAL_POP_SHORT_MAX, LOCAL_POP = 24, 6, 23                 # ops 24..30: l0..l6
# Script statics (page 0): u64 load / store, u8 offset (ops 95, 124) or u32 offset (ops 431, 449)
STATIC_LOAD8, STATIC_STORE8, STATIC_LOAD32, STATIC_STORE32 = 95, 124, 431, 449
# Constants
CONST_SMALL, CONST_SMALL_MAX, CONST_U8, CONST_U32, CONST_CLASS_ID, CONST_U64 = 33, 9, 45, 46, 47, 48
# Control flow and calls
ENTER, CALL, NATIVE, RETURN, RETURN_VALUE = 131, 133, 139, 144, 145
# Classes whose methods are the engine's: (library, class index): {slot: (argument slots with the object, return slots)}
ENGINE_CLASSES = {
    (0x48391B87, 0xE38): {0: (3, 1), 1: (1, 0), 2: (1, 1)},      # the HUD's context switch: on, off, is on (sub_1418344A0 registers them)
}
JUMP, JUMP_IF_ZERO, DROP = 156, 161, 128
MAX_ENTER_SLOTS = 15
SLOT_BYTES = 8                     # enter packs args << 4 | locals into one byte
I32_TO_F32, F32_TO_I32 = 357, 350
# Objects (scrdec_lift_ops.c): new <u32 class id, u8 1> pushes the object twice; field u64 load / store /
# reference store with the GC barrier, u16 byte offset from the object (the 8-byte header included)
NEW_OBJECT, FIELD_LOAD, FIELD_STORE, FIELD_STORE_REF = 151, 423, 443, 444
VCALL16, VCALL32 = 136, 135               # <u8 argc incl. receiver, u16/u32 class id, u8 slot>
FUNC_REF, ENGINE_NEW = 126, 367           # <page, code offset, flags> pushes 1; <u8 method, u8 type>
# raw memory at a byte offset from a pointer (scrdec: p->u32_10): u16-offset loads and stores
RAW_LOAD = {"load8": 419, "load16": 421, "load32": 422, "load64": 423}
RAW_STORE = {"store8": 440, "store16": 441, "store32": 442, "store64": 443, "store_ref": 444}
# multi-slot values (scrdec_lift_ops.c): push / pop N frame slots, return N, drop N
PUSH_LOCALS, POP_LOCALS, PUSH_ARGS, POP_ARGS = 20, 31, 7, 10     # <u8 first slot, u8 count>
RETURN_MULTI, DROP_N = 146, 129
ADDR_LOCAL, ADDR_ARG, ADDR_STATIC = 22, 11, 97                    # <u8 slot> / <u8 page, u8 offset>
# the same for frames of more than 15 slots: <u8 arguments, u16 locals, 0>, and locals by <u16 slot> or <u16 slot, u16 count>
ENTER_WIDE, LOCAL_PUSH_WIDE, LOCAL_POP_WIDE, ADDR_LOCAL_WIDE, PUSH_LOCALS_WIDE, POP_LOCALS_WIDE = 398, 393, 396, 395, 394, 397
LOAD_BLOCK = 424                          # <u16 byte offset, u16 bytes>: a value of several slots from a pointer
MOST_LOCALS = 536                          # as Story000's largest function: the engine does not check, a larger frame runs into the stack beside it
MEMSET, BOX, ARRAY_SET32, ARRAY_GET, NEW_WITH = 377, 379, 390, 154, 150
ARRAY_ADDR, PTR_ADD16 = 155, 425              # &array[i]; pointer + u16 byte offset
STORE_BLOCK = 445                            # <u16 byte offset, u16 bytes>: pops pointer, then the value's slots
ENGINE_METHODS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "engine_methods.tsv")
OBJECT_HEADER = 8
VALUE_TYPES = ("int", "float", "bool")

BINARY = {  # operator -> (int op, float op); None where the type has no op
    "+": (250, 252), "-": (254, 256), "*": (272, 274), "/": (276, 280), "%": (282, 286),
    "&": (288, None), "|": (290, None), "^": (292, None),
    "==": (201, 203), "!=": (217, 219), ">": (205, 209), "<": (211, 215), ">=": (221, 225), "<=": (227, 231),
}
# name: (op, how its operand bytes are packed, slots it takes, slots it returns). Named numbers come first in the call, as the format has them.
INTRINSICS = {
    "memeq": (378, "<H", 2, 1),              # memeq(bytes, a, b)
    "aset64": (391, "", 3, 0), "aset_ref": (148, "", 3, 0),
    "ugt": (206, "", 2, 1), "uge": (222, "", 2, 1), "same": (202, "", 2, 1),      # unsigned >, >=; == of 64 bits
    "vec3": (488, "", 3, 2), "builtin_data": (98, "<B", 0, 2),
    "box_engine": (147, "<B", 1, 1), "box_value": (149, "<B", 1, 1), "as_engine": (142, "<B", 1, 1),
}
GUID_TYPE, GUID_FROM_HALVES = 0x15, 1
VALUE_ENGINE_TYPES = {GUID_TYPE: 2}               # engine types that are values, not objects: their slots (0x15 is a guid)
ENGINE_CALL, ENGINE_NEW_VALUE, CALL_DELEGATE, ENGINE_VCALL = 138, 369, 140, 137
AS_CLASS, TYPE_OF, BOX_COPY, ARRAY_GET_BLOCK, ARRAY_SET_BLOCK = 141, 153, 374, 387, 392
STATIC_LOAD_BLOCK, JUMP_IF_ZERO32 = 432, 159
RAW_FIELD = re.compile(r"(u8|s8|u16|s16|u32|u64|ref|blk(\d+))_([0-9a-f]+)$")
RAW_FIELD_LOAD = {"s8": 418, "u8": 419, "s16": 420, "u16": 421, "u32": 422, "u64": 423, "ref": 423}
RAW_FIELD_STORE = {"s8": 440, "u8": 440, "s16": 441, "u16": 441, "u32": 442, "u64": 443, "ref": 444}
COMPARISONS = {"==", "!=", ">", "<", ">=", "<="}
NEGATE = {"int": 302, "float": 304}


def slots(vtype):
    """Stack slots a value of this type takes."""
    if vtype == "void":
        return 0
    if vtype.startswith("blk:"):
        return int(vtype[4:])
    return 1


def ret_type(nret):
    return "void" if nret == 0 else "var" if nret == 1 else "blk:%d" % nret


def is_ref(vtype):
    return vtype not in VALUE_TYPES and vtype != "void" and not vtype.startswith("blk:")


def compatible(target, got):
    """An assignment target accepts the value: value types by float-ness, references by class (var: any)."""
    if target.startswith("blk:") or got.startswith("blk:"):
        return target == got or (slots(target) == 1 and slots(got) == 1)
    if got == "var" or target == "var":
        return True
    if is_ref(target) or is_ref(got):
        return target == got
    return (target == "float") == (got == "float")


def raw(*values):
    return " ".join("%02x" % v for v in values)


def parts_of(node):
    """The nodes right below one"""
    for value in list(node.__dict__.values()):
        for item in value if isinstance(value, (list, tuple)) else [value]:
            if isinstance(item, Node):
                yield item


def names_in(node):
    """All variables that a statement or an expression mentions"""
    own = {node.name} if getattr(node, "kind", "") in ("name", "addr", "assign") else set()
    return own.union(*(names_in(part) for part in parts_of(node)))


def addresses_in(node):
    own = {node.name} if getattr(node, "kind", "") == "addr" else set()
    if getattr(node, "kind", "") == "field" and node.obj.kind == "name":
        return own                                  # x.u32_4 reads the struct x, it doesn't keep its address
    return own.union(*(addresses_in(part) for part in parts_of(node)))


def breaks_out(body):
    """Whether a loop's body has a break of that loop"""
    return any(s.kind == "break" or s.kind == "if" and (breaks_out(s.then) or breaks_out(s.other or [])) for s in body)


def is_endless(loop):
    return loop.cond.kind == "int" and loop.cond.value != 0 and not breaks_out(loop.body)


def ends(body):
    """Whether the text after these statements is never reached from them"""
    if not body:
        return False
    last = body[-1]
    if last.kind == "if":
        return last.other is not None and ends(last.then) and ends(last.other)
    return last.kind in ("return", "return_multi", "break", "continue", "goto") or last.kind == "while" and is_endless(last)


class FunctionGen:
    def __init__(self, unit, func):
        self.unit, self.func, self.out = unit, func, []
        self.args, at = {}, 0
        for p in func.params:
            self.args[p.name] = (at, p.type)
            at += slots(p.type)
        self.nargs = at
        self.scopes = [{}]
        self.labels = {}
        self.variables = []            # (first slot, slots) of each local; slots.py gives them their real places
        self.aliases = []              # (variable, variable whose address it may hold)
        self.nlocals = 0
        self.loops = []

    # --- emission ---
    def op(self, number, operands=""):
        self.out.append("    op%d %s" % (number, operands) if operands else "    op%d" % number)

    def label(self, name):
        self.out.append("%s:" % name)

    def new_label(self):
        return self.unit.new_label()

    # --- variables ---
    def lookup(self, name, line):
        for scope in reversed(self.scopes):
            if name in scope:
                return ("local",) + scope[name]
        if name in self.args:
            return ("arg",) + self.args[name]
        if name in self.unit.statics:
            return ("static",) + self.unit.statics[name]
        raise CompileError(line, "unknown variable %r" % name)

    def declare_local(self, name, vtype, line):
        if name in self.scopes[-1]:
            raise CompileError(line, "%r is already declared here" % name)
        self.scopes[-1][name] = (self.nlocals, vtype)
        self.variables.append((self.nlocals, slots(vtype)))
        self.nlocals += slots(vtype)
        return self.nlocals - slots(vtype)

    def push_var(self, kind, slot, vtype="int"):
        n = slots(vtype)
        if n > 1:
            if kind == "static":
                raise CompileError(0, "multi-slot statics are not supported")
            if kind == "local" and max(slot, n) > 0xFF:
                self.op(PUSH_LOCALS_WIDE, raw(*struct.pack("<HH", slot, n)))
            else:
                self.op(PUSH_ARGS if kind == "arg" else PUSH_LOCALS, raw(slot, n))
            return
        if kind == "arg":
            self.op(ARG_PUSH_SHORT + slot) if slot <= ARG_PUSH_SHORT_MAX else self.op(ARG_PUSH, raw(slot))
        elif kind == "local" and slot > 0xFF:
            self.op(LOCAL_PUSH_WIDE, raw(*struct.pack("<H", slot)))
        elif kind == "local":
            self.op(LOCAL_PUSH_SHORT + slot) if slot <= LOCAL_PUSH_SHORT_MAX else self.op(LOCAL_PUSH, raw(slot))
        else:
            self.static_access(STATIC_LOAD8, STATIC_LOAD32, slot)

    def pop_var(self, kind, slot, vtype="int"):
        n = slots(vtype)
        if n > 1:
            if kind == "static":
                raise CompileError(0, "multi-slot statics are not supported")
            if kind == "local" and max(slot, n) > 0xFF:
                self.op(POP_LOCALS_WIDE, raw(*struct.pack("<HH", slot, n)))
            else:
                self.op(POP_ARGS if kind == "arg" else POP_LOCALS, raw(slot, n))
            return
        if kind == "arg":
            self.op(ARG_POP, raw(slot))
        elif kind == "local" and slot > 0xFF:
            self.op(LOCAL_POP_WIDE, raw(*struct.pack("<H", slot)))
        elif kind == "local":
            self.op(LOCAL_POP_SHORT + slot) if slot <= LOCAL_POP_SHORT_MAX else self.op(LOCAL_POP, raw(slot))
        else:
            self.static_access(STATIC_STORE8, STATIC_STORE32, slot)

    def static_access(self, short_op, long_op, offset):
        if offset <= 0xFF:
            self.op(short_op, raw(0, offset))
        else:
            self.op(long_op, raw(0, *struct.pack("<I", offset)))

    # --- constants ---
    def push_int(self, value):
        value &= 0xFFFFFFFFFFFFFFFF
        if value <= CONST_SMALL_MAX:
            self.op(CONST_SMALL + value)
        elif value <= 0xFF:
            self.op(CONST_U8, "0x%x" % value)
        elif value <= 0xFFFFFFFF:
            self.op(CONST_U32, "0x%x" % value)
        else:
            self.op(CONST_U64, "0x%x" % value)

    def push_float(self, value):
        self.op(CONST_U32, "0x%x" % struct.unpack("<I", struct.pack("<f", value))[0])

    # --- expressions: each returns the value's type ("int", "float", "bool") ---
    def expr(self, e):
        handler = getattr(self, "expr_" + e.kind)
        return handler(e)

    def expr_int(self, e):
        self.push_int(e.value)
        return "bool" if getattr(e, "bool", False) else "int"

    def expr_float(self, e):
        self.push_float(e.value)
        return "float"

    def expr_name(self, e):
        kind, slot, vtype = self.lookup(e.name, e.line)
        self.push_var(kind, slot, vtype)
        return vtype

    def expr_addr(self, e):
        if e.name in self.unit.funcs and not self.has_var(e.name):
            self.op(FUNC_REF, "0x0, F_%s, 0x0" % e.name)
            return "var"
        kind, slot, _ = self.lookup(e.name, e.line)
        if kind == "local" and slot > 0xFF:
            self.op(ADDR_LOCAL_WIDE, raw(*struct.pack("<H", slot)))
        elif kind == "local":
            self.op(ADDR_LOCAL, raw(slot))
        elif kind == "arg":
            self.op(ADDR_ARG, raw(slot))
        else:
            if slot > 0xFF:
                raise CompileError(e.line, "the address of a static past byte 255 is not supported")
            self.op(ADDR_STATIC, raw(0, slot))
        return "var"

    def expr_libaddr(self, e):
        """&library::func_offset: a function of a library, for a delegate"""
        page, lib = self.unit.import_page(e.lib, e.line)
        if not lib.script or lib.script.signature(e.offset) is None:
            raise CompileError(e.line, "%s has no function at 0x%x" % (e.lib, e.offset))
        self.op(FUNC_REF, "0x%x, 0x%x, 0x0" % (page, e.offset))
        return "var"

    def expr_libstatic(self, e):
        """library::static_offset: the 8 bytes of a library's static, or as many as its name says"""
        page, _ = self.unit.import_page(e.lib, e.line)
        if e.bytes != SLOT_BYTES:
            self.op(STATIC_LOAD_BLOCK, raw(page, *struct.pack("<IH", e.offset, e.bytes)))
            return ret_type((e.bytes + SLOT_BYTES - 1) // SLOT_BYTES)
        if e.offset <= 0xFF:
            self.op(STATIC_LOAD8, raw(page, e.offset))
        else:
            self.op(STATIC_LOAD32, raw(page, *struct.pack("<I", e.offset)))
        return "var"

    def load_block(self, e):
        if len(e.args) != 3:
            raise CompileError(e.line, "loadblk(pointer, byte offset, bytes)")
        offset, size = self.const_arg(e, 1, "the offset"), self.const_arg(e, 2, "the byte count")
        self.expr(e.args[0])
        self.op(LOAD_BLOCK, raw(*struct.pack("<HH", offset, size)))
        return ret_type((size + SLOT_BYTES - 1) // SLOT_BYTES)

    def has_var(self, name):
        return any(name in scope for scope in self.scopes) or name in self.args or name in self.unit.statics

    def expr_unary(self, e):
        if e.op == "!":
            vtype = self.expr(e.operand)
            self.expect_int(vtype, e.line)
            self.push_int(0)
            self.op(INTRINSICS["same"][0] if is_ref(vtype) else BINARY["=="][0])     # a reference is 64 bits
            return "bool"
        vtype = self.expr(e.operand)
        if vtype not in NEGATE:
            raise CompileError(e.line, "can't negate a %s" % vtype)
        self.op(NEGATE[vtype])
        return vtype

    def expr_binary(self, e):
        if e.op in ("&&", "||"):
            return self.short_circuit(e)
        left = self.expr(e.left)
        right = self.expr(e.right)
        left = right if left == "var" else left
        right = left if right == "var" else right
        both = {left, right}
        if "float" in both and both != {"float"}:
            raise CompileError(e.line, "mixing float and %s: convert with int()/float()" % (both - {"float"}).pop())
        is_float = left == "float"
        number = BINARY[e.op][1 if is_float else 0]
        if number is None:
            raise CompileError(e.line, "operator %s doesn't take floats" % e.op)
        self.op(number)
        if e.op in COMPARISONS:
            return "bool"
        return "float" if is_float else "int"

    def short_circuit(self, e):
        done, result = self.new_label(), self.new_label()
        # a && b: if a is 0 the result is 0; a || b: if a is not 0 the result is 1
        self.expect_int(self.expr(e.left), e.line)
        if e.op == "&&":
            self.op(JUMP_IF_ZERO, result)
            self.expect_int(self.expr(e.right), e.line)
            self.op(JUMP, done)
            self.label(result)
            self.push_int(0)
        else:
            self.push_int(0)
            self.op(BINARY["=="][0])
            self.op(JUMP_IF_ZERO, result)
            self.expect_int(self.expr(e.right), e.line)
            self.op(JUMP, done)
            self.label(result)
            self.push_int(1)
        self.label(done)
        return "bool"

    def expr_call(self, e):
        if e.name in ("int", "float") and len(e.args) == 1:
            return self.convert(e)
        if e.name in RAW_LOAD:
            return self.raw_load(e)
        if e.name in RAW_STORE:
            return self.raw_store(e)
        if e.name == "guid":                      # guid(low, high): the engine's 16-byte id
            e.args = [Node(e.line, kind="int", value=GUID_TYPE), Node(e.line, kind="int", value=GUID_FROM_HALVES)] + e.args
            e.name = "engine_new"
        if e.name == "engine_new":
            return self.engine_new(e)
        if e.name == "memset":
            return self.memset(e)
        if e.name == "aset":
            return self.array_set(e)
        if e.name == "aget":
            return self.array_get(e)
        if e.name == "aref":
            return self.array_ref(e)
        if e.name == "ptradd":
            return self.pointer_add(e)
        if e.name == "loadblk":
            return self.load_block(e)
        if e.name == "storeblk":
            return self.store_block(e)
        if e.name in INTRINSICS:
            return self.intrinsic(e)
        if e.name in ("engine_call", "engine_vcall", "call_delegate", "agetblk", "asetblk"):
            return getattr(self, e.name)(e)
        if e.name in self.unit.natives:
            return self.call_native(e, self.unit.natives[e.name])
        if e.name in self.unit.funcs:
            return self.call_func(e, self.unit.funcs[e.name])
        raise CompileError(e.line, "unknown function %r" % e.name)

    def intrinsic(self, e):
        number, packing, takes, returns = INTRINSICS[e.name]
        named = len(packing) - 1 if packing else 0
        operands = struct.pack(packing, *(self.const_arg(e, k, "argument %d" % (k + 1)) for k in range(named)))
        if self.push_slots(e.args[named:]) != takes:
            raise CompileError(e.line, "%s takes %d slots" % (e.name, takes))
        self.op(number, raw(*operands))
        return ret_type(returns)

    def engine_call(self, e):
        """engine_call(type, method, arguments...): the object, if it has one, is the first argument"""
        etype, method = self.const_arg(e, 0, "the type"), self.const_arg(e, 1, "the method")
        argc, retc = self.unit.engine_argc(etype, method), self.unit.engine_returns(etype, method)
        if self.push_slots(e.args[2:]) != argc:
            raise CompileError(e.line, "engine type %d method %d takes %s slots" % (etype, method, argc))
        self.op(ENGINE_CALL, raw(method, etype))
        return ret_type(retc)

    def engine_vcall(self, e):
        """engine_vcall(returned slots, type, slot, object, arguments...)"""
        returns, etype, slot = (self.const_arg(e, k, "argument %d" % (k + 1)) for k in range(3))
        self.op(ENGINE_VCALL, "0x%x, 0x%x, 0x%x" % (self.push_slots(e.args[3:]), etype, slot))
        return ret_type(returns)

    def call_delegate(self, e):
        """call_delegate(returned slots, function, arguments...)"""
        returns = self.const_arg(e, 0, "the returned slots")
        self.op(CALL_DELEGATE, "0x%x, 0x%x" % (self.push_slots(e.args[1:]), returns))
        return ret_type(returns)

    def agetblk(self, e):
        """agetblk(slots, array, index): an element of several slots"""
        self.push_slots(e.args[1:])
        self.op(ARRAY_GET_BLOCK)
        return ret_type(self.const_arg(e, 0, "the slots"))

    def asetblk(self, e):
        """asetblk(array, index, value of several slots)"""
        self.push_slots(e.args[:2])
        self.op(ARRAY_SET_BLOCK, raw(self.push_slots(e.args[2:])))
        return "void"

    def expr_cast(self, e):
        cid, cname = self.unit.class_id(e.cls)
        self.expr(e.args[0])
        self.op(AS_CLASS, raw(*struct.pack("<IB", cid, 0)))
        return cname

    def expr_typeof(self, e):
        self.op(TYPE_OF, raw(*struct.pack("<I", self.unit.class_id(e.cls)[0])))
        return "var"

    def expr_class_id(self, e):
        """The number that a class has in this program, for the engine calls that take one"""
        self.op(CONST_CLASS_ID, "0x%x" % self.unit.class_id(e.cls)[0])
        return "int"

    def expr_box_copy(self, e):
        self.expr(e.args[0])
        self.op(BOX_COPY, raw(*struct.pack("<IB", self.unit.class_id(e.cls)[0], 1)))
        return "var"

    def expr_libcall(self, e):
        page, lib = self.unit.import_page(e.lib, e.line)
        signature = lib.script.signature(e.offset) if lib.script else None
        if signature is None:
            raise CompileError(e.line, "%s has no function at 0x%x" % (e.lib, e.offset))
        nargs, nret = signature
        got = self.push_slots(e.args)
        if got != nargs:
            raise CompileError(e.line, "%s::func_%x takes %d argument slots, got %d" % (e.lib, e.offset, nargs, got))
        self.op(CALL, "0x%x, 0x%x" % (page, e.offset))
        return ret_type(nret)

    def expr_new(self, e):
        cid, cname = self.unit.class_id(e.cls)
        self.op(NEW_OBJECT, raw(*struct.pack("<IB", cid, 1)))
        self.op(DROP)                             # new pushes two copies
        return cname

    def is_raw_field(self, e):
        """x.u32_10: 4 bytes at offset 0x10, unless x's class has a field of that name"""
        if not RAW_FIELD.match(e.name):
            return False
        vtype = self.type_of(e.obj)
        return vtype not in self.unit.classes or not self.unit.classes[vtype].field(e.name)

    def type_of(self, e):
        kept, self.out = self.out, []
        vtype = self.expr(e)
        self.out = kept
        return vtype

    def push_base(self, e):
        """The address that raw fields count from: a struct in local variables is meant itself, anything else is a pointer."""
        if e.kind == "name" and slots(self.lookup(e.name, e.line)[2]) > 1:
            self.expr_addr(e)
            return
        self.expr(e)

    def raw_field_load(self, e):
        kind, size, offset = RAW_FIELD.match(e.name).groups()
        self.push_base(e.obj)
        if size:
            self.op(LOAD_BLOCK, raw(*struct.pack("<HH", int(offset, 16), int(size))))
            return ret_type((int(size) + SLOT_BYTES - 1) // SLOT_BYTES)
        self.op(RAW_FIELD_LOAD[kind], raw(*struct.pack("<H", int(offset, 16))))
        return "var" if kind in ("u64", "ref") else "int"

    def raw_field_store(self, target, value):
        kind, size, offset = RAW_FIELD.match(target.name).groups()
        self.push_base(target.obj)
        n = slots(self.expr(value))
        if n != ((int(size) + SLOT_BYTES - 1) // SLOT_BYTES if size else 1):
            raise CompileError(target.line, "%s can't hold %d slots" % (target.name, n))
        if size:
            self.op(STORE_BLOCK, raw(*struct.pack("<HH", int(offset, 16), int(size))))
        else:
            self.op(RAW_FIELD_STORE[kind], raw(*struct.pack("<H", int(offset, 16))))

    def field_of(self, e):
        vtype = self.expr(e.obj)
        cls = self.unit.classes.get(vtype)
        if cls is None:
            raise CompileError(e.line, "%s has no fields (fields are on scrcc classes)" % vtype)
        if not cls.field(e.name):
            raise CompileError(e.line, "%s has no field %r" % (vtype, e.name))
        slot, ftype = cls.field(e.name)
        return OBJECT_HEADER + SLOT_BYTES * slot, ftype

    def expr_field(self, e):
        if self.is_raw_field(e):
            return self.raw_field_load(e)
        offset, ftype = self.field_of(e)
        self.op(FIELD_LOAD, raw(*struct.pack("<H", offset)))
        return ftype

    def expr_vcall(self, e):
        cid, cname = self.unit.class_id(e.cls)
        nargs, nret = self.unit.class_method_signature(e.cls, e.slot, e.line) if e.returns is None else (None, e.returns)
        self.expr(e.obj)
        got = 1 + self.push_slots(e.args)
        nargs = got if nargs is None else nargs
        if got != nargs:
            raise CompileError(e.line, "method %d of %s takes %d argument slots (this included), got %d"
                               % (e.slot, cname, nargs, got))
        # scrasm layouts: 136 = u8, u16, u8; 135 = u8, u32, u8
        self.op(VCALL16 if cid <= 0xFFFF else VCALL32, "0x%x, 0x%x, 0x%x" % (nargs, cid, e.slot))
        return ret_type(nret)

    def const_arg(self, e, k, what):
        arg = e.args[k]
        if arg.kind != "int":
            raise CompileError(arg.line, "%s must be a number" % what)
        return arg.value

    def memset(self, e):
        if len(e.args) != 3 or e.args[1].kind != "int" or e.args[1].value != 0:
            raise CompileError(e.line, "memset(pointer, 0, bytes)")
        self.expr(e.args[0])
        self.op(MEMSET, raw(*struct.pack("<H", self.const_arg(e, 2, "the byte count"))))
        return "void"

    def array_set(self, e):
        if len(e.args) != 3:
            raise CompileError(e.line, "aset(array, index, value)")
        for arg in e.args:
            self.expr(arg)
        self.op(ARRAY_SET32)
        return "void"

    def array_get(self, e):
        if len(e.args) != 2:
            raise CompileError(e.line, "aget(array, index)")
        for arg in e.args:
            self.expr(arg)
        self.op(ARRAY_GET)
        return "var"

    def array_ref(self, e):
        if len(e.args) != 2:
            raise CompileError(e.line, "aref(array, index)")
        for arg in e.args:
            self.expr(arg)
        self.op(ARRAY_ADDR)
        return "var"

    def store_block(self, e):
        if len(e.args) != 3:
            raise CompileError(e.line, "storeblk(pointer, byte offset, value)")
        self.expr(e.args[0])
        n = slots(self.expr(e.args[2]))
        if n < 1:
            raise CompileError(e.line, "storeblk: the value has no slots")
        self.op(STORE_BLOCK, raw(*struct.pack("<HH", self.const_arg(e, 1, "the offset"), n * SLOT_BYTES)))
        return "void"

    def pointer_add(self, e):
        if len(e.args) != 2:
            raise CompileError(e.line, "ptradd(pointer, byte offset)")
        self.expr(e.args[0])
        self.op(PTR_ADD16, raw(*struct.pack("<H", self.const_arg(e, 1, "the offset"))))
        return "var"

    def expr_box(self, e):
        if len(e.args) != 1:
            raise CompileError(e.line, "box(Class, count)")
        cid, _ = self.unit.class_id(e.cls)
        self.expr(e.args[0])
        self.op(BOX, raw(*struct.pack("<I", cid)))
        return "var"

    def expr_new_with(self, e):
        cid, _ = self.unit.class_id(e.cls)
        want = self.unit.class_slot_count(e.cls, e.line)
        got = self.push_slots(e.args)
        if got != max(want, 1):
            raise CompileError(e.line, "new_with: the class takes %d slots, got %d" % (max(want, 1), got))
        self.op(NEW_WITH, raw(*struct.pack("<I", cid)))
        return "var"

    def raw_load(self, e):
        if len(e.args) != 2:
            raise CompileError(e.line, "%s(pointer, byte offset)" % e.name)
        self.expr(e.args[0])
        self.op(RAW_LOAD[e.name], raw(*struct.pack("<H", self.const_arg(e, 1, "the offset"))))
        return "var"

    def raw_store(self, e):
        if len(e.args) != 3:
            raise CompileError(e.line, "%s(pointer, byte offset, value)" % e.name)
        self.expr(e.args[0])
        self.expr(e.args[2])
        self.op(RAW_STORE[e.name], raw(*struct.pack("<H", self.const_arg(e, 1, "the offset"))))
        return "void"

    def engine_new(self, e):
        if len(e.args) < 2:
            raise CompileError(e.line, "engine_new(type, method, arguments...)")
        etype, method = self.const_arg(e, 0, "the type"), self.const_arg(e, 1, "the method")
        argc = self.unit.engine_argc(etype, method)
        if argc is None or self.push_slots(e.args[2:]) != argc - 1:
            raise CompileError(e.line, "engine type %d method %d takes %s slots" % (
                etype, method, "an unknown number of" if argc is None else argc - 1))
        if etype in VALUE_ENGINE_TYPES:
            self.op(ENGINE_NEW_VALUE, raw(method, etype))
            return ret_type(VALUE_ENGINE_TYPES[etype])
        self.op(ENGINE_NEW, raw(method, etype))
        return "var"

    def convert(self, e):
        vtype = self.expr(e.args[0])
        if e.name == "float" and vtype != "float":
            self.op(I32_TO_F32)
        elif e.name == "int" and vtype == "float":
            self.op(F32_TO_I32)
        return e.name

    def push_slots(self, args):
        """Pushes the arguments; returns the slots they took."""
        return sum(slots(self.expr(arg)) for arg in args)

    def push_args(self, e, params):
        if len(e.args) != len(params):
            if self.push_slots(e.args) == sum(slots(p.type) for p in params):
                return                            # a value of several slots can fill several parameters
            raise CompileError(e.line, "%s takes %d arguments, got %d" % (e.name, len(params), len(e.args)))
        for arg, param in zip(e.args, params):
            got = self.expr(arg)
            if not compatible(param.type, got):
                raise CompileError(arg.line, "argument for %s is %s, expected %s" % (e.name, got, param.type))

    def call_native(self, e, native):
        self.push_args(e, native.params)
        argc = sum(slots(p.type) for p in native.params)
        self.op(NATIVE, "0x%x, 0x%x, 0x%x" % (native.rva, argc, slots(native.ret)))
        return native.ret

    def call_func(self, e, func):
        self.push_args(e, func.params)
        self.op(CALL, "0x0, F_%s" % func.name)
        return func.ret

    def expect_int(self, vtype, line):
        if is_ref(vtype) and vtype != "var":
            return                                # an object reference tests as non-zero
        if vtype == "void":
            raise CompileError(line, "the call returns nothing")
        if vtype == "float":
            raise CompileError(line, "expected an int or bool, got a float")

    def jump_if_zero(self, vtype, label):
        """References are tested as 64 bits, everything else as 32"""
        self.op(JUMP_IF_ZERO if is_ref(vtype) else JUMP_IF_ZERO32, label)

    # --- statements ---
    def block(self, body):
        self.scopes.append({})
        waiting = {}                   # variables without a value yet: they become 0 just before the statement that first uses them
        for stmt in body:
            if stmt.kind == "local" and stmt.init is None:
                waiting[stmt.name] = (self.declare_local(stmt.name, stmt.type, stmt.line), stmt.type)
                continue
            for name in [n for n in waiting if n in names_in(stmt)]:
                slot, vtype = waiting.pop(name)
                if not (stmt.kind == "assign" and stmt.name == name and name not in names_in(stmt.value)):
                    self.clear(slot, vtype)
            self.statement(stmt)
        self.scopes.pop()

    def clear(self, slot, vtype):
        if slots(vtype) == 1:
            self.push_int(0)
            self.pop_var("local", slot, vtype)
            return
        self.op(*((ADDR_LOCAL_WIDE, raw(*struct.pack("<H", slot))) if slot > 0xFF else (ADDR_LOCAL, raw(slot))))
        self.op(MEMSET, raw(*struct.pack("<H", SLOT_BYTES * slots(vtype))))

    def note_addresses(self, name, value):
        """A variable that gets the address of another, by itself or by a call that was given it: the other is needed as long"""
        holder = self.lookup(name, value.line)
        if holder[0] != "local":
            return
        for other in addresses_in(value):
            if self.has_var(other) and self.lookup(other, value.line)[0] == "local":
                self.aliases.append((holder[1], self.lookup(other, value.line)[1]))
        for other in names_in(value):                          # a copy of a variable that holds an address holds it too
            if self.has_var(other) and self.lookup(other, value.line)[0] == "local":
                start = self.lookup(other, value.line)[1]
                self.aliases += [(holder[1], held) for by, held in list(self.aliases) if by == start]

    def statement(self, s):
        getattr(self, "stmt_" + s.kind)(s)

    def stmt_local(self, s):
        slot = self.declare_local(s.name, s.type, s.line)
        self.check_assign(s.type, self.expr(s.init), s.line)
        self.note_addresses(s.name, s.init)
        self.pop_var("local", slot, s.type)

    def stmt_assign(self, s):
        kind, slot, vtype = self.lookup(s.name, s.line)
        self.check_assign(vtype, self.expr(s.value), s.line)
        self.note_addresses(s.name, s.value)
        self.pop_var(kind, slot, vtype)

    def check_assign(self, target, got, line):
        if got == "void":
            raise CompileError(line, "the call returns nothing")
        if not compatible(target, got):
            raise CompileError(line, "can't assign a %s to a %s" % (got, target))

    def stmt_goto(self, s):
        self.op(JUMP, self.labels.setdefault(s.name, [self.new_label(), False])[0])

    def stmt_label(self, s):
        label = self.labels.setdefault(s.name, [self.new_label(), False])
        if label[1]:
            raise CompileError(s.line, "label %s is already here" % s.name)
        label[1] = True
        self.label(label[0])

    def set_library_static(self, s):
        page, _ = self.unit.import_page(s.target.lib, s.line)
        self.expr(s.value)
        self.op(STATIC_STORE32, raw(page, *struct.pack("<I", s.target.offset)))

    def stmt_setfield(self, s):
        if s.target.kind == "libstatic":
            self.set_library_static(s)
            return
        if self.is_raw_field(s.target):
            self.raw_field_store(s.target, s.value)
            return
        offset, ftype = self.field_of(s.target)
        self.check_assign(ftype, self.expr(s.value), s.line)
        self.op(FIELD_STORE_REF if is_ref(ftype) else FIELD_STORE, raw(*struct.pack("<H", offset)))

    def stmt_expr(self, s):
        n = slots(self.expr(s.expr))
        if n == 1:
            self.op(DROP)
        elif n > 1:
            self.op(DROP_N, raw(n))

    def stmt_if(self, s):
        other, done = self.new_label(), self.new_label()
        vtype = self.expr(s.cond)
        self.expect_int(vtype, s.line)
        self.jump_if_zero(vtype, other)
        self.block(s.then)
        needs_jump = bool(s.other) and not ends(s.then)
        if needs_jump:
            self.op(JUMP, done)
        self.label(other)
        if s.other:
            self.block(s.other)
        if needs_jump:
            self.label(done)

    def stmt_while(self, s):
        top, done = self.new_label(), self.new_label()
        self.label(top)
        if s.cond.kind != "int" or s.cond.value == 0:
            vtype = self.expr(s.cond)
            self.expect_int(vtype, s.line)
            self.jump_if_zero(vtype, done)
        self.loops.append((top, done))
        self.block(s.body)
        self.loops.pop()
        self.op(JUMP, top)
        self.label(done)

    def stmt_break(self, s):
        if not self.loops:
            raise CompileError(s.line, "break outside a loop")
        self.op(JUMP, self.loops[-1][1])

    def stmt_continue(self, s):
        if not self.loops:
            raise CompileError(s.line, "continue outside a loop")
        self.op(JUMP, self.loops[-1][0])

    def stmt_return(self, s):
        if s.value is None:
            if self.func.ret != "void":
                raise CompileError(s.line, "%s must return a %s" % (self.func.name, self.func.ret))
            self.op(RETURN)
            return
        if self.func.ret == "void":
            raise CompileError(s.line, "%s returns nothing" % self.func.name)
        self.check_assign(self.func.ret, self.expr(s.value), s.line)
        n = slots(self.func.ret)
        self.op(RETURN_VALUE) if n == 1 else self.op(RETURN_MULTI, raw(n))

    def stmt_return_multi(self, s):
        n = slots(self.func.ret)
        got = self.push_slots(s.values)
        if got != n:
            raise CompileError(s.line, "%s returns %d slots, got %d" % (self.func.name, n, got))
        self.op(RETURN_MULTI, raw(n))

    # --- the function ---
    def generate(self):
        body = []
        self.out, outer = body, self.out
        self.block(self.func.body)
        for name, (_, defined) in self.labels.items():
            if not defined:
                raise CompileError(self.func.line, "%s: no label %s" % (self.func.name, name))
        if self.func.ret == "void" and not ends(self.func.body):
            self.op(RETURN)
        elif not ends(self.func.body):
            raise CompileError(self.func.line, "%s can end without returning a value" % self.func.name)
        body, self.nlocals = share(body, self.variables, self.aliases)
        if self.nargs > 0xFF or self.nlocals > MOST_LOCALS:
            raise CompileError(self.func.line, "%s: too many arguments or locals" % self.func.name)
        if max(self.nargs, self.nlocals) > MAX_ENTER_SLOTS:
            enter = "    op%d 0x%x, 0x%x, 0x0" % (ENTER_WIDE, self.nargs, self.nlocals)
        else:
            enter = "    op%d 0x%x" % (ENTER, self.nargs << 4 | self.nlocals)
        head = ["F_%s:" % self.func.name, enter]
        return head + body


class Unit:
    def __init__(self, prog, layout=(), libraries=None):
        self.prog = prog
        self.page_of = {lib.name_hash: i + 1 for i, (lib, _, _, _) in enumerate(layout)}
        self.first_id_of = {lib.name_hash: first for lib, _, first, _ in layout}
        self.aliases = {imp.alias: imp.hash for imp in prog.imports}
        self.libraries = libraries
        self.views = {}
        self.natives = prog.natives
        self.funcs = {f.name: f for f in prog.funcs + prog.originals}
        self.statics = {s.name: (8 * i, s.type) for i, s in enumerate(prog.statics)}
        self.labels = 0
        self.classes = build_classes(prog, self)

    def engine_argc(self, etype, method):
        if not hasattr(self, "engine_table"):
            self.engine_table, self.engine_rets = {}, {}
            for line in open(ENGINE_METHODS):
                parts = line.split("\t")
                if line.startswith("#") or parts[0] == "type":
                    continue
                self.engine_table[(int(parts[0]), int(parts[1]))] = int(parts[2])
                self.engine_rets[(int(parts[0]), int(parts[1]))] = int(parts[3])
        return self.engine_table.get((etype, method))

    def engine_returns(self, etype, method):
        self.engine_argc(etype, method)
        return self.engine_rets.get((etype, method))

    def library_view(self, alias, line):
        if alias not in self.aliases:
            raise CompileError(line, "unknown import %r" % alias)
        h = self.aliases[alias]
        if h not in self.views:
            self.views[h] = LibraryView(self.libraries.libs[h], self.page_of, self.first_id_of)
        return self.views[h]

    def class_id(self, ref):
        """(our class id, type name) of a class reference."""
        if ref.kind == "ownclass":
            if ref.name not in self.classes:
                raise CompileError(ref.line, "unknown class %r" % ref.name)
            return self.classes[ref.name].id, ref.name
        if ref.kind == "libclass":
            return self.library_view(ref.lib, ref.line).our_id(ref.index), "var"
        if ref.kind == "engineclass":
            return ENGINE_ROOT | ref.index, "var"
        raise CompileError(ref.line, "the engine root class can't be used here")

    def class_slot_count(self, ref, line):
        if ref.kind == "ownclass":
            return self.classes[ref.name].nslots
        return (self.library_view(ref.lib, ref.line).cls(ref.index).size + 7) // 8

    def target_signature(self, page, target):
        """(argument slots, return slots) of a method table entry, or None for engine methods."""
        if page == ENGINE_PAGE or target == 0xFFFFFFFF:
            return None
        if page == 0:
            func = self.funcs[target]
            return sum(slots(p.type) for p in func.params), slots(func.ret)
        lib = next(l for h, l in self.libraries.libs.items() if self.page_of.get(h) == page)
        return lib.script.signature(target)

    def method_signature(self, cls, slot):
        page, target = cls.methods[slot]
        return self.target_signature(page, target)

    def class_method_signature(self, ref, slot, line):
        if ref.kind == "ownclass":
            cls = self.classes.get(ref.name)
            methods = cls.methods if cls else []
        else:
            view = self.library_view(ref.lib, ref.line)
            methods = [(view.our_page(p), off) for p, off in view.cls(ref.index).methods]
        if not 0 <= slot < len(methods):
            raise CompileError(line, "the class has no method slot %d" % slot)
        signature = self.target_signature(*methods[slot])
        if signature is None and ref.kind != "ownclass":
            signature = ENGINE_CLASSES.get((self.aliases[ref.lib], ref.index), {}).get(slot)
        if signature is None:
            raise CompileError(line, "method %d is an engine or abstract method: its signature is unknown" % slot)
        return signature

    def import_page(self, alias, line):
        if alias not in self.aliases:
            raise CompileError(line, "unknown import %r" % alias)
        h = self.aliases[alias]
        return self.page_of[h], self.libraries.libs[h]

    def new_label(self):
        self.labels += 1
        return "L_%d" % self.labels

    def code(self):
        lines = []
        for func in self.prog.funcs:
            lines += FunctionGen(self, func).generate()
        return lines
