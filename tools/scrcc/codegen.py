"""AST -> scrasm instructions. Values are 8-byte stack slots; int/bool use the i32 ops, float the f32 ops.

Opcode numbers and their meaning come from the decompiler's lifter (scrdec_lift_ops.c), which is the
spec: every op emitted here is one scrdec turns back into the source construct."""
import os
import struct

from classgen import LibraryView, build_classes
from classes import ENGINE_PAGE
from lexer import CompileError

# Frame variables. Arguments (a<N>) and frame locals (l<N>) are separate slot spaces.
ARG_PUSH_SHORT, ARG_PUSH_SHORT_MAX, ARG_PUSH, ARG_POP = 2, 4, 1, 9          # ops 2..6: a0..a4
LOCAL_PUSH_SHORT, LOCAL_PUSH_SHORT_MAX, LOCAL_PUSH = 13, 6, 12              # ops 13..19: l0..l6
LOCAL_POP_SHORT, LOCAL_POP_SHORT_MAX, LOCAL_POP = 24, 6, 23                 # ops 24..30: l0..l6
# Script statics (page 0): u64 load / store, u8 offset (ops 95, 124) or u32 offset (ops 431, 449)
STATIC_LOAD8, STATIC_STORE8, STATIC_LOAD32, STATIC_STORE32 = 95, 124, 431, 449
# Constants
CONST_SMALL, CONST_SMALL_MAX, CONST_U8, CONST_U32, CONST_U64 = 33, 9, 45, 46, 48
# Control flow and calls
ENTER, CALL, NATIVE, RETURN, RETURN_VALUE = 131, 133, 139, 144, 145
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


class FunctionGen:
    def __init__(self, unit, func):
        self.unit, self.func, self.out = unit, func, []
        self.args, at = {}, 0
        for p in func.params:
            self.args[p.name] = (at, p.type)
            at += slots(p.type)
        self.nargs = at
        self.scopes = [{}]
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
        self.nlocals += slots(vtype)
        return self.nlocals - slots(vtype)

    def push_var(self, kind, slot, vtype="int"):
        n = slots(vtype)
        if n > 1:
            if kind == "static":
                raise CompileError(0, "multi-slot statics are not supported")
            self.op(PUSH_ARGS if kind == "arg" else PUSH_LOCALS, raw(slot, n))
            return
        if kind == "arg":
            self.op(ARG_PUSH_SHORT + slot) if slot <= ARG_PUSH_SHORT_MAX else self.op(ARG_PUSH, raw(slot))
        elif kind == "local":
            self.op(LOCAL_PUSH_SHORT + slot) if slot <= LOCAL_PUSH_SHORT_MAX else self.op(LOCAL_PUSH, raw(slot))
        else:
            self.static_access(STATIC_LOAD8, STATIC_LOAD32, slot)

    def pop_var(self, kind, slot, vtype="int"):
        n = slots(vtype)
        if n > 1:
            if kind == "static":
                raise CompileError(0, "multi-slot statics are not supported")
            self.op(POP_ARGS if kind == "arg" else POP_LOCALS, raw(slot, n))
            return
        if kind == "arg":
            self.op(ARG_POP, raw(slot))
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
        if kind == "local":
            self.op(ADDR_LOCAL, raw(slot))
        elif kind == "arg":
            self.op(ADDR_ARG, raw(slot))
        else:
            if slot > 0xFF:
                raise CompileError(e.line, "the address of a static past byte 255 is not supported")
            self.op(ADDR_STATIC, raw(0, slot))
        return "var"

    def has_var(self, name):
        return any(name in scope for scope in self.scopes) or name in self.args or name in self.unit.statics

    def expr_unary(self, e):
        if e.op == "!":
            self.expect_int(self.expr(e.operand), e.line)
            self.push_int(0)
            self.op(BINARY["=="][0])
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
        if e.name == "storeblk":
            return self.store_block(e)
        if e.name in self.unit.natives:
            return self.call_native(e, self.unit.natives[e.name])
        if e.name in self.unit.funcs:
            return self.call_func(e, self.unit.funcs[e.name])
        raise CompileError(e.line, "unknown function %r" % e.name)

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
        offset, ftype = self.field_of(e)
        self.op(FIELD_LOAD, raw(*struct.pack("<H", offset)))
        return ftype

    def expr_vcall(self, e):
        cid, cname = self.unit.class_id(e.cls)
        signature = self.unit.class_method_signature(e.cls, e.slot, e.line)
        nargs, nret = signature
        self.expr(e.obj)
        got = 1 + self.push_slots(e.args)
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
        if argc is None or len(e.args) - 2 != argc - 1:
            raise CompileError(e.line, "engine type %d method %d takes %s arguments" % (
                etype, method, "an unknown number of" if argc is None else argc - 1))
        for arg in e.args[2:]:
            self.expr(arg)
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

    # --- statements ---
    def block(self, body):
        self.scopes.append({})
        for stmt in body:
            self.statement(stmt)
        self.scopes.pop()

    def statement(self, s):
        getattr(self, "stmt_" + s.kind)(s)

    def stmt_local(self, s):
        slot = self.declare_local(s.name, s.type, s.line)
        if s.init is None:
            if slots(s.type) > 1:
                return                      # a struct local starts uninitialised: memset it
            self.push_int(0)
        else:
            self.check_assign(s.type, self.expr(s.init), s.line)
        self.pop_var("local", slot, s.type)

    def stmt_assign(self, s):
        kind, slot, vtype = self.lookup(s.name, s.line)
        self.check_assign(vtype, self.expr(s.value), s.line)
        self.pop_var(kind, slot, vtype)

    def check_assign(self, target, got, line):
        if got == "void":
            raise CompileError(line, "the call returns nothing")
        if not compatible(target, got):
            raise CompileError(line, "can't assign a %s to a %s" % (got, target))

    def stmt_setfield(self, s):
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
        self.expect_int(self.expr(s.cond), s.line)
        self.op(JUMP_IF_ZERO, other)
        self.block(s.then)
        self.op(JUMP, done)
        self.label(other)
        if s.other:
            self.block(s.other)
        self.label(done)

    def stmt_while(self, s):
        top, done = self.new_label(), self.new_label()
        self.label(top)
        self.expect_int(self.expr(s.cond), s.line)
        self.op(JUMP_IF_ZERO, done)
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
        if self.func.ret == "void":
            self.op(RETURN)
        elif not body or not body[-1].strip().split()[0] in ("op%d" % RETURN_VALUE, "op%d" % RETURN_MULTI):
            raise CompileError(self.func.line, "%s can end without returning a value" % self.func.name)
        if self.nargs > MAX_ENTER_SLOTS or self.nlocals > MAX_ENTER_SLOTS:
            raise CompileError(self.func.line, "%s: more than %d arguments or locals" % (self.func.name,
                                                                                     MAX_ENTER_SLOTS))
        head = ["F_%s:" % self.func.name, "    op%d 0x%x" % (ENTER, self.nargs << 4 | self.nlocals)]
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
            self.engine_table = {}
            for line in open(ENGINE_METHODS):
                parts = line.split("\t")
                if line.startswith("#") or parts[0] == "type":
                    continue
                self.engine_table[(int(parts[0]), int(parts[1]))] = int(parts[2])
        return self.engine_table.get((etype, method))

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
            return len(func.params), 0 if func.ret == "void" else 1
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
