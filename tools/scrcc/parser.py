"""Recursive-descent parser: tokens -> AST (plain classes, one per construct)."""
import re

from lexer import CompileError

VALUE_TYPES = ("int", "float", "bool", "var")
BUILTIN_TYPES = VALUE_TYPES + ("void",)


class Node:
    def __init__(self, line, **fields):
        self.line = line
        self.__dict__.update(fields)


class Program:
    def __init__(self):
        self.name = None
        self.statics = []      # Node(name, type)
        self.natives = {}      # name -> Node(ret, params, rva)
        self.funcs = []        # Node(name, ret, params, body)
        self.entry = None
        self.fills_statics = None   # Node(name): the function that the engine calls before the entry
        self.imports = []      # Node(hash, alias)
        self.classes = []      # Node(name, base, fields, methods)
        self.template = None   # Node(offset)
        self.replaces = {}     # template code offset -> our function name
        self.originals = []    # Node(name, ret, params, offset): functions of the template that ours can call
        self.reuses = {}       # name of our class -> the template class whose place it takes
        self.skips = []        # Node(start, end): template code that is jumped over
        self.sets = []         # Node(offset, values): constants pushed by template code


# binary operators by precedence level, lowest first
LEVELS = [["||"], ["&&"], ["|"], ["^"], ["&"], ["==", "!="], ["<", ">", "<=", ">="], ["+", "-"], ["*", "/", "%"]]


class Parser:
    def __init__(self, tokens):
        self.tokens, self.pos = tokens, 0
        self.consts = {}       # name -> literal Node, substituted where the name is used

    # --- token helpers ---
    def peek(self, offset=0):
        return self.tokens[self.pos + offset]

    def next(self):
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def at(self, text):
        return self.peek().text == text and self.peek().kind in ("keyword", "symbol")

    def accept(self, text):
        if self.at(text):
            return self.next()
        return None

    def expect(self, text):
        tok = self.next()
        if tok.text != text or tok.kind not in ("keyword", "symbol"):
            raise CompileError(tok.line, "expected %r, found %r" % (text, tok.text))
        return tok

    def expect_name(self):
        tok = self.next()
        if tok.kind != "name":
            raise CompileError(tok.line, "expected a name, found %r" % tok.text)
        return tok

    def expect_type(self, allow_void=False):
        tok = self.next()
        if tok.kind == "name":
            return tok.text                      # a class name: checked by the code generator
        allowed = VALUE_TYPES + (("void",) if allow_void else ())
        if tok.text not in allowed:
            raise CompileError(tok.line, "expected a type, found %r" % tok.text)
        return tok.text

    def class_ref(self):
        """A class: own `Name`, `object` (the engine root), or `alias[0xIDX]` (a library's class by index)."""
        tok = self.next()
        if tok.text == "object":
            return Node(tok.line, kind="root")
        if tok.kind != "name":
            raise CompileError(tok.line, "expected a class, found %r" % tok.text)
        if self.accept("["):
            index = self.integer()
            self.expect("]")
            if tok.text == "engine":
                return Node(tok.line, kind="engineclass", index=index)
            return Node(tok.line, kind="libclass", lib=tok.text, index=index)
        return Node(tok.line, kind="ownclass", name=tok.text)

    def integer(self):
        tok = self.next()
        if tok.kind not in ("int", "hex"):
            raise CompileError(tok.line, "expected a number, found %r" % tok.text)
        return int(tok.text, 0)

    # --- top level ---
    def program(self):
        prog = Program()
        while self.peek().kind != "end":
            self.declaration(prog)
        return prog

    def declaration(self, prog):
        tok = self.peek()
        if self.accept("script"):
            name = self.next()
            if name.kind != "string":
                raise CompileError(name.line, "script name must be a string")
            prog.name = name.text.strip('"')
            self.expect(";")
        elif self.accept("const"):
            self.const_decl(tok.line)
        elif self.accept("static"):
            if self.peek().text == "init" and self.peek(1).kind == "name":
                self.next()
                prog.fills_statics = Node(tok.line, name=self.expect_name().text)
                self.expect(";")
                return
            vtype = self.expect_type()
            name = self.expect_name()
            self.expect(";")
            prog.statics.append(Node(tok.line, name=name.text, type=vtype))
        elif self.accept("native"):
            prog_native = self.native_decl(tok.line)
            prog.natives[prog_native.name] = prog_native
        elif self.accept("func"):
            prog.funcs.append(self.func_decl(tok.line))
        elif self.accept("template"):
            prog.template = Node(tok.line, offset=self.integer())
            self.expect(";")
        elif self.accept("replace"):
            offset = self.integer()
            self.expect("=")
            prog.replaces[offset] = self.expect_name().text
            self.expect(";")
        elif self.accept("original"):
            ret, name, params = self.slot_type(allow_void=True), self.expect_name().text, self.params()
            self.expect("=")
            prog.originals.append(Node(tok.line, name=name, ret=ret, params=params, offset=self.integer()))
            self.expect(";")
        elif self.accept("reuse"):
            index = self.integer()
            self.expect("=")
            prog.reuses[self.expect_name().text] = index
            self.expect(";")
        elif self.accept("skip"):
            start = self.integer()
            self.expect("to")
            prog.skips.append(Node(tok.line, start=start, end=self.integer()))
            self.expect(";")
        elif self.accept("set"):
            prog.sets.append(self.set_decl(tok.line))
        elif self.accept("class"):
            prog.classes.append(self.class_decl(tok.line))
        elif self.accept("import"):
            name_hash = self.integer()
            self.expect("as")
            prog.imports.append(Node(tok.line, hash=name_hash, alias=self.expect_name().text))
            self.expect(";")
        elif self.accept("entry"):
            prog.entry = Node(tok.line, name=self.expect_name().text)
            self.expect(";")
        else:
            raise CompileError(tok.line, "expected a declaration, found %r" % tok.text)

    def set_decl(self, line):
        offset = self.integer()
        self.expect("=")
        values = []
        while not self.accept(";"):
            if values:
                self.expect(",")
            negative = self.accept("-")
            value = self.primary()
            if value.kind not in ("int", "float"):
                raise CompileError(line, "set needs numbers")
            value.value = -value.value if negative else value.value
            values.append(value)
        return Node(line, offset=offset, values=values)

    def params(self):
        self.expect("(")
        params = []
        while not self.accept(")"):
            if params:
                self.expect(",")
            vtype = self.slot_type()
            name = self.peek().text if self.peek().kind == "name" else None
            if name:
                self.next()
            params.append(Node(self.peek().line, name=name, type=vtype))
        return params

    def class_decl(self, line):
        name = self.expect_name().text
        self.expect(":")
        base = self.class_ref()
        interfaces = []                         # (class, its first slot in the method table)
        while self.accept(","):
            interface = self.class_ref()
            if self.expect_name().text != "at":
                raise CompileError(line, "an interface is written: class at its first slot")
            interfaces.append((interface, self.integer()))
        self.expect("{")
        fields, methods, flags = [], [], None
        while not self.accept("}"):
            tok = self.peek()
            if self.accept("method"):
                slot = "new" if self.accept("new") else self.integer()
                self.expect("=")
                name_or_library = self.expect_name().text
                if self.accept("::"):               # a library's function as the method
                    methods.append(Node(tok.line, slot=slot, func=None, lib=name_or_library, offset=self.library_offset("func_")))
                else:
                    methods.append(Node(tok.line, slot=slot, func=name_or_library))
            elif tok.text == "flags" and self.peek(1).text == "=":
                self.next()
                self.next()
                flags = self.integer()
            else:
                vtype = self.expect_type()
                fields.append(Node(tok.line, name=self.expect_name().text, type=vtype))
            self.expect(";")
        return Node(line, name=name, base=base, interfaces=interfaces, fields=fields, methods=methods, flags=flags)

    def const_decl(self, line):
        vtype = self.expect_type()
        name = self.expect_name().text
        self.expect("=")
        negative = self.accept("-")
        value = self.primary()
        if value.kind not in ("int", "float") or (vtype == "float") != (value.kind == "float"):
            raise CompileError(line, "const %s %s needs a %s literal" % (vtype, name, vtype))
        if name in self.consts:
            raise CompileError(line, "const %s defined twice" % name)
        value.value = -value.value if negative else value.value
        self.consts[name] = value
        self.expect(";")

    def slot_type(self, allow_void=False):
        """A type, or var[N] for an N-slot value."""
        vtype = self.expect_type(allow_void=allow_void)
        if self.accept("["):
            vtype = "blk:%d" % self.integer()
            self.expect("]")
        return vtype

    def native_decl(self, line):
        ret = self.slot_type(allow_void=True)
        name = self.expect_name().text
        params = self.params()
        self.expect("=")
        rva = self.integer()
        self.expect(";")
        return Node(line, name=name, ret=ret, params=params, rva=rva)

    def func_decl(self, line):
        ret = self.slot_type(allow_void=True)
        name = self.expect_name().text
        params = self.params()
        return Node(line, name=name, ret=ret, params=params, body=self.block())

    # --- statements ---
    def block(self):
        self.expect("{")
        body = []
        while not self.accept("}"):
            body.append(self.statement())
        return body

    def statement(self):
        tok = self.peek()
        is_class_local = tok.kind == "name" and self.peek(1).kind == "name"
        if (tok.text in VALUE_TYPES and tok.kind == "keyword") or is_class_local:
            vtype = self.next().text
            name = self.expect_name().text
            if self.accept("["):
                vtype = "blk:%d" % self.integer()
                self.expect("]")
            init = self.expression() if self.accept("=") else None
            self.expect(";")
            return Node(tok.line, kind="local", name=name, type=vtype, init=init)
        if self.accept("if"):
            self.expect("(")
            cond = self.expression()
            self.expect(")")
            then = self.block()
            other = None
            if self.accept("else"):
                other = [self.statement()] if self.at("if") else self.block()
            return Node(tok.line, kind="if", cond=cond, then=then, other=other)
        if self.accept("while"):
            self.expect("(")
            cond = self.expression()
            self.expect(")")
            return Node(tok.line, kind="while", cond=cond, body=self.block())
        if self.accept("return"):
            if self.accept("{"):
                values = [self.expression()]
                while self.accept(","):
                    values.append(self.expression())
                self.expect("}")
                self.expect(";")
                return Node(tok.line, kind="return_multi", values=values)
            value = None if self.at(";") else self.expression()
            self.expect(";")
            return Node(tok.line, kind="return", value=value)
        if self.accept("break") or self.accept("continue"):
            self.expect(";")
            return Node(tok.line, kind=tok.text)
        if self.accept("goto"):
            name = self.expect_name().text
            self.expect(";")
            return Node(tok.line, kind="goto", name=name)
        if tok.kind == "name" and self.peek(1).text == ":" and self.peek(1).kind == "symbol":
            self.next()
            self.next()
            return Node(tok.line, kind="label", name=tok.text)
        if tok.kind == "name" and self.peek(1).text in ("=", "+=", "-=", "*=", "/="):
            name = self.next().text
            op = self.next().text
            value = self.expression()
            self.expect(";")
            if op != "=":
                value = Node(tok.line, kind="binary", op=op[0], left=Node(tok.line, kind="name", name=name),
                             right=value)
            return Node(tok.line, kind="assign", name=name, value=value)
        expr = self.expression()
        if expr.kind in ("field", "libstatic") and self.accept("="):
            value = self.expression()
            self.expect(";")
            return Node(tok.line, kind="setfield", target=expr, value=value)
        self.expect(";")
        return Node(tok.line, kind="expr", expr=expr)

    # --- expressions ---
    def expression(self, level=0):
        if level == len(LEVELS):
            return self.unary()
        left = self.expression(level + 1)
        while self.peek().kind == "symbol" and self.peek().text in LEVELS[level]:
            op = self.next()
            right = self.expression(level + 1)
            left = Node(op.line, kind="binary", op=op.text, left=left, right=right)
        return left

    def unary(self):
        tok = self.peek()
        if self.accept("-") or self.accept("!"):
            return Node(tok.line, kind="unary", op=tok.text, operand=self.unary())
        if self.accept("&"):
            name = self.expect_name().text
            if self.accept("::"):
                return Node(tok.line, kind="libaddr", lib=name, offset=self.library_offset("func_"))
            return Node(tok.line, kind="addr", name=name)
        expr = self.primary()
        while self.at("."):
            dot = self.next()
            expr = Node(dot.line, kind="field", obj=expr, name=self.expect_name().text)
        return expr

    def library_offset(self, prefix):
        name = self.expect_name()
        if not name.text.startswith(prefix):
            raise CompileError(name.line, "%s<hex offset> expected after the library's name" % prefix)
        return int(name.text[len(prefix):], 16)

    def call_args(self):
        args = []
        while not self.accept(")"):
            if args:
                self.expect(",")
            args.append(self.expression())
        return args

    def primary(self):
        tok = self.next()
        if tok.text == "new" and tok.kind == "keyword":
            cls = self.class_ref()
            self.expect("(")
            self.expect(")")
            return Node(tok.line, kind="new", cls=cls)
        if tok.text in ("new_with", "box", "cast", "typeof", "class_id", "box_copy") and tok.kind == "name" and self.accept("("):
            cls = self.class_ref()
            args = []
            if self.accept(","):
                args = self.call_args()
            else:
                self.expect(")")
            return Node(tok.line, kind=tok.text, cls=cls, args=args)
        if tok.text in ("vcall", "vcall_open") and tok.kind == "name" and self.accept("("):
            returns = None                       # vcall_open says itself how many slots an abstract method returns
            if tok.text == "vcall_open":
                returns = self.integer()
                self.expect(",")
            obj = self.expression()
            self.expect(",")
            cls = self.class_ref()
            self.expect(",")
            slot = self.integer()
            args = []
            if self.accept(","):
                args = self.call_args()
            else:
                self.expect(")")
            return Node(tok.line, kind="vcall", obj=obj, cls=cls, slot=slot, args=args, returns=returns)
        if tok.kind in ("int", "hex"):
            return Node(tok.line, kind="int", value=int(tok.text, 0))
        if tok.kind == "float":
            return Node(tok.line, kind="float", value=float(tok.text.rstrip("f")))
        if tok.text in ("true", "false"):
            return Node(tok.line, kind="int", value=int(tok.text == "true"), bool=True)
        if tok.text == "(":
            expr = self.expression()
            self.expect(")")
            return expr
        if tok.kind == "name" and tok.text in self.consts and not self.at("("):
            literal = self.consts[tok.text]
            return Node(tok.line, kind=literal.kind, value=literal.value)
        is_cast = tok.text in ("int", "float") and tok.kind == "keyword"
        if (tok.kind == "name" or is_cast) and self.at("("):
            self.next()
            args = []
            while not self.accept(")"):
                if args:
                    self.expect(",")
                args.append(self.expression())
            return Node(tok.line, kind="call", name=tok.text, args=args)
        if tok.kind == "name" and self.accept("::"):
            static = re.match(r"(static(\d*)_)", self.peek().text)
            if static:                           # static_ is 8 bytes, static4_ is 4 and so on
                return Node(tok.line, kind="libstatic", lib=tok.text, bytes=int(static[2] or 8),
                            offset=self.library_offset(static[1]))
            offset = self.library_offset("func_")
            self.expect("(")
            args = []
            while not self.accept(")"):
                if args:
                    self.expect(",")
                args.append(self.expression())
            return Node(tok.line, kind="libcall", lib=tok.text, offset=offset, args=args)
        if tok.kind == "name":
            return Node(tok.line, kind="name", name=tok.text)
        raise CompileError(tok.line, "unexpected %r" % tok.text)


def parse(tokens):
    return Parser(tokens).program()
