"""Tokens of the scrcc source language (C-like). See COMPILER.md for the language."""
import re

KEYWORDS = {
    "script", "static", "const", "native", "func", "entry", "var", "int", "float", "bool", "void",
    "if", "else", "while", "return", "true", "false", "break", "continue", "import", "as", "class", "new", "method", "object", "template", "replace",
    "original", "goto", "reuse", "skip", "to", "set",
}
SYMBOLS = ["::", "[", "]", ".", ":", "==", "!=", "<=", ">=", "&&", "||", "+=", "-=", "*=", "/=",
           "+", "-", "*", "/", "%", "<", ">", "=", "!", "(", ")", "{", "}", ",", ";", "&", "|", "^"]
TOKEN = re.compile(r"""
    (?P<space>\s+|//[^\n]*|/\*.*?\*/)
  | (?P<float>\d+\.\d*f?|\d+f)
  | (?P<hex>0x[0-9a-fA-F]+)
  | (?P<int>\d+)
  | (?P<string>"[^"\n]*")
  | (?P<name>[A-Za-z_][A-Za-z_0-9]*)
  | (?P<symbol>""" + "|".join(re.escape(s) for s in SYMBOLS) + r""")
""", re.VERBOSE | re.DOTALL)


class CompileError(Exception):
    def __init__(self, line, message):
        super().__init__("line %d: %s" % (line, message))


class Token:
    def __init__(self, kind, text, line):
        self.kind, self.text, self.line = kind, text, line

    def __repr__(self):
        return "%s(%r)@%d" % (self.kind, self.text, self.line)


def tokenize(source):
    tokens, pos, line = [], 0, 1
    while pos < len(source):
        m = TOKEN.match(source, pos)
        if not m:
            raise CompileError(line, "unexpected character %r" % source[pos])
        kind, text = m.lastgroup, m.group()
        if kind != "space":
            if kind == "name" and text in KEYWORDS:
                kind = "keyword"
            tokens.append(Token(kind, text, line))
        line += text.count("\n")
        pos = m.end()
    tokens.append(Token("end", "", line))
    return tokens
