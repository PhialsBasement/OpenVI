"""Template mode: our functions linked into a real program's frame.

    template 0x2ba9000;                // a script of the archive, by file offset
    replace 0x601 = intro_start;        // every reference to the template's function at 0x601 -> ours

The template's classes, generic instantiations, data and entry stay as the game built them; our code
is appended to its code block, the references to each replaced function are redirected (method
tables `code32 F_xxxxxx` and calls `call_ptr32/16 0x0, F_xxxxxx`), and the header gets our name hash
and its check word. Pages and class ids come from the template's own page table."""
import os
import re
import struct
import subprocess

from lexer import CompileError
from vmdecode import PAGE_BASE

HEADER_NAME_LINE = re.compile(r"^    data (?:[0-9a-f]{2} ){4}((?:[0-9a-f]{2} ){4}6f 00 00 00 .*)$")
HEADER_CHECK_LINE = re.compile(r"^    data b2 ca 36 59 (?:[0-9a-f]{2} ){3}[0-9a-f]{2}(\s*;.*)?$")


class TemplateLayout:
    """The template's page table as (library, statics offset, first id, end id), like Libraries.layout."""

    def __init__(self, data, libraries):
        n = struct.unpack_from("<I", data, 0x144)[0]
        table = struct.unpack_from("<Q", data, 0x148)[0] - PAGE_BASE
        self.layout = []
        for k in range(1, n):
            _, h, static_off, first, end = struct.unpack_from("<QIIII", data, table + 24 * k)
            if h not in libraries.libs:
                raise CompileError(1, "the template imports %08x, which libraries.tsv doesn't know" % h)
            self.layout.append((libraries.libs[h], static_off, first, end))


def load(prog, archive, bin_dir, libraries, work_dir):
    """(template text lines, layout) for prog.template."""
    path = os.path.join(archive, "0x%x.bin" % prog.template.offset)
    if not os.path.exists(path):
        raise CompileError(prog.template.line, "no script 0x%x in the archive" % prog.template.offset)
    out = os.path.join(work_dir, "template_0x%x.sasm" % prog.template.offset)
    cfg = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vm_xbox_1.0.2.1.cfg")
    subprocess.run([os.path.join(bin_dir, "scrasm_dis"), cfg, path, out], check=True, capture_output=True)
    data = open(path, "rb").read()
    return open(out).read().splitlines(), TemplateLayout(data, libraries).layout


def link(lines, our_code, replaces, name_hash, check_word):
    """The template text with our code appended and the replaced functions redirected."""
    targets = {"F_%06x" % offset: "F_%s" % name for offset, name in replaces.items()}
    out, in_code, done_name, done_check = [], False, False, False
    for line in lines:
        if line.startswith("code code "):
            in_code = True
        elif in_code and line == "end":
            out += our_code
            in_code = False
        if not done_name and HEADER_NAME_LINE.match(line):
            line = "    data %s %s" % (le32(name_hash), HEADER_NAME_LINE.match(line).group(1))
            done_name = True
        elif not done_check and HEADER_CHECK_LINE.match(line):
            line = "    data b2 ca 36 59 %s" % le32(check_word)
            done_check = True
        out.append(redirect(line, targets))
    if not (done_name and done_check):
        raise CompileError(1, "the template's header lines were not found")
    return out


def redirect(line, targets):
    """References (not the label definitions) to replaced functions point at ours."""
    if line.endswith(":") or not targets:
        return line
    return re.sub(r"\bF_[0-9a-f]{6}\b", lambda m: targets.get(m.group(0), m.group(0)), line)


def le32(value):
    return " ".join("%02x" % (value >> (8 * i) & 0xFF) for i in range(4))
