"""Template mode: our functions linked into a real program's frame.

    template 0x2ba9000;                // a script of the archive, by file offset
    replace 0x601 = intro_start;        // every reference to the template's function at 0x601 -> ours

The template's classes, generic instantiations, data and entry stay as the game built them; our code
is appended to its code block, the references to each replaced function are redirected (method and
entry tables `code32` and calls `call_ptr32/16 0x0, F_xxxxxx`), and the header gets our name hash
and its check word. Pages and class ids come from the template's own page table.

    original void intro(var a) = 0x601;    // our code can call the template's function, replaced or not
    skip 0x700 to 0x742;                   // jump over a statement (the stack must be the same at both)
    set 0x800 = 5;                         // the number, or floats x, y, z, that the instruction there pushes
    class Ours : lib[0x12] { ... }         // library class ids follow the template's own, so a class of ours
    reuse 0x8 = Ours;                      //   takes the record of one that nothing uses (skip what makes it)"""
import os
import re
import struct
import subprocess

from lexer import CompileError
from classes import RECORD, SLOT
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
    subprocess.run([os.path.join(bin_dir, "scrasm_dis"), os.environ["RPF9_VM_CFG"], path, out], check=True, capture_output=True)
    data = open(path, "rb").read()
    return open(out).read().splitlines(), TemplateLayout(data, libraries).layout


def link(lines, our_code, replaces, name_hash, check_word):
    """The template text with our code appended and the replaced functions redirected."""
    targets = {label_at(lines, offset): "F_%s" % name for offset, name in replaces.items()}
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
    pattern = r"\b[FL]_[0-9a-f]{6}\b" if line.lstrip().startswith("code32 ") else r"\bF_[0-9a-f]{6}\b"
    return re.sub(pattern, lambda m: targets.get(m.group(0), m.group(0)), line)


def label_at(lines, offset):
    """The label of the code at an offset: F_ for what the disassembler knows as a function, or L_."""
    for label in ("F_%06x" % offset, "L_%06x" % offset):
        if label + ":" in lines:
            return label
    raise CompileError(1, "nothing in the template refers to 0x%x" % offset)


def call_originals(code, lines, originals):
    labels = {"F_%s" % f.name: label_at(lines, f.offset) for f in originals}
    return [re.sub(r"\bF_\w+\b(?!:)", lambda m: labels.get(m.group(0), m.group(0)), line) for line in code]


def instruction_at(lines, offset):
    comment = "; %06x" % offset
    found = [i for i, line in enumerate(lines) if line.endswith(comment) and line.startswith("    ")]
    if not found:
        raise CompileError(1, "no instruction of the template is at 0x%x" % offset)
    return found[0]                       # the code comes before the data, whose offsets are the file's


def edit_code(lines, skips, sets):
    lines = list(lines)
    for node in sets:
        at = instruction_at(lines, node.offset)
        lines[at] = pushed(lines[at], node)
    inserted = []
    for number, node in enumerate(skips):
        inserted.append((instruction_at(lines, node.start), "    op156 L_skip_%d" % number))
        inserted.append((instruction_at(lines, node.end), "L_skip_%d:" % number))
    for at, line in sorted(inserted, reverse=True):
        lines.insert(at, line)
    return lines


def pushed(line, node):
    """The instruction with other numbers."""
    name = line.split()[0]
    if name.startswith("push_imm_u32") and len(node.values) == 1 and node.values[0].kind == "int":
        return "    %s 0x%x" % (name, node.values[0].value)
    if name.startswith("push_wide") and len(node.values) == 3 and all(v.kind == "float" for v in node.values):
        return "    %s %s" % (name, " ".join("%02x" % b for b in struct.pack("<3f", *(v.value for v in node.values))))
    raise CompileError(node.line, "set can't change %r to that" % line.strip())


def put_classes(lines, records, tables):
    """Our class records in the places of the template's, and their tables behind its data."""
    if not records:
        return lines
    start = next(i for i, line in enumerate(lines) if line.startswith("block classes "))
    end = lines.index("end", start)
    atoms = [atom for line in lines[start + 1:end] for atom in atoms_of(line)]
    for index, record in records.items():
        first, last = atom_at(atoms, RECORD * index), atom_at(atoms, RECORD * (index + 1))
        atoms[first:last] = [atom for line in record for atom in atoms_of(line)]
    data = next(i for i, line in enumerate(lines) if line.startswith("block data "))
    data_end = lines.index("end", data)
    if sum(size for line in lines[data + 1:data_end] for size, _ in atoms_of(line)) % SLOT:
        raise CompileError(1, "the template's data doesn't end on a slot")
    out = lines[:data_end] + tables + lines[data_end:]
    return out[:start + 1] + [text for _, text in atoms] + out[end:]


def atoms_of(line):
    """A line of a data block as (size, line) parts that can be cut anywhere between them."""
    words = line.split(";")[0].split()
    if not words or words[0].endswith(":"):
        return [(0, line)]
    if words[0] == "data":
        return [(1, "    data " + byte) for byte in words[1:]]
    if words[0] == "zero":
        return [(1, "    zero 0x1")] * int(words[1], 0)
    return [(8 if words[0] == "ptr" else 4, line)]


def atom_at(atoms, offset):
    at = 0
    for i, (size, _) in enumerate(atoms):
        if at == offset:
            return i
        at += size
    if at == offset:
        return len(atoms)
    raise CompileError(1, "the template's class records are cut at 0x%x" % offset)


def le32(value):
    return " ".join("%02x" % (value >> (8 * i) & 0xFF) for i in range(4))
