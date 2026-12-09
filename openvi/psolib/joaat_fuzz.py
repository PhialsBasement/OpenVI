import itertools, sys

# Dictionary attack on RAGE joaat hashes: hash candidate names and report matches.
# Candidates are engine/container terms only (spoiler-safe).
MASK = 0xFFFFFFFF
SEPARATORS = ["", "_", ".", "/", ":"]

def joaat(text, lower=True):
    h = 0
    for ch in (text.lower() if lower else text).encode():
        h = (h + ch) & MASK
        h = (h + (h << 10)) & MASK
        h ^= h >> 6
    h = (h + (h << 3)) & MASK
    h ^= h >> 11
    return (h + (h << 15)) & MASK

WORDS = """
story000 story core restofworld core_restofworld shared minigame000 shared_minigame000 script scripts
common platform pack packs data levels anim audio movies shaders textures navmeshes bvh4 appdata
psin lsch program programs code bytecode page pages statics static locals globals global natives native
strings string stringtable string_table text debug debuginfo debug_info symbols symbol names name
functions function func funcs exports export imports import entry entrypoint main header info meta
references refs ref relocs relocations fixups types type enums enum structs struct classes class
vars variables args arguments params parameters stack threads thread program_info script_info
hash hashes table tables index indices offsets offset size sizes count counts version build
gta gta6 gtavi americas rage rsc resource resources dictionary dict container
""".split()
AFFIXES = ["", "s", "_table", "_data", "_info", "_count", "_size", "_offset", "_list", "_map", "_section"]

CLASS_PREFIXES = ["", "rage::", "rage__", "C", "rage::C", "scr", "rage::scr", "CScript", "rage::pg", "pg", "at", "rage::at", "sr", "s"]
CLASS_WORDS = """
Program Thread Script Header Info Resource Page Pages Code Statics Globals Natives Native Strings String Table
Function Functions Export Exports Import Imports Entry Debug Symbol Symbols Name Names Hash Hashes Array Map
Data Block Blob Section Sections Chunk Def Definition Defs Instance Handler Context Stack Frame Value Values
Local Locals Global Var Vars Struct Enum Type Types Ref Refs Reloc Relocs Fixup Fixups Dictionary Dict List
Container Base Object Archive Package Pack Binary Image Module Unit Lib Library Asset Bundle Manifest Meta
Schema Layout Desc Descriptor Signature Constant Constants Literal Literals Offset Offsets Param Params Arg Args
Bytecode Opcode Opcodes Instruction Instructions Ptr Pointer Handle Id Ids Key Keys Event Events Callback
""".split()

def candidates():
    for w in WORDS:
        for a in AFFIXES:
            yield w + a
    for w1, w2 in itertools.product(WORDS, repeat=2):
        for sep in SEPARATORS:
            yield w1 + sep + w2
    for prefix in CLASS_PREFIXES:
        for w1 in CLASS_WORDS:
            yield prefix + w1
            for w2 in CLASS_WORDS:
                yield prefix + w1 + w2

def fnv1a(text):
    h = 0x811C9DC5
    for ch in text.encode():
        h = ((h ^ ch) * 0x01000193) & MASK
    return h

def fnv1(text):
    h = 0x811C9DC5
    for ch in text.encode():
        h = ((h * 0x01000193) & MASK) ^ ch
    return h

def crc32(text):
    import zlib
    return zlib.crc32(text.encode()) & MASK

HASHES = {
    "joaat": lambda t: joaat(t, True), "joaat-cs": lambda t: joaat(t, False),
    "fnv1a": fnv1a, "fnv1a-lower": lambda t: fnv1a(t.lower()),
    "fnv1": fnv1, "crc32": crc32, "crc32-lower": lambda t: crc32(t.lower()),
}

def main(hash_file):
    targets = {int(line.split()[0], 16): int(line.split()[1]) for line in open(hash_file) if line.strip()}
    found = {}
    tried = 0
    for cand in candidates():
        tried += 1
        for algo, fn in HASHES.items():
            h = fn(cand)
            if h in targets and h not in found:
                found[h] = (cand, algo)
    print(f"tried {tried} candidates against {len(targets)} hashes")
    for h, (cand, mode) in sorted(found.items(), key=lambda kv: -targets[kv[0]]):
        print(f"{h:#010x} ({targets[h]} files) = {cand!r} [{mode}]")
    print(f"{len(found)} of {len(targets)} cracked")

if __name__ == "__main__":
    assert joaat("adder") == 0xB779A091, "joaat self-test failed"  # well-known GTA V vehicle hash
    main(sys.argv[1])
