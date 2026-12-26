# scrcc: compiler for the script VM

`scrcc` compiles a C-like source file to `scrasm` text; `scrasm` assembles it into a script
resource for the Xbox build (`--platform xbox`, the default; `ps5` writes the PS5 header). The opcode semantics come from
the decompiler's lifter (`scrdec_lift_ops.c`): every construct compiles to the ops that `scrdec`
lifts back to it, so a decompile of the output is a check of the compiler.

```
python3 scrcc.py prog.scr prog.sasm               # needs RPF9_VM_CFG and RPF9_SCRIPT_ARCHIVE
build/scrasm "$RPF9_VM_CFG" prog.sasm prog.bin
./run_tests.sh <bin dir with scrasm, vmcheck, scrdec> <work dir>     # all tests
```

## Language (phase 1)

```
script "name";                          // the program's name; header +0x10 = joaat(name)
static int counter;                     // script statics: 8-byte slots, zeroed at thread start
native int NAME(int, float) = 0x4503d50;  // a native by its Xbox RVA (scrasm maps it for PS5)
func int add(int a, int b) { return a + b; }
func void main() { ... }
entry main;                             // the thread's entry: returns nothing; takes no argument, or the one object
                                        //   (var) that native 0x03ddf420 (name, object, entry hash, flag) starts it with
```

- Types: `int`, `bool` (i32 ops), `float` (f32 ops). No implicit conversion between float and int:
  `float(x)`, `int(x)`.
- Statements: `int x = e;`, `x = e;`, `x += e;` (`-= *= /=`), `if`/`else if`/`else`, `while`,
  `break`, `continue`, `return`, expression statements (calls).
- Operators: `|| && | ^ & == != < > <= >= + - * / %`, unary `-` and `!`. `&&` and `||` short-circuit.
- At most 15 arguments and 15 locals per function (the `enter` byte).

## Code generation (VERIFIED by scrdec round trip and vmcheck)

| Construct | Ops |
|---|---|
| argument N: push / pop | 2..6 (a0..a4), 1 `u8 N` / 9 `u8 N` |
| frame local N: push / pop | 13..19 (l0..l6), 12 `u8 N` / 24..30 (l0..l6), 23 `u8 N` |
| script static at byte offset S (page 0): load / store u64 | 95 / 124 `page, u8 S`; 431 / 449 `page, u32 S` |
| constants | 33..42 (0..9), 45 u8, 46 u32, 48 u64; floats as u32 bits through 46 |
| arithmetic, comparison (a pushed first) | i32 250 254 272 276 282 288 290 292, f32 252 256 274 280 286; == 201/203, != 217/219, > 205/209, < 211/215, >= 221/225, <= 227/231 |
| conversion, negation | i32→f32 357, f32→i32 350; neg 302 / 304 |
| jumps | 156 jmp rel32, 161 jz rel32 (pops) |
| call own function | 133 `page 0, code offset` |
| native | 139 `u32 RVA, u8 argc, u8 retc` |
| function entry, return | 131 `u8 args << 4 | locals`; 144, 145 (one slot) |
| discard | 128 |

## Program shell

From the smallest real script (moteltasks, 0x1fb0000) and the PS5 thread setup `sub_239E980`:

| Header | Value |
|---|---|
| +0x10 | name hash, joaat(name) (checked: moteltasks 0xbf574115, Story000 0x5b5eeffe) |
| +0x14 | platform word: 1 Xbox, 2 PS5 (Story000's PS5 dump) |
| +0x18 | 0x6F script type; +0x1C 8-byte magic (`scrasm -M` writes the PS5 one) |
| +0x24 | `rol(hash ^ C, 12)`, C = 0x01D109B0 Xbox (all 300 files checked), 0x041987F0 PS5 (Story000). The engine compares `ror(+0x24, 12)` with the hash; on mismatch it recomputes its native base. |
| +0xC8 / +0x100 | entry count / entry table `{u32 hash, u32 code offset, u32 arg}`; zero start arguments match the entry `{0, code, 0}` |
| +0x110 | flags: bit 1 = the statics hold GC references, described by the bitmap at data block + `+0x124` |
| +0x118 / +0x120 | statics size (own + every imported library's block) / alignment |
| +0x124 | byte offset in the data block of the GC bitmap: one bit per 8-byte static slot |
| +0x140 / +0x144 / +0x148 | page count (twice) / page table |

Statics are always zeroed when a thread starts (`sub_239E980`: `memset(statics, 0, +0x118)`); there
are no initial values. The bitmap only tells the GC which slots hold references.

## Imports (phase 2)

```
import 0xb63fe7d7 as s35b000;           // a library by name hash (libraries.tsv lists them)
s35b000::func_17cdd(x);                 // a call by code offset, as scrdec prints it
```

The page table, the statics layout and the GC bitmap are generated; argument and return slot counts
come from the library's own code (`vmdecode.py`: the `enter` byte and the first return). A library
value has type `var` and can be used as an int or a float. VERIFIED: for `tests/library_call.scr`
the page table equals finalecontinue's (same tags, hashes and statics offsets; ids shifted by its 15
own classes), and scrdec resolves all 7 pages and both calls.

A page-table entry is `{u64 library tag, u32 name hash, u32 statics offset, u32 first class id,
u32 end class id}`; page 0 is the program itself (all zero). Rules, checked on all 745 scripts
(4,874 entries, 0 exceptions):

- pages are sorted by name hash, and include every library the imports import (`libraries.tsv`,
  built by `libtable.py`: tag, statics size, id span, the library's own imports);
- statics: own statics from offset 0, then each library's block at the previous end rounded up to
  the library's own alignment (its header +0x120);
- class ids: own classes from 0, then each library's fixed id span in page order;
- the tag is a per-library constant, the same in every importer.

GC bitmap: the library part is one bit per slot and moves with the library's offset (150 of 154
comparisons equal; the 4 others have an incomplete library part in one file). For 515 of 516 pairs
of importers with the same page set and own size it is identical. scrcc takes the most common
pattern among the archive's importers of the same page set, and refuses a page set no script uses.

## Classes (phase 3)

```
class Counter : object {            // base: the engine root, one of ours, or lib[0xINDEX] (a library's
    int count;                      //   class by its index in that library's own numbering)
    var owner;                      // var and class-typed fields are GC references
    method new = counter_bump;      // append a method; `method N = f` replaces slot N
}
func int counter_bump(Counter self, int by) { self.count = self.count + by; return self.count; }
Counter c = new Counter();          // locals, arguments and statics can be class-typed
int n = vcall(c, Counter, 4, 5);    // virtual call: object, class, slot, arguments
```

A method is a function whose first argument is the object; an override must take the same argument
slots as the method it replaces (read from the base library's code).

**Record (136 bytes).** Read in the PS5 loader `sub_6E3CD00`, the PS5 GC scanner `sub_8A90260` and the
Xbox allocator `sub_145369240`:

| Field | Value |
|---|---|
| +0x08 | GC descriptor, kind in bits 0..2 (below) |
| +0x10 u64, +0x18 u32 | per-class hashes; no reader found; ours are unique (fnv1a of `script::Class`) (INFERRED) |
| +0x1C / +0x20 | own id / base id (0x80000000 = engine root; positive = class id in our numbering) |
| +0x34 / +0x74 | -1 / 0 for a non-generic class (generics: +0x74 = type argument count, +0x34 = the first) |
| +0x50 / +0x58 / +0x60 | the program / method table (u64: code offset, page << 32; page 255 = engine) / (class id, first slot) pairs |
| +0x6C | flags: low byte 2 with references, 3 without; the high half is the archive's most common value for the same base and descriptor kind (INFERRED) |
| +0x70 / +0x72 | field bytes (the 8-byte header excluded) / log2 alignment (the allocator reads these two) |
| +0x7E / +0x80 | method count / pair count |

**GC descriptor (+0x08).** From the GC scanner; all 114,709 records of kinds 1-4 in the archive
re-encode exactly:

| Kind | Layout |
|---|---|
| 1 | no references; bits 3.. = byte size |
| 2 | every slot a reference; bits 3.. = slot count |
| 3 | bits 3..11 = slot count, bits 12..63 = reference bitmap (used when every reference slot is < 52) |
| 4 | bits 3..15 slot count, 16..25 first and 26..35 last reference slot, 36..51 index of a 128-byte chunk of the bitmap block at header +0x170 (size at +0x168), 52.. the program tag the loader adds |

Kinds 5 and 6 (arrays, engine layouts) are not generated and can't be used as a base.

**Inheritance** (VERIFIED against finalecontinue's mission class and its s35b000 base): the method
table is the base's with the base library's pages translated to ours; the pairs are the base's
ancestors (slot 0), the base itself at slot 0, then the base's interfaces; class ids in the base
library's numbering are translated through its page table. `tests/mission_class.scr` (on s35b000's
class 0x97) gives the same size, alignment, flags, base bitmap bytes and method entries as
finalecontinue's class 12, apart from finalecontinue's own overrides and its own class ids.

**Ops** (`scrdec_lift_ops.c`): `new` 151 `<u32 id, u8 1>` (pushes the object twice; one is dropped);
field load 423 / store 443 / reference store with the GC barrier 444, `<u16 offset>` from the
object (fields start at +8, after the class pointer); virtual call 136 `<u8 argc incl. the object,
u16 id, u8 slot>` (135 with a u32 id).

## Template mode

`template 0xOFFSET;` links our functions into a stock script, which keeps its classes, data, statics and entry; the result has our name.
`template.py` lists the declarations: `replace`, `original`, `skip`, `set`, and `reuse`, which gives a class of ours the record of one that
nothing uses any more. The library class ids follow the script's own, so its number of classes can't change.
`tests/template_class.scr` uses them all. It needs `scrasm_dis` in the `--bin` folder.

## Status and next steps

1. Phase 1: done; `tests/basics.scr` passes on both platforms (vmcheck 0 failures, scrdec 0
   unbalanced, 0 underflows; the decompile matches the source).
2. Imports and calls into libraries: done; `tests/library_call.scr` passes (Xbox checked with the
   libraries loaded, `scrdec -s`).
3. Classes: done; `tests/classes.scr` and `tests/mission_class.scr` pass on both platforms, and scrdec
   reads back the records, `new`, the fields and the virtual calls through our method tables.
3b. Engine constructors and delegates (`new E2_m0(obj, &func)`, ops 367/369, 126), raw field access
   on library objects (`p->u32_10`).
4. Vectors (2-slot values), structs and arrays, `switch`, references in statics (GC bitmap bits).
5. The mission: start marker, mission class on s35b000, objective, blip and route, pass.
