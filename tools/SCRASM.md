# scrasm: script assembler (text <-> script resource, with relayout)

`scrasm_dis` writes a whole script resource as text: every data block with its typed values
(pointers, code offsets, sizes, counts) and the code as labelled instructions. `scrasm` lays the
blocks out again from their contents and writes the binary. Unedited text assembles to a
**byte-identical** file; code and data may grow by any amount.

## Build and usage

```
gcc -O2 -o scrasm_dis scrasm_dis.c scrasm_blocks.c scrasm_ops.c
gcc -O2 -o scrasm     scrasm.c scrasm_layout.c scrasm_ops.c

./scrasm_dis "$RPF9_VM_CFG" 0x76e000.bin billionairefinale.sasm
./scrasm     "$RPF9_VM_CFG" billionairefinale.sasm out.bin
```

Encoding comes from the vm.cfg: `word = op * scramble⁻¹ mod 2¹⁶`, operand byte
`b = (plain * mul⁻¹ mod 2⁸) ^ key[i]`. The `-n` map takes column 1 (Xbox RVA) to column 3 (PS5
handler); a native without a row is an error.

Files: `scrasm_ops.[ch]` (opcodes, encoding), `scrasm_dis.[ch]` + `scrasm_blocks.c` (disassembler),
`scrasm_asm.h` + `scrasm.c` (parser) + `scrasm_layout.c` (layout, output).

## Text format (format 2)

`;` starts a comment. The file is a list of blocks in file order, then `fileend`.

```
format 2
block header pad 0x0 align 16    ; at 0x0, 0x180 bytes
    zero 0x8
    ptr pagemap                  ; u64 = 0x50000000 + file offset of the label
    data ee 3e 34 de 01 00 00 00 ; raw bytes
    count32 classes 136          ; u32 = size of block 'classes' / 136
    size32 code                  ; u32 = size of block 'code'
    code32 L_02db52              ; u32 = code offset of a code label
    ...
end
code code pad 0x0 align 16
F_000000:
    enter 0x20
    ...
end
block pagemap pad 0x0 align 16
    pagemap                      ; the pgBase page map, written for the final chunk count
end
chunk                            ; the next block starts the tail chunk
block classes pad 0x0 align 16
D_030028:                        ; data label (named after its original file offset)
    ...
end
fileend tail 0x8                 ; or: fileend pad64k
```

| Line | Meaning |
|---|---|
| `block <name> pad <p> align <a>` / `code <name> …` | a data block / the code block. The name is also a label for its first byte. `pad` = bytes after the aligned end of the previous block (a multiple of `align`, < 16). |
| `data <hex bytes>`, `zero <n>` | raw content |
| `ptr <label>` | 8-byte pointer to a block name or data label |
| `code32 <code label>` | u32 code offset |
| `size32 <block>` / `count32 <block> <record size>` | u32 size / record count of a block, recomputed |
| `pagemap` | the page map (16 + 8 × chunks bytes, chunk count at +8) |
| `<name>:` | label: `D_xxxxxx` in data, `F_`/`L_` in code (`L_end` = end of code) |
| `chunk` | the following block starts the tail chunk (next 64 KiB boundary) |
| `fileend tail <n>` / `fileend pad64k` | zero bytes after the last block / one chunk padded to 64 KiB |

Instructions are as before: mnemonics from `opcode_names.h` (shared names get `.N`; `op<N>` always
works; opcode 158 is `jump_table`). Operands are decoded values; jumps, page-0 calls
(`call_ptr32/16 0x0, F_…`), function references (`table_call_special 0x0, F_…, flags`) and jump-table
targets are labels; natives are `rva, argc, retc`; unknown layouts are decoded hex bytes.

## Resource layout (pointer map)

Marks: **VERIFIED** = read in the PS5 loader or VM code; **INFERRED** = fits all 745 Xbox files but
was not read in code.

Pointers (VERIFIED, PS5 loader `sub_6E3CD00` and pgBase `sub_AB31A0`): header `+0x08`, `+0x30`,
`+0x40`, `+0x50`, `+0x60`, `+0x70`, `+0x80`, `+0x90`, `+0x98`, `+0xA0`, `+0xA8`, `+0xB0`, `+0xE8`,
`+0xF0`, `+0x100`, `+0x148`, `+0x170` (and `+0x108`, null in every file); in each 136-byte class
record `+0x28`, `+0x38`, `+0x40`, `+0x48`, `+0x50`, `+0x58`, `+0x60`; `+0` of each 16-byte `+0x40`
entry. The loader relocates nothing else. Check over all 745 Xbox files: 708,033 non-null pointers, all in
one of these places. Of the 0x50000000-range values found anywhere else, 53 are data: 10 tagged class
`+0x08` values (low 3 bits = tag), 43 inside the `+0xF0` block, whose contents the loader never
relocates.

| Header | Block | Size | Mark |
|---|---|---|---|
| +0x08 | pgBase page map, filled at load from the chunk list | 16 + 8 × (u8 +8 + u8 +9) | VERIFIED (`sub_AB31A0`) |
| +0x30 | class records (+0x28..+0x60 pointers, +0x58 method table, +0x7E count) | 136 × u32 +0x2C (= +0x28) | VERIFIED (loader) |
| +0x40 | 16-byte entries, pointer at +0 | 16 × u32 +0x3C | VERIFIED (loader) |
| +0x50 / +0x80 | 16-byte records | 16 × u32 +0x4C / +0x7C | INFERRED |
| +0x60 | 32-byte function records, code offset at +4 | 32 × u32 +0x5C | INFERRED |
| +0x70 / +0x90 | 24 / 32-byte records | × u32 +0x6C / +0x8C | INFERRED |
| +0x98 | {u32 offset, u32 length} pairs | content, whole 8-byte pairs | INFERRED |
| +0xA0 | 20-byte type records in 7 groups | 20 × Σ u32 +0xCC..+0xE4 | VERIFIED (`sub_8AB72E0`) |
| +0xA8 / +0xB0 | native lists | 8 / 4 × u32 +0xB8 | INFERRED |
| +0xE8 | code | u32 +0xF8 | VERIFIED |
| +0xF0 | data block (jump tables, method tables, type data) | u32 +0xFC | INFERRED |
| +0x100 | entry table {hash, code offset, 0/1} | content, whole 12-byte records | INFERRED |
| +0x148 | page table, 24-byte entries | 24 × u32 +0x144 (= +0x140) | VERIFIED (loader) |
| +0x170 | registered in a global slot table by the loader | u32 +0x168 | INFERRED |

Class-record pointers land in: `+0x28` → `+0x60` records or `+0xF0`; `+0x38` → `+0x70`;
`+0x40`/`+0x48` → `+0x80`/`+0x90`; `+0x50` → offset 0 (the program); `+0x58`/`+0x60` → `+0xF0`.

Code offsets stored in data (`code32`): header `+0xBC` (stub after the last function) and `+0xC0`
(a function in the 3 library scripts, else 0xFFFFFFFF; INFERRED), `+0x60` records +4, `+0x100`
records +4, page-0 method-table entries. Offsets relative to the `+0xF0` block (kept as numbers):
op 158 table offset, header `+0x130` (VERIFIED, `sub_8AB8430`), `+0x16C` (VERIFIED, loader).

**Chunks.** A file is loaded as one chunk, or as a 64 KiB-multiple chunk plus a tail chunk; the
pgBase map at +0x08 receives the chunk list (bit 63 set: size in 64 KiB units, else size >> 4 in the
top 16 bits). In the file the map is zero except the chunk count at +8 (all 745 files). Rule, true for
all 745 files: 2 chunks if the size is > 64 KiB and not a multiple of 64 KiB, and then a block starts
exactly at the last 64 KiB boundary and no block crosses it (263 files); otherwise one chunk, either
up to 64 KiB or padded to a 64 KiB multiple (156 padded). Every gap between blocks is < 16 bytes,
except the padding before the tail chunk.

## Layout (scrasm)

Blocks keep their order, alignment and `pad`. The `chunk` block goes to the next 64 KiB boundary;
the file ends `tail` bytes after the last block. A tail chunk that would reach 64 KiB, or a one-chunk
file that grows past 64 KiB, becomes one chunk padded to a 64 KiB multiple. The page map is sized
for the chunk count and the layout repeated until that is stable. Then pointers, code offsets,
sizes and counts are written, the code is encoded and the jump tables are written into the +0xF0
block.

## Limits

- **Library ABI.** Other scripts call a library's code by (page, raw code offset): ops 126/133/134
  and their method tables. They reach its classes by ID, using the ID ranges in their own page tables.
  So inside a library, code may only be **appended**. Inserting code earlier moves offsets that
  importers still hold: with one nop inserted at the start of `shared`, `shared` alone checks
  identical, but the archive-wide stack check rises from 97 to 7,530 unbalanced functions.
  Adding classes to a library also changes ID ranges that importers hold. Rewriting importers is
  not done.
- **Offsets relative to `+0xF0`** (jump-table offsets, +0x130, +0x16C, and anything code reads by
  offset there) are numbers. Append to the `data` block; do not insert in its middle. Labels
  (`D_…`) do move with inserted bytes.
- **Archive.** The archive entry must describe the new size and chunks: the layout gives one chunk,
  or [boundary, size − boundary]. The RPF9 repack is not part of scrasm.
- **rel8 jumps** are not widened (error with the line). A page-0 `call_ptr16` target must stay
  ≤ 0xFFFF.
- **INFERRED sizes** (table above) fit all 745 files but were not read in code. `+0x98` and `+0x100`
  have no count field: their size is their content, so a trailing all-zero record would be dropped.
- **PS5 RAM dumps** also contain pointers written at run time outside the loader list (10,906 in
  the 13 dumps; 1 in Story000: page entry 0 → offset 0). Those are not relocated.

## Validation (2026-12-02)

- Round trip (`scrasm_dis` then `scrasm`, `cmp`): **745/745** Xbox and **13/13** PS5 dumps byte-identical.
- Relayout, billionairefinale: a new function (enter, 600 × push/drop, return: 1,202 instructions,
  4,805 bytes) appended, and 4 KiB appended to the +0xF0 block. Size 0x39140 → 0x4A140; the tail
  chunk moves from 0x30000 to 0x40000. Results:
  - **vmcheck:** 50,823 instructions, 0 failures.
  - **scrdec, full decompile:** the same for all 581 original functions; only the new function, the
    code size in the header line and the stats differ.
  - **Block comparison:** all 603 pointers keep their (block, offset) at both ends; no other byte
    differences; the output re-disassembles cleanly.
  - **Count fields:** a record appended to `funcrecs` sets +0x58/+0x5C to 2.
- `shared` (0x2652000), same edit: 146,557 pointers kept; the tail chunk moves from 0x1040000 to
  0x1050000. **vmcheck** 0 failures. **Archive-wide stack check** with the new `shared`: identical
  counts plus the one function (97 unbalanced, 3 exit violations, 99 underflows, 435,328 unknown
  effects).
- 0x35b000: 1,086 pointers kept, vmcheck 0 failures.
- PS5 Story000 dump (PS5 cfg): 251 pointers kept, vmcheck 0 failures, stack check identical plus
  the one function.
- Xbox → PS5 conversion of the 13 dumped scripts: 0 code bytes differ from the dumps; still
  different are the +0xA8/+0xB0 lists (72,032 + 35,979 bytes), 147 header bytes (+0x00, +0x14,
  +0x20/+0x24, +0xC0, +0x110, +0x158, +0x178) and 252,588 bytes of loader fixups in RAM
  (`ps5_parity.md`).
