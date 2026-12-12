# OpenVI

A browser and decoder for the RPF9 archives of GTA VI (Xbox, build 1.0.2.1), plus the tools that recover
the keys it needs from your own copy of the game executable. No keys or game data ship in this repo.

## Requirements

- Python (tested with 3.14) with `pip install -r requirements.txt` (numpy, Pillow, PySide6, PyOpenGL, pefile, unicorn).
- gcc and Capstone (`libcapstone`) for the C tools, libopus for `awc2wav`, `7z` for `patch_stock_member.py`.

```
gcc -O2 -o build/find_keybank tools/find_keybank.c
gcc -O2 -o build/cryptfind    tools/cryptfind.c -lcapstone
gcc -O2 -o build/vmfind       tools/vmfind.c    -lcapstone -lm
gcc -O2 -o build/exe_strings  tools/exe_strings.c -lcapstone
gcc -O2 -o build/awcids       tools/awcids.c
gcc -O2 -o build/awc2wav      tools/awc2wav.c   -lopus
gcc -O2 -o build/rpf9_algscan tools/rpf9_algscan.c
gcc -O2 -o build/scrasm_dis   tools/scrasm_dis.c tools/scrasm_blocks.c tools/scrasm_ops.c
gcc -O2 -o build/scrasm       tools/scrasm.c tools/scrasm_layout.c tools/scrasm_ops.c
gcc -O2 -o build/vmcheck      tools/vmcheck.c
```

`build/exe_strings "$RPF9_EXE" > strings.tsv` decodes the executable's XOR-obfuscated strings (decoder
loops `byte ^ (index + C)`), one row per decode site: decoder address, string address or `code`, length,
C, text.

Audio banks (`ADAT`) are stored raw, so both audio tools read them in place from the archive, with the
offsets from a decrypted `index.tsv`:

```
awk -F'\t' '$7=="41444154"{sub(/^0x/,"",$1); sub(/^0x/,"",$4); print $1, $4}' INDEX/index.tsv |
    build/awcids "$RPF9_GAME/audio.rpf" > streams.tsv
echo "out.wav BANK DATA_OFFSET DATA_SIZE" | build/awc2wav "$RPF9_GAME/audio.rpf"
```

`awcids` writes one row per stream: bank offset, 29-bit stream id, codec, samples, rate, data offset and
size. `awc2wav` takes `out.wav bank data_offset data_size` lines (the first, sixth and seventh columns)
and decodes Opus streams (codec `0b`, nearly all of them) to 16 kHz mono WAV.

## Settings

Everything is configured through environment variables. A missing setting is reported by name.

| Variable | What |
|---|---|
| `RPF9_GAME` | the game folder holding the `.rpf` archives |
| `RPF9_EXE` | the game executable (`game_scarlett_master.exe`) |
| `RPF9_KEYBANK` | the key package folder written by `find_keybank` |
| `RPF9_CRYPT_CFG` | the crypt config written by `cryptfind` and completed by `rpf9_roles.py` |
| `RPF9_VM_CFG` | the script VM config written by `vmfind` (Script tab, scrasm, scrcc) |
| `RPF9_SCRIPT_ARCHIVE` | the decrypted `story000_script` folder (scrcc's libraries) |
| `RPF9_TOC_DIR` | decrypted table cache (default `~/.cache/openvi/toc`) |

## Recovering the keys (once per build)

All of these work from the executable and real archive data by pattern, with no addresses hard-coded.

```
build/find_keybank "$RPF9_EXE" "$RPF9_KEYBANK"            # key packages + manifest.tsv
build/cryptfind "$RPF9_EXE" "$RPF9_CRYPT_CFG"             # cipher and name-hash function candidates
cd openvi
python3 rpf9_roles.py toc "$RPF9_GAME/data.rpf"           # which function/package decrypts tables
python3 rpf9_nested.py "$RPF9_GAME/data.rpf" /tmp/data_index
python3 rpf9_roles.py file "$RPF9_GAME/data.rpf" /tmp/data_index/index.tsv   # which decrypts members
```

For the Script tab, save one script program (resource version 89, e.g. Export > Extract raw from
`story000_script`) and run `build/vmfind "$RPF9_EXE" script.bin "$RPF9_VM_CFG"`.

Checked on Xbox 1.0.2.1: this sequence reproduces the key packages, the manifest, the crypt config and the
VM config byte for byte against an independently prepared set.

## Explorer

```
python3 openvi/rpf9_explorer.py [archive/folder/member]
```

Left: every archive under `RPF9_GAME` with its folders and nested archives, loaded as rows are expanded.
The filter box filters loaded rows, Ctrl+F searches the names of every cached table, and the path bar
jumps to a path. Search covers the tables already in `RPF9_TOC_DIR`. To cache a whole archive's nested
tables, run `rpf9_nested.py ARCHIVE "$RPF9_TOC_DIR/<archive name>"`. Right, per member:

- Info, Hex: table entry facts and the first 64 KiB.
- Decoded: every reader as an expandable tree. PSO, parsed resources (pres.v11/73/74/87/108/111/113/115)
  and RBF; resource versions 2/4 (model summary), 3 (fragment), 5 (texture list), 6 (bounds), 15/16/17
  (ray-tracing structures), 18 (stream vertices), 67/78 (animations and tracks), 69/77/86/109 (animation
  data), 70 (motions), 72 (ptfx with reflected behaviour members), 79 (navmesh), 88/110 (secondary
  motion), 95/114 (compute graphs and constants), 99 (compute schemes), 100 (SpatialNav), 101/103 (GPU
  buffer headers), 102 (motion matchers); Scaleform movies; Bink 2 headers.
- Textures: every texture of a dictionary (and loose DDS/PNG) as an image: BCn through Pillow (sRGB codes
  read as their linear twins), uncompressed formats in numpy.
- 3D: models at any LOD with the fragment's collision, bounds, navmeshes, stream-vertex points, and
  ray-tracing structures (leaf triangles and top boxes).
- Script: v89 programs through `scrasm_dis` (disassembly) and `scrdec` (decompiled on its own, so calls
  into other scripts show as pages). Both are built with gcc on first use into `~/.cache/rpf9_explorer`.
- Text: XML and text members. "Decrypt name tables" shows a parsed resource's encrypted name table where
  this build has the key.

Export (menu or right click): raw extract, DDS, PNG, OBJ at the shown LOD, animation JSON, the decoded
view as JSON, script text, Bink 2 video. Not decoded, so Info/Hex only: ADAT and other binary members.

### Scaleform movies

`openvi/rpf9_gfx.py`, a port of larp's `gfx.rs`, reads `GFX` movies and zlib `CFX` ones. It shows the
stage, frame rate and count, tag list and counts, shapes (bounds and solid fill), sprites and timeline
placements, and SymbolClass names. Scripts, fonts, bitmaps and placement matrices are listed as tags but
not interpreted. It also writes solid shapes and replaces shapes in a movie.

### Ray-tracing structures (v15 BvhDrawable, v16 BvhDwd, v17 BvhFragment)

`openvi/rpf9_bvh.py`, from the title's code and XboxBvhBuilder.dll's CPU rehydrate and GPU passes
(DecompressHeader, LeafRehydration, Box16Rehydration, Box32Rehydration):

- Decoded shows the root (LOD, traced-geometry hash, transform), the dehydrated header, the structure's
  frame, leaves and box nodes. v16 lists its items (references to v15 members).
- Once the name index is built, a structure is paired with its same-name drawable (v16 items: drawable i
  of the same-name dictionary). The title's traced-geometry hash tells whether the title takes it.
- Frame (header +0x3C): the structure is built in x' = scale * (x - center), per-axis scale 2^(byte -
  127), centre on axes the bounds do not span 0. Leaves, computed planes and stored planes all live in
  it. Orientation (bits 24-29) is not read; none was seen in 5,000 structures.
- Stored planes occur only on f16 children of f32 nodes; they are the exact f32 bounds of the child's
  triangles in the frame. f16 planes are rounded outward as the GPU Box16 pass does.
- Geometry order: the title orders descriptions per shader class at run time. The order is solved and
  proven by the header CRC32C (count, then flags, index format, index count, vertex count per
  description). Among geometries with equal descriptions, stored planes pick the one whose triangles
  they bound. Where several still fit, the one keeping its parent boxes smallest is taken. That rule
  matched the stored planes in 167/167 plane-decided cases, but it is not a proof, so those choices are
  listed as such.

Census of about 1,650 structures: every plane, stored or computed, holds its child's triangles (worst
cut 8e-5 m), and the header bounds equal the leaves. Mean time is 11 ms per structure. About 12% of v15
terrain tiles are refused by the title (CRC and bounds fit, geometry hashes changed) or fit no drawable
in this build.

## Add-on packs and archive writing

Tools to write RPF9 archives the game loads and to add a vehicle as its own pack, listed in
`common.rpf`'s dlclist, without replacing a stock one: `rpf9_patch.py` (exe patches, table conversion
and restore), `rpf9_write.py`, `rpf9_fixchains.py`, `rpf9_clone.py`, `patch_stock_member.py`,
`build_addon_pack.py`, `revert_addon.sh`. Under larp, converted archives also need
`patches/larp/0001-rpf9-identity.patch` (the exe patches applied in memory; see its README). Method,
steps, what each part is for, and current limits
(detail levels crash the spawn; add-on textures are open): [docs/ADDON.md](docs/ADDON.md).

`rpf7.py` reads GTA V RPF7 archives left unencrypted (`OPEN`) by OpenIV, nested archives and resources
included: `python3 rpf7.py dlc.rpf` lists, `python3 rpf7.py dlc.rpf PATH OUT` extracts.

## Script modding

`scrasm_dis` writes a script program as text and `scrasm` assembles it back, byte-identical when unedited
and with any growth relaid out ([tools/SCRASM.md](tools/SCRASM.md)); `vmcheck` checks every instruction
decodes. `tools/scrcc` compiles a C-like language to scrasm text
([COMPILER.md](tools/scrcc/COMPILER.md)). `tools/script_swap` is a ViceHook plugin that swaps modified
story scripts in and starts new ones under larp. Worked example, a new ending for the last mission:
[docs/DEATHWISH.md](docs/DEATHWISH.md).

## Tests

Each `openvi/test_*.py` checks its reader against the game files (all settings above must be set):
`for t in openvi/test_*.py; do python3 "$t"; done`. Two take arguments and print their usage without
them: `test_rpf9_fixchains.py FIXED.rpf PRISTINE.rpf` (a table-converted archive against stock) and
`test_rpf9_clone.py DONOR NEW OUT/pack/NEW` (a built add-on pack). `test_rpf7.py` needs no game files.
On Xbox 1.0.2.1 all 23 suites pass.
