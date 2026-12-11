# Add-on packs for GTA VI (Xbox 1.0.2.1)

How to add a vehicle as a separate pack, without replacing a stock one, and the tools that build it.
Function addresses are from `game_scarlett_master.exe` 1.0.2.1; the tools find what they patch by
pattern or from the crypt config, not by address.

Status: an add-on vehicle built as a renamed copy of a stock one (`build_addon_pack.py ambulance NEW`)
**spawns in game at its lowest detail level**. Adding its higher detail levels crashed the spawn, and
add-on textures are not solved yet (see "Limits and open questions").

## Overview

1. **Archive writing.** RPF9 tables are encrypted with a whitebox cipher that only decrypts. The exe is
   patched so its table cipher is the identity, every shipped table is converted once to the form that
   patched exe reads, and new or edited archives are written in that form (`rpf9_patch.py`,
   `rpf9_fixchains.py`, `rpf9_write.py`).
2. **A folder pack** `pack/NEW/` (`build_addon_pack.py`): `setup2.xml`, `content.xml`, one change set,
   and two archives: `NEW_metadata.rpf` (definition) and `vehicles_NEW.rpf` (model).
3. **One dlclist row** in `common.rpf`'s `data/dlclist.xml`, so the game mounts the pack
   (`patch_stock_member.py dlclist`, journaled and reversible).
4. **Spawning** by the model's name hash with any script or native caller.

## Build, install, test, revert

Settings as in the README (`RPF9_GAME`, `RPF9_EXE`, `RPF9_CRYPT_CFG`, `RPF9_KEYBANK`); run from
`openvi/`. Needs `7z` for `patch_stock_member.py`.

1. Once per install, with the game closed, convert every archive's tables:

       for f in "$RPF9_GAME"/*.rpf "$RPF9_GAME"/pack/*/*.rpf; do python3 rpf9_patch.py toc-all "$f"; done

   `toc-all` converts the archive's tables (nested ones too) in place and journals the original bytes
   in `ARCHIVE.rpf.tocbak`; `rpf9_patch.py restore ARCHIVE.rpf` puts them back. Then the exe must read
   them, with two patches (signature check returns 1, table cipher becomes the identity):
   - **under larp**: apply `patches/larp/0001-rpf9-identity.patch` to larp and create the marker file
     `"$RPF9_GAME/rpf9-identity"`; larp then patches the exe in memory. Do **not** patch the exe on disk:
     its hash changes, larp places none of its hooks, and the game does not boot.
   - otherwise: `python3 rpf9_patch.py exe "$RPF9_GAME/game_scarlett_master.exe"` (writes `.orig`).

   Without one of the two, the converted archives cannot be read and the game does not boot.
2. Build and check (no game needed):

       python3 build_addon_pack.py ambulance NEW OUT
       python3 test_rpf9_clone.py  ambulance NEW OUT/pack/NEW        # must print ALL OK

   The test reads every member the way the game reads it and compares copies with stock.
3. Install, with the game closed:

       cp -r OUT/pack/NEW "$RPF9_GAME/pack/"
       python3 patch_stock_member.py dlclist "$RPF9_GAME/common.rpf" G:/pack/NEW

4. Launch and spawn model `NEW` (its 64-bit murmur name hash, `rpf9_namehash.name_hash`).
5. Revert: `sh revert_addon.sh "$RPF9_GAME" NEW` (unlist and delete the pack); add `--all` to also
   restore every converted table and the exe and remove the larp marker.

## Why each part is needed

- **dlclist**: the only way to add a pack before the level loads. `sub_141E19350` reads
  `commoncrc:/data/dlclist.xml` (a plain relative device onto `common.rpf`) and
  `common:/data/levels/americas/dlclist.xml` (absent); there is no folder scan. Entries are
  `SMandatoryPacksData/Packs/Item{Path, Type}`; `Path` without a trailing slash, `Type` `PT_FOLDER`.
  A folder pack is mounted with no archive integrity check.
- **`GROUP_EARLY_ON`**: the change-set group run for a dlclist pack during init (hash `0x6f8bd408`,
  `sub_142756F00`), after its `content.xml` registers its change sets (`sub_142757320`). Level load
  comes later.
- **`$(root)`** in change-set paths: a folder pack's `$(target)` is `<device>_platform:/`, which is never
  mounted; `$(root)` is the pack folder (relative device `off_146301D40`, made in `sub_142758440`).
- **The vehicle index copy**: the Vehicles store reads one index by its stock name (joaat `0x86623016`)
  and requests only its bundle list (`0xbda5f9f5`). Archive members register by name and the first one
  wins (`sub_14258E220`; registering a name that is already loaded is fatal), so our pack, mounted before
  the core pack's archives, supplies the index: the stock one with `NEW/vehicleinfo` appended.
- **vehicleinfo keeps all the donor's records**, with only the model string and murmur(model) changed:
  its OnLoad creates the model info (if the fragment is registered), and the spawn looks up the per-model
  records again; a vehicleinfo cut to its main record crashed the spawn.
- The archives hold only what is new; everything else the vehicle refers to (handling, layout, damage
  parts, textures) is the donor's and found in the stock archives by its own name.

## Archive writing

- **Table cipher.** The table block cipher (`toc_block` in the crypt config) is a whitebox table network:
  decrypt only, key fused into random bijections, no forward cipher recoverable. `rpf9_patch.py exe`
  replaces it with a 16-byte identity; CBC decryption then reduces to `P[0] = C[0] ^ IV`,
  `P[i] = C[i] ^ C[i-1]`. The game decrypts a table as three CBC chains; `rpf9_fixchains.encode_identity`
  writes each chain so the patched exe reads the original plaintext (`test_rpf9_fixchains.py` compares a
  converted archive with stock, block by block).
- **Integrity check.** The table verify wrapper (found by its byte signature) is patched to return true.
- **Member payloads** use counter-mode encryption, which is its own inverse; new members are written
  unencrypted with their encryption record cleared.
- **Member storage** the game accepts:
  - A compressed member's COMPRESSION value `{u32 offset to its chunk descriptors, u16 count, u8, u8 mode}`
    points at descriptors kept after the main value pools; copying a row means copying its descriptor
    array too (`rpf9_clone`).
  - Mode-2 descriptor (`sub_14550DB40`): decoded/16 in bits 0-23, stored/16 in bits 32-55, padding in
    bits 58-61, method in bits 62-63 (3 zlib, 0 raw). Stored form: 16 zero bytes, then the chunks
    (64 KiB decoded each), each padded to 16.
  - Resources (fragments, vehicleinfo) must be stored chunked like stock; stored raw they crash.
    Plain members (the vehicle index, XML) can be raw.
  - Rows stay sorted by the joaat column (`0xb7076b6245d35fb5`); the game binary-searches it.
- Tools: `rpf9_write.py` (table rebuild, add member, repoint member, build an archive from scratch),
  `rpf9_clone.py` (an archive holding chosen rows of a stock one, renamed/replaced),
  `patch_stock_member.py` (edit one member of an installed archive in place, journaled),
  `rpf9_rename.py` (joaat), `psolib/pso_write.py` (append strings to a PSO array),
  `tools/rpf9_algscan.c` (count member encryption algorithms in converted archives).

## Vehicle data

- **Model archive** (`vehicles_<class>.rpf`): per model three fragments (resource version 3): `<model>`
  (lowest detail), `<model>_mid`, `<model>_hi`; damage-part fragments `<model>_dmg_*` with their own
  `_mid`/`_hi`; and a manifest PSO named after the archive. The manifest has one record per vehicle
  (`0x6b510a2`) and one per fragment (`0x35113883`): name = murmur(model), members `[_hi, _mid, base]` by
  murmur hash, LODs per member `[1, 2, 1]`, detail level of each LOD `[[0], [0, 1], [0]]`, bounding box,
  and a bone map. The exe builds no `"<model>_hi"` name; this record is the only link found from a model
  to its detail fragments.
- **Fragments**: drawable at fragment +0x18; drawable +0x10 shader group, +0x18 skeleton (bones at +0x28,
  80 bytes each, u16 count at +0x6C, tag map at +0x18/+0x1C/+0x20). Vertices are bound rigidly to one
  bone (`blend_indices`). Vertex slot 33 (8 bytes): u16 head + 3 × u16; head bit 15 set = the vertex's own
  bone with its model-space position as `round(position * 8192) + 32768` (exact on all such vertices of
  three cars checked); bit 15 clear = a deformation cell index and the position inside that cell's box.
- **Textures** are not in the model archive or in any texture dictionary named after the vehicle. Shader
  texture references are empty texture headers whose name field is a tagged list: tag 5 = a 64-bit hash
  into the tiled texture atlas (`data/ttdb/*.ttpf`), tag 0 = an inline name (murmur3-hashed into the same
  key). Every shipped reference sampled (1.6 M) is an atlas hash. Shader parameter names are
  joaat(lowercase): `diffusetex`, `bumptex`, `speculartex`, `emissivetex`, `tintpalettetex`, ….
- **Atlas files**: an `RDS5` paged container (unwrapped by the local file open `sub_140F435F0`; a file
  without the wrapper is opened plain) holding an `ETPF` table: 16-byte header {`ETPF`, flags (bit 2),
  u32 count, u32 extra}, count × 16-byte descriptors, count sorted u64 texture hashes.
  `TILED_TEXTURE_FILE` change-set items (type 491) are loaded by `sub_141ACD720` → `sub_143BDD340`
  (path + `.ttpf`); its mount interface is registered in init mode 2 (`sub_145B784B0`).

## Limits and open questions

- **Detail levels**: a pack whose model archive also holds `NEW_mid`/`NEW_hi` crashed the spawn, with and
  without a manifest record for `NEW`: the car's damage parts were skinned with the car's bone ids against
  their own one- or two-bone skeletons (`sub_144DA1090`), i.e. not linked to the car's skeleton. The cause
  is not found. `build_addon_pack.py` still writes the detail fragments; install only the base fragment
  for a working vehicle.
- **Textures**: how an add-on supplies its own textures is open. Candidates, untested: an atlas file
  mounted by the pack's change set (whether its mount interface is registered when `GROUP_EARLY_ON`
  runs is not known), or texture headers with their own data inside the drawable.
- **One index**: two packs built this way would each carry an index copy and only the first mounted counts;
  several vehicles must share one index.
- The donor's identity stays in everything not renamed (handling, layout, textures, lights, damage parts).
