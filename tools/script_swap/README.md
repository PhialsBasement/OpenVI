# ScriptSwap (Xbox 1.0.2.1, ViceHook plugin)

Runs a modified story script without touching the archives. Xbox counterpart of the PS5 injector
(`gta6-mod-menu/payload/core/inject.c`) for the case of replacing a stock script.

## How it works

Every script the game streams in goes through the script store's place call, vtable slot 3 of
`off_146309050` (ScriptStore, `qword_149DD7BC8`) = `sub_142994AA0(store, index, args)`, before the
loader relocates it (`sub_143E091C0`). `args[0]` is the resource map: `u8 virtual count, u8 physical count,
+8 root (the program), +16 chunks {file address 0x50000000 + offset, buffer, size}`, the same layout as PS5.

The plugin hooks that slot. For the script being placed (name hash at root `+0x10`), if
`mods/ScriptSwap/<hash>.mod.bin` exists, it writes the bytes where the mod differs from
`<hash>.orig.bin` into the game's buffers. It first checks that each of those bytes still holds the
original's value, so another game version or file is never patched. The files are read on each load:
a new mod build takes effect the next time the mission (re)starts, with no game restart.

## Use

    sh build.sh                       # runs the core test, then builds ScriptSwap.asi
    M=<larp build>/mods
    cp ScriptSwap.asi $M/
    cp <decrypted original> $M/ScriptSwap/<hash>.orig.bin
    cp <scrasm build>       $M/ScriptSwap/<hash>.mod.bin

A notification and a ViceHook.log line say `<hash> swapped (N bytes changed)` or why not.
Remove the files (or the .asi) to go back to stock.

## Limits

- The mod must keep the original's file size and chunk layout: bytes are written into the chunks the game
  already allocated. A mod that grows the script needs the injector's own allocation (not done yet).
- The page map (header `+0x08`) may move: the game fills it inside the place call, after the swap
  (`sub_143E091C0` → `sub_14209E200` → `sub_144DA6330` relocates `+0x08`, then writes the chunk list).
